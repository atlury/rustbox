"""Connect checked CRT, dispatch, formatting and write paths to syscall replies."""
import ast
import re
import subprocess
import abi
import linux_io
from compose import require
from values import bodies, check_lean, here


def function(text, name):
    body, = [b for _, sig, b in bodies(text) if sig.startswith("fn "+name+"(")]
    return abi.graph(body)


def help_fields(app):
    # Bind the literal and the actual static File allocation passed to write_all.
    usage = function(app, "usage")
    data, = re.findall(r'^_4 = const (b".*?") as &\[u8\]', usage)
    require(ast.literal_eval(data), (here.parent.parent/"applets/rust-init/src/usage.txt").read_bytes())
    fields = abi.capture("""_4 = const TEXT as &[u8] (PointerCoercion(Unsize, Implicit)); _3 = rustbox_init_abi::fs::File::write_all(const {alloc@file@: &rustbox_init_abi::fs::File}, move _4) =>
_2 = &_3; _1 = core::result::Result::<(), rustbox_init_abi::io::Error>::is_err(move _2) =>
switchInt(move _1) -> [0: bb5, otherwise: bb3];
drop(_3) =>
_5 = rustbox_init_abi::process::exit(const @helpError@_i32) -> unwind unreachable;
drop(_3) =>
return;""", usage.replace(data, "TEXT"))
    raw, = re.findall(r"^alloc"+fields.pop("file")+r" \(static: STDERR, size: 4, align: 4\) \{\n +([0-9a-f ]+)│ ....\n}", app, re.M)
    fd = bytes.fromhex(raw)
    require(len(fd), 4)
    return dict(fields, helpFd=str(int.from_bytes(fd,"little",signed=True)))


def bridge(system, init, app):
    require(function(system, "errno"), """_1 = __errno_location() -> [return: bb1, unwind unreachable];
_0 = copy (*_1); return;""")
    write = function(system, "write_fd")
    closure, = set(re.findall(r"{closure@crates/rustbox-sys/src/lib.rs:[0-9: ]+}", write))
    require(abi.capture("""_3 = write_all(move _1, move _2) =>
_0 = Result::<(), i32>::map_err::<alloc::string::String, C>(move _3, const ZeroSized: C) =>
return;""", write.replace(closure, "C")), {})

    require(abi.capture(r"""_5 = &_2; _7 = core::fmt::rt::Argument::<'_>::new_display::<i32>(move _5) =>
_6 = [move _7]; _8 = &_6; _4 = Arguments::<'_>::new::<22, 1>(const b"\x13write: Linux errno \xc0\x00", move _8) =>
_3 = alloc::fmt::format(move _4) =>
_0 = must_use::<alloc::string::String>(move _3) =>
return;""",
                        function(system, "write_fd::{closure#0}")), {})

    # Startup checks the complete CRT graph. Bind the callback return
    # here and require the exact route from run through version and drop.
    start = function(init, "start").splitlines()
    require(start[25], "_26 = move _5; _25 = copy _3(move _26) -> [return: bb26, unwind unreachable];")
    require(start[26:28], [
        "_27 = Atomic::<bool>::load(const {alloc2: &Atomic<bool>}, const core::sync::atomic::Ordering::Relaxed) -> [return: bb27, unwind unreachable];",
        "_0 = move _27 as i32 (IntToInt); goto -> bb30;"])
    require(start[30], "return;")
    literal, = re.findall(r"^const run::promoted\[1\]: &&str = \{\n(.*?)^}", app, re.S | re.M)
    require(abi.graph(literal), '_1 = const "--version"; _0 = &_1; return;')
    run = function(app, "run").splitlines()
    version, = re.findall(r'"(rust-init [0-9.]+)\\n"', run[8])
    route = abi.capture("""_2 = id() =>
switchInt(copy _2) -> [1: bb2, otherwise: bb3];
_3 = run_init() -> unwind unreachable;
_5 = &_1; _4 = alloc::vec::Vec::<alloc::string::String>::len(move _5) =>
switchInt(copy _4) -> [2: bb5, otherwise: bb12];
_8 = &_1; _7 = <alloc::vec::Vec<alloc::string::String> as Index<usize>>::index(move _8, const 1_usize) =>
_6 = <alloc::string::String as PartialEq<&str>>::eq(move _7, const run::promoted[1]) =>
switchInt(move _6) -> [0: bb11, otherwise: bb8];
_10 = Arguments::<'_>::from_str_nonconst(const "VERSION\\n") =>
_9 = print(const @fd@_i32, move _10) =>
goto -> bb203;""".replace("VERSION", version), "\n".join(run[:11]))
    require(run[203:205], ["drop(_1) -> [return: bb204, unwind unreachable];", "return;"])
    require(function(init, "id"), """_1 = libc::getpid() -> [return: bb1, unwind unreachable];
_0 = move _1 as u32 (IntToInt); return;""")
    rows = function(app, "run_init").splitlines()
    return dict(route, **help_fields(app), version=version, warning=boot(rows, True), mounted=boot(rows, False))


def boot(rows, failed):
    # InitAdmin already matches the whole run_init graph. Follow its actual
    # successors through signal setup for each result of mount_virtual_fs.
    events, seen, pc = [], set(), 0
    while pc not in seen:
        seen.add(pc)
        row = rows[pc]
        if "discriminant(_5)" in row:
            pc = int(re.search(r"\b"+str(int(failed))+r": bb(\d+)", row)[1])
            continue
        if " -> [return:" in row and not row.startswith("drop("):
            call = row.split(" -> [return:")[0].rsplit(" = ", 1)[1]
            name = call.split("(", 1)[0].split("::<", 1)[0]
            if name == "set_umask":
                events.append(".mask "+re.fullmatch(r"set_umask\(const (\d+)_u32\)", call)[1])
            elif name == "Permissions::from_mode":
                events.append(".mode "+re.search(r"const (\d+)_u32", call)[1])
            elif name in ("set_permissions", "create_dir_all"):
                events.append((".chmod " if name == "set_permissions" else ".mkdir ")+re.search(r'const (".*?")', call)[1])
            elif name == "ensure_stdio_fds":
                events.append(".stdio (Buf.Checked.closeExtra replies)")
            elif name == "setup_signal_handlers":
                return "["+", ".join(events+[".signals"])+"]"
            elif name in ("logging::init", "logging::log", "mount_proc_early", "mount_virtual_fs"):
                events.append("."+name.replace("::","_"))
            else:
                require(name in ("core::fmt::rt::Argument", "Arguments", "format", "must_use", "<alloc::string::String as Deref>::deref"), True)
        pc = int(re.search(r"(?:return: |goto -> )bb(\d+)", row)[1])
    raise ValueError("loop before init signal setup")



def listing_output(arch, out):
    from launch_path import group, project, verify
    deps = out/"build"/(arch+"-unknown-linux-musl/release/deps")
    files = [p for p in deps.glob("rustbox_primitives-*.mir") if "fn ldd(" in p.read_text()]
    c,hits = group(files,arch,"Operands",2,__name__,{"getopt","output"}.__contains__)
    loader,other = group(files,arch,"SystemTools",1,__name__,lambda n:n=="ldd")
    c.update(loader)
    hits.update(other)

    def extract(g):
        ld = g["ldd"]
        require("::command_output(move _70, move _71, const false)" in ld[64][-1],True)
        require("write_fd(const 1_i32, move _80)" in ld[68][-1],True)
        require("::from_residual(move _83)" in ld[72][-1],True)
        require(ld[71][1],"_26 = BitOr(copy _26, move _84);")
        def code(name,pc):
            return re.search(r"emit_stdout_exit\(.*const (\d+)_i32\)",g[name][pc][-1])[1]
        status = re.fullmatch(r"_0 = const (\d+)_i32;",g["output"][246][0])[1]
        return dict(listing=project(ld,{70:"failed"},{68:"send",72:"propagate",71:"accumulate"},
                                    67,{74:"[]",73:"[]"}),
                    code=code("output",244),compatible=code("getopt",10),
                    options=project(g["output"],{245:("failed",3,0)},{},244,
                                    {246:"[.status "+status+"]"}))

    verify(arch,out,"ListingOutput",c,hits,extract,"ldd",(
        ("ldd",70,"1: bb72","1: bb71","listing true = [.send,.propagate]"),
        ("output",245,"otherwise: bb246","otherwise: bb247","parsed true = (3,[.status 3])"),
        ("getopt",10,"3_i32","0_i32","compatibleCode = 3"),
    ))


def validate(arch, out):
    listing_output(arch, out)
    deps = out/"build"/(arch+"-unknown-linux-musl/release/deps")
    init, = deps.glob("rustbox_init_abi-*.mir")
    app, = deps.glob("rust_init-*.mir")
    system, = deps.glob("rustbox_sys-*.mir")
    fields = bridge(system.read_text(), init.read_text(), app.read_text())

    def proof(name):
        s = (out/(arch+"-"+name+".lean")).read_text()
        return re.sub(r"^#print axioms .*\n", "", s, flags=re.M).removeprefix("import Std")

    source = (here/"Output.lean.in").read_text()
    for key, value in fields.items():
        source = source.replace("@"+key+"@", value)
    names = re.findall(r"^theorem (\w+)", source, re.M)
    require(len(names), 21)
    path = out/(arch+"-output.lean")
    path.write_text("import Std"+proof("ports")+"\nnamespace Buf\n"+proof("linux")+"\nend Buf\n"
                    +"\nnamespace CLI\n"+proof("startup")+"\nend CLI\n"
                    +proof("file-results")+source+"".join("#print axioms "+n+"\n" for n in names)+"end Checked\n")
    check_lean(path, names)
    print(arch, len(names), "output composition theorems checked")
    regression(arch, out, init, app)


def regression(arch, out, init, app):
    # Change each operand in compiled send, then re-extract it. The graph
    # must still be translatable, and the intended concrete test must fail.
    text = init.read_text()
    send, = re.findall(r"^fn io::<impl [^\n]+>::send\(_1: &FdWriter,.*?^}", text, re.M | re.S)
    model = (here/"Buffered.lean.in").read_text()
    model = model[model.index("def send "):model.index("theorem linux_send")]
    bad = "import Std\n"
    lines = []
    for i, (old, new, case) in enumerate((
        ("const 1_i32", "const 2_i32", "1 false true = (false, true)"),
        ("1: bb1,", "2: bb1,", "1 true false = (true, true)"),
        ("0: bb4,", "1: bb4,", "1 false false = (false, false)"),
    )):
        require(send.count(old), 1)
        fields, _ = linux_io.extract(arch, init, text.replace(send, send.replace(old, new)))
        definition = re.sub(r"@(\w+)@", lambda m: fields[m[1]], model)
        bad += f"namespace Bad{i}\n"+definition
        lines.append(str(bad.count("\n")+1))
        bad += f"example : send {case} := by decide\nend Bad{i}\n"
    # Keep the exact same allocation reference and call sequence. A silent
    # failure or a redirected help message must violate the extracted pair.
    app_text = app.read_text()
    body, = re.findall(r"^fn usage\(\).*?^}", app_text, re.M | re.S)
    allocation, = re.findall(r"^alloc\d+ \(static: STDERR, .*?^}", app_text, re.M | re.S)
    for block,old,new in ((body,"exit(const 1_i32)","exit(const 0_i32)"),
                          (allocation,"02 00 00 00","01 00 00 00")):
        require(block.count(old), 1)
        fields = help_fields(app_text.replace(block,block.replace(old,new)))
        lines.append(str(bad.count("\n")+1))
        bad += f"example : ({fields['helpFd']}, {fields['helpError']}) = ((2, 1) : Int × Nat) := by decide\n"
    path = out/(arch+"-output-negative.lean")
    path.write_text(bad)
    p = subprocess.run(["lean", "-j2", str(path)], text=True, capture_output=True, timeout=120)
    path.with_suffix(".log").write_text(p.stdout+p.stderr)
    errors = re.findall(r"\.lean:(\d+):\d+: error: Tactic .decide.", p.stdout)
    require((p.returncode, p.stderr, p.stdout.count("error:"), errors), (1, "", 5, lines))
    print(arch, "five output changes rejected including redirected help and silent write failure")
