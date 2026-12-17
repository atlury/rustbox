"""Connect checked CRT, dispatch, formatting and write paths to syscall replies."""
import re
import subprocess
import abi
import linux_io
from compose import require
from values import bodies, check_lean, here


def function(text, name):
    body, = [b for _, sig, b in bodies(text) if sig.startswith("fn "+name+"(")]
    return abi.graph(body)


def bridge(system, init, app):
    require(function(system, "errno"), """_1 = __errno_location() -> [return: bb1, unwind unreachable];
_0 = copy (*_1); return;""")
    write = function(system, "write_fd")
    closure, = set(re.findall(r"{closure@crates/rustbox-sys/src/lib.rs:[0-9: ]+}", write))
    require(abi.capture("""_3 = write_all(move _1, move _2) =>
_0 = Result::<(), i32>::map_err::<alloc::string::String, C>(move _3, const ZeroSized: C) =>
return;""", write.replace(closure, "C")), {})

    # InitPlatform checks the complete CRT graph. Bind the callback return
    # here and require the exact route from run through version and drop.
    start = function(init, "start").splitlines()
    require(start[24], "_26 = move _5; _25 = copy _3(move _26) -> [return: bb25, unwind unreachable];")
    require(start[25:27], [
        "_27 = Atomic::<bool>::load(const {alloc2: &Atomic<bool>}, const core::sync::atomic::Ordering::Relaxed) -> [return: bb26, unwind unreachable];",
        "_0 = move _27 as i32 (IntToInt); goto -> bb29;"])
    require(start[29], "return;")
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
    return dict(route, version=version)


def validate(arch, out):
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
    require(len(names), 8)
    path = out/(arch+"-output.lean")
    path.write_text("import Std"+proof("ports")+"\nnamespace Buf\n"+proof("linux")+"\nend Buf\n"
                    +proof("file-results")+source+"".join("#print axioms "+n+"\n" for n in names)+"end Checked\n")
    check_lean(path, names)
    print(arch, len(names), "output composition theorems checked")
    regression(arch, out, init)


def regression(arch, out, init):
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
    path = out/(arch+"-output-negative.lean")
    path.write_text(bad)
    p = subprocess.run(["lean", "-j2", str(path)], text=True, capture_output=True, timeout=120)
    path.with_suffix(".log").write_text(p.stdout+p.stderr)
    errors = re.findall(r"\.lean:(\d+):\d+: error: Tactic .decide.", p.stdout)
    require((p.returncode, p.stderr, p.stdout.count("error:"), errors), (1, "", 3, lines))
    print(arch, "wrong output descriptor, retry after failure and skipped first write rejected")
