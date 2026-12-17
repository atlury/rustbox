"""Read complete process entry, allocator and libc graphs from both release builds."""
import re

from values import bodies, check_lean, here, instructions, root


def graph(body):
    return "\n".join(" ".join(block) for block in instructions(body))


def capture(pattern, observed):
    # A trailing arrow is a call returning to the immediately following block.
    expanded = []
    for i, line in enumerate(pattern.splitlines()):
        if line.endswith(" =>"):
            line = line[:-3] + f" -> [return: bb{i+1}, unwind unreachable];"
        expanded.append(line)

    def slot(m):
        key = m[1]
        if key == "msg":
            choices = "[a-z0-9 :_-]+"
        elif key in ("run", "mode"):
            choices = "[a-zA-Z0-9_:]+"
        elif key in ("extent", "SIGRTMIN", "SIGRTMAX", "defaultMode", "personality", "resume",
                     "entry", "call") or key.endswith("Call"):
            choices = "[A-Za-z_]+"
        else:
            choices = "[0-9]+"
        return f"(?P<{key}>{choices})"

    regex = re.sub(r"@(\w+)@", slot, re.escape("\n".join(expanded)))
    match = re.fullmatch(regex, observed)
    if match:
        return match.groupdict()


def translate(arch, inputs):
    char = {"aarch64": "u8", "x86_64": "i8"}[arch]
    src = root / "platform/libc/src"
    layout = (src / "lib.rs").read_text()
    for declaration in (
        "pub struct DIR { _data: (), _marker: ::core::marker::PhantomData<(*mut u8, ::core::marker::PhantomPinned)>, }",
        "#[repr(C, align(8))] #[derive(Clone, Copy, Debug)] pub struct siginfo_t { "
        "pub si_signo: c_int, pub si_errno: c_int, pub si_code: c_int, _pad0: c_int, _fields: [i32; 28], }",
    ):
        if declaration not in " ".join(layout.split()):
            raise ValueError("libc layout changed")
    alignment, = re.findall(r"#\[repr\(align\((\d+)\)\)\]\s*#\[derive\(Clone, Copy, Debug\)\]\s*"
                            r"pub struct max_align_t ", (src / (arch + ".rs")).read_text())
    params, hits = {"maxAlign": alignment}, {}
    groups = (here / "Abi.mir.in").read_text().strip().split("\n\n")
    for crate, patterns in (("libc", groups[:5]), ("rustbox_generator_abi", groups[5:]),
                            ("rustbox_init_abi", groups[5:15])):
        path, text = inputs[crate]
        rows = list(bodies(text))
        init = crate == "rustbox_init_abi"
        subs = {"char": char, "void": "libc::c_void" if init else "c_void"}
        if crate != "libc":
            subs["allocator"], = set(re.findall(
                r"^(alloc\d+) \(static: ALLOCATOR, size: 0, align: 1\) \{\}$", text, re.M))
        if crate == "rustbox_generator_abi":
            for key, fn in (("policy", "enter::{closure#0}"), ("convert", "enter_with_policy::{closure#0}"),
                            ("invoke", "enter_with_policy::{closure#1}")):
                span, = re.findall(r"^fn " + re.escape(fn) + r"\(_1: (?:&(?:mut )?)?"
                                   r"(\{closure@crates/rustbox-multicall-abi/src/lib\.rs:[\d: ]+\})", text, re.M)
                subs[key] = span
        for pattern in patterns:
            for k, value in subs.items():
                pattern = pattern.replace("$" + k, value)
            header, pattern = pattern.split("\n", 1)
            name, header = header.split(" ", 1)
            prefix = ""
            if header.startswith("$musl"):
                owner = "init" if init else "multicall"
                prefix = re.escape(f"musl::<impl at crates/rustbox-{owner}-abi/src/../../../platform/musl.rs") + r":[\d: ]+>::"
                header = header[5:]
            elif header.startswith("$libc"):
                prefix = r"<impl at platform/libc/src/lib\.rs:[\d: ]+>::"
                header = header[5:]
            head = "fn " + prefix + re.escape(header + " {")
            matches = [(p, s, capture(pattern, graph(b))) for p, s, b in rows if re.fullmatch(head, s)]
            if sum(m is not None for _, _, m in matches) != 1:
                raise ValueError(("unrecognized ABI graph", crate, name, matches))
            (pos, sig, m), = [x for x in matches if x[2] is not None]
            for key, value in m.items():
                if params.setdefault(key, value) != value:
                    raise ValueError(("allocator mismatch", key))
            cert = {"ordinary": "enter", "si_pid": "pid", "pid_const": "pid",
                    "SIGRTMIN": "signals", "SIGRTMAX": "signals",
                    "rust_eh_personality": "abort", "_Unwind_Resume": "abort"}.get(name, name)
            if name.startswith("__rust_"):
                cert = "wrappers"
            hits[path.name, text.count("\n", 0, pos) + 1, sig] = "abi", "abi_" + cert
    return params, hits


# Contract for installed entry points. The init macro shares its diagnostic.
standalones = {"awk", "bison", "flex", "jq", "objdump", "pkgconf"}
init_bins = {"rust_init", "rustbox_accounts"}
dispatch = {"bc": "rustbox_bc::dispatch", "m4": "rustbox_primitives::m4",
            "rustbox_archive": "rustbox_archive::combined", "rustbox_elf": "dispatch",
            "rustbox_primitives": "rustbox_primitives::primitives", "sed": "sed_router"}
policy = {"awk": "InheritCpu", "m4": "Execute", "rustbox_archive": "rustbox_archive::startup",
          "rustbox_primitives": "rustbox_primitives::primitives_startup"}


def binary(arch, path, name, hits):
    text = path.read_text()
    rows = list(bodies(text))
    source = (path.parent.parent / "declarations" / path.with_suffix(".rs").name).read_text()
    init = name in init_bins
    char = "u8" if arch == "aarch64" else "i8"

    def read(sig, template, cert):
        (offset, sig, body), = [row for row in rows if row[1] == "fn " + sig + " {"]
        match = capture(template, graph(body))
        if match is None:
            raise ValueError(("unexpected entry graph", name, sig, graph(body)))
        hits[path.name, text.count("\n", 0, offset) + 1, sig] = "abi", f"abi_{cert}_{name}"
        return match

    def closure(index, result):
        fn = f"main::{{closure#{index}}}"
        head = fn + "(_1: &"
        span, = re.findall(r"^fn " + re.escape(head) +
                           r"(\{closure@crates/rustbox-multicall-abi/src/[\w/.-]+:[\d: ]+\})", text, re.M)
        return head + span + ", _2: &[&[u8]]) -> " + result, "const ZeroSized: " + span

    def cast(target, ty):
        kind = "Closure" if target.startswith("const ") else "Reify"
        return f"{target} as {ty} (PointerCoercion({kind}FnPointer(Safe), Implicit));"

    main = f"main(_1: i32, _2: *const *const {char}) -> i32"
    offset = "0"
    if init:
        target = cast("@run@", "fn(alloc::vec::Vec<alloc::string::String>)")
        observed = read(main, f"_3 = {target} _0 = @entry@(move _1, move _2, move _3) =>\nreturn;", "entry")
        if "::rustbox_init_abi::start(argc, argv, run)" not in source:
            raise ValueError(name)
        runner, mode, expected = observed["run"], "", '("start", n, args, "run", "", args)'
    else:
        if "::rustbox_generator_abi::enter_with_policy(argc, argv," not in source:
            raise ValueError(name)
        run_closure = name in standalones or name == "sed"
        if run_closure:
            sig, run = closure(0, "Result<(), alloc::string::String>")
            if name in standalones:
                match = read(sig, """_3 = <[&[u8]] as Index<core::ops::RangeFrom<usize>>>::index(move _2, const core::ops::RangeFrom::<usize> {{ start: @skip@_usize }}) =>
_0 = @call@(move _3) =>
return;""", "entry")
                offset = match["skip"]
                owner, = re.findall(r"\|args\| (\w+)::run\(&args\[1\.\.\]\)", source)
                runner = owner + "::" + match["call"]
            else:
                runner = "sed_router"  # the body of this callback is outside the check
        else:
            run = "@run@"
        if name in ("rustbox_archive", "rustbox_primitives"):
            selector = "@mode@"
        else:
            sig, selector = closure(int(run_closure), "Startup")
            mode = read(sig, "_0 = const @mode@; return;", "entry")["mode"]
        typ = "for<'a, 'b> fn(&'a [&'b [u8]]) -> "
        arg3 = cast(run, typ + "core::result::Result<(), alloc::string::String>")
        arg4 = cast(selector, typ + "rustbox_sys::Startup")
        observed = read(main, f"_3 = {arg3} _4 = {arg4} _0 = @entry@(move _1, move _2, move _3, move _4) =>\nreturn;", "entry")
        if not run_closure:
            runner = observed["run"]
        if "mode" in observed:
            mode = observed["mode"]
        expected = '("enter_with_policy", n, args, "{}", "{}", {})'.format(
            dispatch.get(name, f"rustbox_{name}::run"), policy.get(name, "Ordinary"),
            "args.tail" if name in standalones else "args")

    writer = "write_raw_nonblock" if init else "write_fd"
    tail = """_4 = id() =>
switchInt(copy _4) -> [@park@: bb3, otherwise: bb4];
_5 = park_forever() -> unwind unreachable;
_0 = rustbox_init_abi::process::exit(const @status@_i32) -> unwind unreachable;""" if init else """drop(_2) =>
_0 = _exit(const @status@_i32) -> unwind unreachable;"""
    panic = read("panic(_1: &PanicInfo<'_>) -> !",
                 '_3 = const b"@msg@\\n" as &[u8] (PointerCoercion(Unsize, Implicit)); '
                 f'_2 = {writer}(const @fd@_i32, move _3) =>\n' + tail, "panic")
    label = {"rustbox_archive": "archive codec", "sed": "text tool"}.get(name, name.replace("_", "-"))
    reason = "internal error" if name in ("flex", "bison", "objdump", "rustbox_elf") else "panic"
    message = "rust-init: fatal error" if init else label + ": " + reason
    park = "some " + panic["park"] if init else "none"
    action = "if pid = 1 then none else some 101" if init else "some 101"
    proof = f'''theorem abi_entry_{name} (n : Int) (args : Args) :
    forward ("{observed['entry']}", "{runner}", "{mode}", {offset}) n args =
    {expected} := by cases args <;> rfl
theorem abi_panic_{name} (pid : Nat) :
    fatal ({panic['fd']}, "{panic['msg']}\\n", {park}, {panic['status']}) pid =
    (2, "{message}\\n", {action}) := by '''
    return proof + ("simp [fatal, eq_comm]" if init else "rfl")


def validate(arch, files, out):
    inputs = {p.name.split("-")[0]: (p, p.read_text()) for p in files
              if p.name.split("-")[0] in {"libc", "rustbox_generator_abi", "rustbox_init_abi"}}
    params, hits = translate(arch, inputs)
    source = (here / "Abi.lean.in").read_text()
    for old, new, key in (("start: 1_usize", "start: 0_usize", "skip"),
                          ("write_fd(const 2_", "write_fd(const 1_", "errfd"),
                          ("const 0_u8,", "const 1_u8,", "fill"),
                          ("Ord>::min(", "Ord>::max(", "extent"),
                          ("_16) -> [0: bb14", "_16) -> [1: bb14", "copyGuard")):
        edited = {k: (p, text.replace(old, new)) for k, (p, text) in inputs.items() if k != "libc"}
        altered, _ = translate(arch, dict(inputs, **edited))
        if {k for k in params if params[k] != altered[k]} != {key}:
            raise ValueError(("mutation missed", key))
        source = source.replace("@bad_" + key + "@", altered[key])
    for key, value in params.items():
        source = source.replace("@" + key + "@", value)
    names = standalones | init_bins | dispatch.keys()
    executables = {}
    for path in files:
        name = path.name.split("-")[0]
        if name in names and "\nfn main(" in path.read_text():
            if name in executables:
                raise ValueError(("duplicate entry point", name))
            executables[name] = binary(arch, path, name, hits)
    source = source.replace("@binaries@", "\n".join(executables[name] for name in sorted(names)))
    proofs = re.findall(r"^theorem (abi_\w+)\b", source, re.M)
    if {cert for _, cert in hits.values()} - set(proofs) or len(hits) != 74 or len(proofs) != 47:
        raise ValueError((hits, proofs))
    proof = out / (arch + "-abi.lean")
    proof.write_text(source + "".join(f"#print axioms {n}\n" for n in proofs) + "end Checked\n")
    check_lean(proof, proofs)
    print(arch, len(proofs), "ABI theorems including five witnesses for", len(hits), "MIR bodies")
    return hits
