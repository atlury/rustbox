"""PID 1's Linux adapters. Fixed data flow, captured callees and UAPI values."""
from pathlib import Path
import re
import abi
from values import bodies, check_lean
from sys_calls import check
from sys_init import layout

hostname = {
    "aarch64": """_4 = core::str::<impl str>::as_ptr(copy _1) =>
_5 = core::str::<impl str>::len(move _1) =>""",
    "x86_64": """_5 = core::str::<impl str>::as_ptr(copy _1) =>
_4 = copy _5 as *const i8 (PtrToPtr); _6 = core::str::<impl str>::len(move _1) =>"""
}
literals = {b"/dev/null\0": "devnull", b"/\0": "root", b"\0": "empty", b"0 tryboot\0": "trial"}


def extract(arch, path, text):
    folder = Path(__file__).parent
    # The two checks in send and the normal CRT return share one zeroed bit.
    flags = re.findall(r"^alloc2 \(static: STDOUT_FAILED, size: 1, align: 1\) \{\n +([0-9a-f]+) +│ .\n}", text, re.M)
    check(flags == ["00", "00"] and text.count("{alloc2: &Atomic<bool>}") == 3, "stdout error flag")
    arm = arch == "aarch64"
    decl = (path.parent.parent/"declarations"/(path.stem+".rs")).read_text()
    for record in ("struct FdWriter { fd: i32, buf: [u8; 512], len: usize, }",
                   "pub struct Error(i32, Option<String>);",
                   "#[repr(transparent)] pub struct Path([u8]);", "pub struct File(pub(crate) i32);",
                   "pub struct Entries { dir: alloc::rc::Rc<PathBuf>, stream: *mut c::DIR, done: bool, }",
                   "struct DirGuard(*mut c::DIR);", "pub struct UnixDatagram(pub File);",
                   "pub enum RebootMode { Restart, PowerOff, Halt, }"):
        check(record in " ".join(decl.split()), record)

    def literal(m):
        key, size = m.groups()
        raw, = set(re.findall(r"^"+key+r" \(size: "+size+r", align: 1\) \{\n +([0-9a-f ]+)│ .*\n}", text, re.M))
        value = bytes.fromhex(raw)
        check(len(value) == int(size), key)
        return "alloc_id: "+literals[value]+", meta: "+size

    for method in (r"io::<impl at [^>]+>::read_bytes", "io::read_line"):
        block, = re.findall(r"^const "+method+r"::promoted\[0\]: &io::ErrorKind = \{\n(.*?)^}", text, re.M | re.S)
        check(abi.graph(block) == "_1 = io::ErrorKind::Interrupted; _0 = &_1; return;", method)
    table = {}
    closures = {}
    for pos, sig, body in bodies(text):
        if m := re.search(r"\(_1: (\{closure@[^}]+\}), _2: i32\) -> \(\) \{", sig):
            check(m[1] not in closures, sig)
            closures[m[1]] = abi.graph(body)
        table.setdefault(sig, []).append((pos, body))
    patterns = (folder/"Linux.mir.in").read_text().strip()
    patterns = patterns.replace("$char", "u8" if arm else "i8").replace("$hostname", hostname[arch])
    stat = layout(path)
    patterns = patterns.replace("$mode", str(stat.index("st_mode"))).replace("$size", str(stat.index("st_size")))
    params, hits = {}, {}
    for item in patterns.replace("$len", "5" if arm else "6").split("\n\n"):
        key, template = item.split(" ", 1)
        header, blocks = template.split("\n", 1)
        sig = "fn "+header+" {"
        (pos, body), = table[sig]
        raw = re.sub(r"alloc_id: (alloc\d+), meta: (\d+)", literal, abi.graph(body))
        for token in re.findall(r"::map::<\(\), (\{closure@[^}]+\})", raw):
            check(closures[token] == "return;", token)
        fields = abi.capture(blocks, raw)
        check(fields is not None and fields.keys().isdisjoint(params), (sig, raw))
        params.update(fields)
        hits[path.name, text.count("\n", 0, pos)+1, sig] = "linux_io", "linux_"+key
    check(len(hits) == len(set(hits.values())) == 58, hits)
    return params, hits


# Each fixed graph supplies these operand identities. Compare the callee,
# literals and result convention separately. A Sample includes post-state.
calls = {
    "fstat": ("fstat", "file buf", "return"),
    "readlink": ("readlink", "path buf", "ok", "@readlinkArg0@", "4096"),
    "mkdir": ("mkdir", "path", "number", "@mkdirArg0@", "0o777"),
    "retry_mkdir": ("mkdir", "path", "number", "@retry_mkdirArg0@", "0o777"),
    "unlink": ("unlink", "path", "unit"), "rmdir": ("rmdir", "path", "unit"),
    "closedir": ("closedir", "stream", "ignore"), "guard_close": ("closedir", "stream", "ignore"),
    "opendir": ("opendir", "path", "ok"), "getenv": ("getenv", "key", "ok"),
    "shutdown_write": ("shutdown", "fd", "unit", "@shutdown_writeArg0@", "1"),
    "sync": ("sync", "", "return"), "uid": ("getuid", "", "return"),
    "umask": ("umask", "mode", "ignore"), "exit": ("_exit", "code", "return"),
    "hostname": ("sethostname", "ptr len", "unit"),
    "poll": ("poll", "ptr count timeout", "number"),
    "watch_path": ("inotify_add_watch", "fd path", "number", "@watch_pathArg0@", "0x100+0x80+8+0x200+0x40"),
    "write": ("write", "fd ptr len", "ignore"),
}


def call_thm(key, target, inputs, mode, extra="", reference=""):
    args = inputs.split()
    params = f" ({inputs} : Int)" if inputs else ""
    def call(name, tail):
        items = [*args, *([tail] if tail else [])]
        return f'(op "{name}" [{", ".join(items)}])'
    actual, spec = call("@"+key+"1Call@", extra), call(target, reference)
    if mode in ("unit", "number"):
        wrap = "id" if mode == "number" else "(fun _ => ())"
        result = f"converted {wrap} {actual} = resultOf {wrap} {spec} := resultOf_eq _ _"
    else:
        def wrap(expr):
            if mode == "ok":
                return f"({expr}.1, Sum.inr (α := Int) {expr}.2)"
            return expr+".1" if mode == "ignore" else expr
        result = f"{wrap(actual)} = {wrap(spec)} := by rfl"
    result_type = "Sample S" if mode in ("unit", "number") else "S × R"
    types = "S" if mode in ("unit", "number") else "S R"
    return f"theorem linux_{key} {{{types} : Type}} (op : String → List Int → {result_type}){params} :\n    {result}\n"


def validate(arch, files, out):
    path, = [p for p in files if p.name.startswith("rustbox_init_abi-")]
    params, hits = extract(arch, path, path.read_text())
    folder = Path(__file__).parent
    shared = (abi.here/"sys_init.lean.in").read_text()
    lean = "import Std\nnamespace Checked\n"+shared[shared.index("abbrev Sample"):shared.index("theorem typeBits")]
    lean += "".join(call_thm(key, *row) for key, row in calls.items())
    lean += (folder/"Linux.lean.in").read_text()
    lean += (folder/"Buffered.lean.in").read_text()
    params.update(directory="0x4000" if arch == "aarch64" else "0x10000", rebootNr="142" if arch == "aarch64" else "169")
    check(set(params) == set(re.findall(r"@(\w+)@", lean)), "Linux slot coverage")
    for key, value in params.items():
        lean = lean.replace("@"+key+"@", value)
    dest = out/(arch+"-linux.lean")
    proofs = [proof for _, proof in hits.values()]
    dest.write_text(lean+"".join("#print axioms "+p+"\n" for p in proofs)+"end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "PID 1 Linux call and result contracts")
    return hits
