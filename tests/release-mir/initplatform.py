"""Linux PID 1 platform calls and process setup."""
import re
from abi import graph
from values import bodies
from graph_group import certify, check_layouts


def copy_guard(rows):
    # The only edge to truncate must be the false arm of inode equality.
    def one(fragment):
        i, = (i for i, row in enumerate(rows) if fragment in row)
        return i

    for value, borrow, field, metadata in ((42,43,"dev",9), (44,45,"ino",9),
                                           (48,49,"dev",32), (50,51,"ino",32)):
        one(f"_{borrow} = &_{metadata}; _{value} = Metadata::{field}(move _{borrow})")
    one("_41 = (move _42, move _44); _40 = &_41")
    one("_47 = (move _48, move _50); _46 = &_47")
    one("_55 = &_19; _54 = fs::<impl File>::set_len(move _55, const 0_u64)")
    eq = one("_39 = <(u64, u64) as PartialEq>::eq(move _40, move _46)")
    cut = one("::set_len(")
    branch = one("switchInt(move _39)")
    parents = [(i, n) for i, row in enumerate(rows)
               for n in map(int, re.findall(r"bb(\d+)", row)) if n in (cut, branch)]
    if parents != [(eq, branch), (branch, cut)] or f"[0: bb{cut}," not in rows[branch]:
        raise ValueError("copy before identity check")
    error = int(re.search(r"otherwise: bb(\d+)", rows[branch])[1])
    if "from_raw_os_error(const 22_i32)" not in rows[error]:
        raise ValueError("copy to same file")


def baud(rows):
    rates = {}
    for rate, block in re.findall(r"(\d+): bb(\d+)", rows[0]):
        rates[int(rate)] = int(re.search(r"_3 = const (\d+)_u32", rows[int(block)])[1])
    if rates != {9600: 13, 19200: 14, 38400: 15, 57600: 4097, 115200: 4098}:
        raise ValueError("termios speeds")


def validate(arch, files, out):
    crates = ("rustbox_init_abi",)
    check_layouts(arch, out, crates, {
        "fs::Entry": "named dir name d_type", "fs::Entries": "named dir stream done",
        "fs::OpenOptions": "named read write flags mode", "io::File": "tuple 0",
        "io::ErrorKind": "InvalidInput InvalidData NotFound AlreadyExists Interrupted WouldBlock Other",
        "process::Stdio": "Null Pipe Handle1", "process::Child": "named pid stdin stdout stderr",
        "process::Status": "tuple 0", "process::Output": "named status bytes",
        "process::Command": "named args env dir stdio setup",
        "ChildSetup": "named tty input output socket notify credentials",
    })
    names = ("metadata linkMetadata copy linkPublish linkTarget linkPath readLink canonicalize mkdirAll "
             "entryPath readDir nextEntry removeTree remove localSocket logListener tcpListener nonblocking "
             "timeouts dhcpBind broadcast receive status wait args cwd capture spawn mapFd launchChild "
             "envVar start credentials peer mount source target kind options fill clock attach forkResult "
             "prepare loginTerminal execLogin").split()
    variants = ("copy canonicalize nextEntry remove localSocket dhcpBind spawn launchChild envVar "
                "start options attach execLogin").split()
    sig = "fn start(_1: i32, _2: *const *const u8, _3: fn(Vec<String>)) -> i32 {"
    hits = certify(arch, out, files, "initplatform", "InitPlatform", "InitPlatformConstants",
                   crates, 27, names, variants, x86_signatures=[(crates[0], sig, sig.replace("u8","i8"))])
    path, = [p for p in files if p.name.startswith(crates[0]+"-")]
    checks = {"copy": copy_guard, "loginTerminal": baud}
    selected = {sig: checks[n] for (_, _, sig), (_, n) in hits.items() if n in checks}
    for _, sig, body in bodies(path.read_text()):
        if sig in selected:
            selected.pop(sig)(graph(body).splitlines())
    if selected:
        raise ValueError("missing platform checks")
    return hits
