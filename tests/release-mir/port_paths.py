"""Replay primitive dispatch from release MIR. Stop at the named handler,
except for true and false, whose status and output calls are followed too."""
from bisect import bisect_left
from functools import lru_cache
import re
import shlex
import subprocess
from compose import require
from values import check_lean, here, instructions, root

FUNCTIONS = set("""
primitives_startup fs_startup env_startup primitives command dispatch_table dispatch_port invoke fs text env hash encode
filesystem ports::run environment ports::hash ports::encode run_true run_false
run_bool write_stdout_checked is_fs_applet is_text_applet is_hash_applet is_encode_applet
""".split())
TABLES = "FS_TABLE TEXT_TABLE ENV_TABLE EXTRA_PRIMITIVES_TABLE FS_PORTS TEXT_PORTS ENV_PORTS".split()

# Arguments after the applet name. ONE excludes --help and every nine-byte
# value. For a nine-byte mismatch keep exactly the equal prefix, then
# require comparison with the expected byte. No suffix read is allowed.
VERSION = b"--version"
ONE, TWO, MANY = object(), object(), object()


class ExceptKey:
    def __init__(self, key):
        self.key = key


class Mismatch:
    def __init__(self, at):
        self.at = at

    def __len__(self):
        return len(VERSION)

    def __getitem__(self, i):
        if i > self.at:
            raise ValueError("read beyond symbolic mismatch")
        return VERSION[i] if i < self.at else ExceptKey(VERSION[i])


NONZERO = ExceptKey(0)
# A write errno must be forwarded unchanged. No branch on its value is
# justified by this projection.
WRITE_ERRNO = object()


def load(path):
    text = path.read_text()
    code = {}
    wanted = FUNCTIONS | set(TABLES)
    for m in re.finditer(r"^(?:fn |const )([\w:{}#\[\]]+)(?:\(|: )[^\n]* \{\n(.*?)^}", text, re.M | re.S):
        name = m[1]
        if name.split("::promoted")[0].split("::{")[0] in wanted:
            if name in code:
                raise ValueError(name)
            code[name] = instructions(m[2])
            if "startup::{closure#" in name and "promoted" not in name:
                closure, = re.findall(r"{closure@[^}]+}", m[0].splitlines()[0])
                code[closure] = code[name]
    require(FUNCTIONS - code.keys(), set())
    for name in ("dispatch_table", "dispatch_port", "is_fs_applet", "is_text_applet"):
        require(code[name+"::{closure#0}"], [["_0 = copy ((*_2).0: &[u8]);", "return;"]])
    for name in ("command", "primitives", "primitives_startup"):
        require(code[name+"::{closure#0}"], [["_3 = copy (*_2);", "_0 = Eq(copy _3, const 47_u8);", "return;"]])
    return code


@lru_cache(None)
def simple(expr):
    # Strip type information only on recognized coercions and calls.
    expr = re.sub(r" as &\[.*\] \(PointerCoercion\(Unsize, Implicit\)\)$", "", expr)
    expr = re.sub(r"^([\w:]+) as for<.* \(PointerCoercion\(ReifyFnPointer\(Safe\), Implicit\)\)$", r"fn \1", expr)
    expr = re.sub(r"^(?:no_retag )?(?:copy |move |&(?:mut )?)", "", expr)
    expr = re.sub(r"^const (?:ports::(?:true_false::)?)?", "", expr)
    expr = expr.removeprefix("rustbox_sys::primitives::Access::").removeprefix("rustbox_sys::Startup::")
    if expr.startswith("<core::option::Option<") and " as Try>::branch(" in expr:
        return "branchOption(" + expr.split(">::branch(")[1]
    if m := re.fullmatch(r"(?:core::(?:slice|result::Result|option::Option)::<.*>|<.*>)::(\w+)(?:::<.*>)?(\(.*\))", expr):
        return m[1]+m[2]
    return expr


class Exit(Exception):
    pass


class Machine:
    def __init__(self, code):
        self.code, self.constants, self.seen = code, {}, set()
        self.blocks = set()
        for name in sorted(set(code)-FUNCTIONS):
            if "::promoted" in name:
                self.constants[name] = self.run(name)
        for name in TABLES:
            rows = self.constants[name] = self.run(name)
            keys = [r[0] for r in rows]
            require(keys, sorted(set(keys)))

    def run(self, fn, *args):
        self.seen.add(fn)
        env = {f"_{i}": arg for i, arg in enumerate(args, 1)}
        def value(raw):
            s = simple(raw)
            if s == "rustbox_sys::VERSION":
                return s
            if s == "((*_1).0: &&[u8])":
                return env["_1"]
            if m := re.fullmatch(r"({closure@[^}]+}) { name: copy (_\d+) }", s):
                return (m[1], env[m[2]])
            if s in env:
                return env[s]
            if s in self.constants:
                return self.constants[s]
            if s.startswith("fn "):
                return s[3:]
            if s.startswith('b"') and s.endswith('"'):
                return s[2:-1].encode()
            if s.startswith('"') or s.startswith("ZeroSized: ") or s in ("true", "false", "()"):
                return {"true": True, "false": False, "()": None}.get(s, s)
            if re.fullmatch("[A-Z]\\w+", s):
                return s
            if re.fullmatch(r"\d+_(?:u8|usize|i32)", s):
                return int(s.split("_")[0])
            if m := re.fullmatch(r"\(\*(_\d+)\)(?:\[(\d+) of (\d+)\])?", s):
                v = env[m[1]]
                if m[2]:
                    if isinstance(v, tuple) and v and v[-1] in (TWO, MANY):
                        raise ValueError("symbolic tail indexed")
                    require(len(v) >= int(m[3]) > int(m[2]), True)
                    return v[int(m[2])]
                return v
            if m := re.fullmatch(r"\(\(\*(_\d+)\)\[(_\d+)\]\.(\d): .*\)", s):
                return env[m[1]][env[m[2]]][int(m[3])]
            if m := re.fullmatch(r"\(\(\((_\d+) as (Continue|Ok|Some)\)\.0: .*\)\.(\d): .*\)", s):
                require(env[m[1]][0], int(m[2] == "Some"))
                return env[m[1]][1][int(m[3])]
            if m := re.fullmatch(r"\(\((_\d+) as (Continue|Some|Err|Break)\)\.0: .*\)", s):
                tag, data = env[m[1]]
                require(tag, int(m[2] != "Continue"))
                return data
            if s.startswith(("(", "[")):
                return tuple(value(x) for x in s[1:-1].split(", "))
            if s.startswith("{closure@") and " { unknown: " in s:
                return value(s.split(" { unknown: ")[1][:-2])
            if s.startswith("core::option::Option::<Infallible>::None"):
                return (0, None)
            if m := re.fullmatch(r"([\w:]+)\((.*)\)", s):
                params = [value(x) for x in m[2].split(", ")]
                if m[1] in env:
                    return self.indirect(env[m[1]], *params)
                return self.call(fn, m[1], *params)
            raise ValueError((fn, raw, s))

        pc, visited = 0, set()
        while pc not in visited:
            visited.add(pc)
            if fn == "command":
                self.blocks.add(pc)
            for stmt in self.code[fn][pc]:
                if stmt.startswith("// DBG:"):
                    continue
                if stmt == "return;":
                    return env["_0"]
                if m := re.fullmatch(r"switchInt\((.*?)\) -> \[(.*), otherwise: bb(\d+)\];", stmt):
                    options = dict((int(a),int(b)) for a,b in re.findall(r"(\d+): bb(\d+)", m[2]))
                    x = value(m[1])
                    require(x is WRITE_ERRNO, False)
                    if isinstance(x, ExceptKey):
                        require(set(options) <= set(x.key if isinstance(x.key, tuple) else (x.key,)), True)
                    pc = options.get(x, int(m[3]))
                    break
                if m := re.fullmatch(r'assert\(((?:move|copy) _\d+), .*\) -> \[success: bb(\d+), unwind unreachable\];', stmt):
                    require(value(m[1]), True)
                    pc = int(m[2])
                    break
                if stmt.startswith("goto -> bb"):
                    pc = int(stmt[10:-1])
                    break
                expr, _, edge = stmt[:-1].partition(" -> [return: bb")
                if not re.fullmatch(r"drop\(_\d+\)", expr):
                    dest, rhs = expr.split(" = ", 1)
                    env[dest] = value(rhs.removesuffix(" -> unwind unreachable"))
                if edge:
                    pc = int(edge.split(",")[0])
                    break
            else:
                raise ValueError((fn, pc))
        raise ValueError(("loop", fn, pc))

    def call(self, caller, op, *args):
        a = args[0]
        if op == "PtrMetadata":
            if a is ONE:
                return ExceptKey(len(VERSION))
            if isinstance(a, tuple) and a and a[-1] is MANY:
                require(len(a) >= 3, True)
                return ExceptKey((0,1,2))
            return len(a)
        if op in ("Eq", "eq", "Lt"):
            require(WRITE_ERRNO in args, False)
            if isinstance(a, ExceptKey):
                require((op, args[1]), ("Eq", a.key))
                return False
            if a is ONE or isinstance(a, Mismatch):
                require(op == "eq" and args[1] in (b"--help", VERSION), True)
                return False
            return a < args[1] if op == "Lt" else a == args[1]
        if op == "binary_search_by_key":
            keys = [r[0] for r in a]
            i = bisect_left(keys, args[1])
            return (int(i == len(keys) or keys[i] != args[1]), i)
        if op == "split_first":
            if a and a[0] in (TWO, MANY):
                raise ValueError("symbolic tail consumed")
            return (1, (a[0], a[1:])) if a else (0, None)
        if op == "rsplit":
            return a.rsplit(b"/", 1)[-1]
        if op == "iter":
            return a
        if op == "any":
            predicate = args[1]
            if isinstance(predicate, str):
                predicate = (predicate.removeprefix("ZeroSized: "), None)
            return any(self.run(*predicate, item) for item in a)
        if op == "starts_with":
            return a.startswith(args[1])
        if op == "contains":
            return args[1] in a
        if op == "is_empty":
            return not a
        if op in ("next", "unwrap_or_default", "deref", "branch", "map_err"):
            return a
        if op == "ok_or":
            return (1-a[0], a[1] if a[0] else args[1])
        if op in ("ok", "branchOption"):
            return (1-a[0], a[1])
        if op == "is_ok":
            return a[0] == 0
        if op == "unwrap_or_else":
            require(a[0], 1)
            return a[1]
        if op == "discriminant":
            return a[0]
        if op in ("Ok", "Err", "Some"):
            return (int(op != "Ok"), a)
        if op == "from_residual":
            return a if caller == "dispatch_table" else (1, a)
        if op == "rustbox_sys::primitives::Sys::confine":
            self.calls.append(("confine", a))
            return (int(self.denied), "denied" if self.denied else "sys")
        if op == "exit":
            raise Exit(a)
        if op in ("true_false::help_text", "format_version"):
            return (op, args)
        if op == "rustbox_sys::primitives::Sys::write_stdout":
            require(a, "sys")
            self.calls.append(("stdout", args[1]))
            return (int(self.fail_write), WRITE_ERRNO)
        if op == "format_error":
            return args
        if op == "rustbox_sys::primitives::Sys::write_stderr":
            require(a, "sys")
            self.calls.append(("stderr", args[1]))
            return (int(self.diag_failed), WRITE_ERRNO)
        if op == "rustbox_sys::write_fd":
            self.calls.append((op, *args))
            return (int(self.status is NONZERO), "error")
        if op in ("sum::run", "locate", "updatedb"):
            self.calls.append((op, a))
            return (int(self.status is NONZERO), "error")
        if op in FUNCTIONS:
            return self.run(op, *args)
        raise ValueError((caller, op, args))

    def indirect(self, fn, *args):
        if fn in ("ports::filesystem", "ports::run"):
            return self.run(fn.removeprefix("ports::") if fn.endswith("filesystem") else fn, *args)
        self.calls.append((fn, *args))
        if fn.startswith("ports::true_false::"):
            return self.run(fn.split("::")[-1], *args)
        if len(args) == 3:
            return self.status
        return (int(self.status is NONZERO), "error")

    def replay(self, argv, status=0, denied=False, fail_write=False, diag_failed=True):
        self.diag_failed = diag_failed
        self.calls, self.status, self.denied, self.fail_write = [], status, denied, fail_write
        try:
            tag, _ = self.run("primitives", argv)
            return self.calls, ("return", tag)
        except Exit as e:
            return self.calls, ("exit", e.args[0])


def installed():
    names, = re.findall(r"for cmd in (.*?); do ln -sf rustbox-primitives ", (root/"Makefile").read_text())
    return shlex.split(names)


# Expected family, access, handler and names. A dash denotes no family
# or a Result handler responsible for its own confinement.
SPEC = """
- - clocks::run hwclock ntpdig
- - console_more::run cal clear column gpgv hexdump man ncal nroff reset rev script utmpdump uuidgen uuidparse vi xxd
- - ip::links::links bridge ethtool tc
- - mounts::handoff pivot_root switch_root
- - pr_pidof pidof
- - process_more::run capsh dmidecode efibootmgr efivar fuser getcap iostat keyctl lsns mcookie pmap renice rfkill rsync run-parts setcap setpriv setsid time top wdctl
- - storage_more::run blkdiscard blockdev dumpe2fs e2label fallocate findfs lsusb mdev partx zramctl
encode NamedInputs ports::base_codec::run base32 base64 basenc
env - ev_{} blkid flock hostid ip ldconfig ldd logname lsof nft pinky ss ssh ssh-keygen uptime users watch which who wipefs
env - fetch::run curl wget
env - lookup::run dig host nslookup
env - partitions::run fdisk sfdisk
env - peer::run nc ping
env - processes::run pgrep pkill ps pstree
env - run_{} getconf hostname
env - scheduler::run chrt ionice nsenter prlimit taskset unshare
env - {} locate updatedb
env Date ports::{}::run date
env Env ports::findutils::run_xargs_applet xargs
env Env ports::{}::run chroot env nice nohup timeout
env Identity ports::{}::run groups id whoami
env NamedInputs ports::{}::run stty
env Output ports::true_false::run_{} false true
env Output ports::ul_getopt::run getopt
env Output ports::{}::run expr printenv
env Predicate ports::test_applet::run test
env Predicate ports::test_applet::run_bracket [
env Processors ports::{}::run nproc
env Search ports::file_cmd::run_{} file
env Search ports::findutils::run_find_applet find
env Signal ports::{}::run kill
env Sleep ports::{}::run sleep
env TerminalName ports::{}::run tty
env Uname ports::uname_arch::run_{} arch uname
fs - fs_{} dmesg findmnt free lsblk lscpu lsmem lspci mount mountpoint stat sysctl umount vmstat
fs - resolve::run readlink realpath
fs - run_path_part basename dirname
fs - swap::run mkswap swapoff swapon
fs - volume::run fsfreeze fstrim losetup
fs Metadata ports::{}::run pathchk pwd
fs NamedInputs ports::acl_tools::run_{} chacl getfacl setfacl
fs NamedInputs ports::attr_tools::run_{} attr getfattr setfattr
fs NamedInputs ports::chown_common::run_{} chgrp chown
fs NamedInputs ports::install::run ginstall
fs NamedInputs ports::ls::run_ls dir ls vdir
fs NamedInputs ports::{}::run chmod cp df dircolors du install link ln mkdir mkfifo mknod mktemp mv rm rmdir shred sync touch truncate unlink
hash - sum::run sum
hash NamedInputs ports::cksum::run_applet b2sum cksum md5sum sha1sum sha224sum sha256sum sha384sum sha512sum
text - ends::run head tail
text - pager::run less more
text - tx_{} cat comm csplit cut factor fmt join od paste pr ptx shuf sort tr tsort uniq wc
text Dd ports::{}::run dd
text NamedInputs ports::{}::run expand fold nl numfmt split tac unexpand
text Output ports::{}::run echo printf seq yes
text Tee ports::{}::run tee
"""
CASES = ((), (ONE,), (b"--help",), (VERSION,), (TWO, TWO), (MANY, MANY, MANY),
         *((Mismatch(i),) for i in range(len(VERSION))))


def scenarios(member, family, access, fn):
    name = ("install" if member == "ginstall" else member).encode()
    port = access != "-"
    for args in CASES:
        calls = [("confine", access), (fn, name, args, "sys")] if port else [(fn, name, args)]
        if fn in ("sum::run", "locate", "updatedb"):
            calls = [(fn, args)]
        if member in ("findfs", "blockdev", "switch_root", "pivot_root") and args == CASES[3]:
            calls = [("rustbox_sys::write_fd", 1, "rustbox_sys::VERSION")]
        for grouped in range(1 + (family != "-")):
            tail = ((member.encode(),) if grouped else ()) + args
            key = "rustbox-"+family if grouped else member
            for outer in ((), (b"/bin/rustbox-primitives",)):
                argv = outer + (("/usr/bin/"+key).encode(),) + tail
                for mode in range(2+port):
                    extra, case = [], ("port" if port else "result", mode)
                    if member in ("true", "false") and mode != 2:
                        info = args in CASES[2:4]
                        case = (member, info, mode)
                        if info:
                            payload = (("true_false::help_text", (name, member == "true")) if args == CASES[2]
                                       else ("format_version", ('"'+member+'"', ('"Jim Meyering"',))))
                            extra.append(("stdout", payload))
                            if mode:
                                extra.append(("stderr", (name, (1, WRITE_ERRNO), b"write error")))
                    yield argv, mode, case, calls[:1] if mode == 2 else calls + extra, policy(member, bool(args))


def policy(name, has_args):
    # The six option-sensitive profiles have separate probes.
    if name in ("hostname", "dmesg", "find", "ip", "hwclock", "ntpdig"):
        return None
    for mode, members in POLICIES.items():
        if name in members:
            return mode
    if name in ("nice", "mount", "umount", "fstrim", "fsfreeze", "losetup", "swapon", "swapoff"):
        if has_args:
            return "Niceness" if name == "nice" else "Mount"
    return "Ordinary"


POLICIES = {
    "Signal": {"kill","pkill"}, "Network": {"nft"}, "ChangeRoot": {"chroot"},
    "Priority": {"renice"}, "BootRoot": {"switch_root"}, "FileCaps": {"setcap"},
    "Mount": {"pivot_root","blkdiscard"}, "DeviceNode": {"mknod","mdev"},
    "Transfer": {"cp","mv"},
    "Ownership": {"install","ginstall","chown","chgrp"},
    "Execute": set("run-parts setsid setpriv time script capsh watch unshare nsenter taskset chrt ionice prlimit flock xargs env nohup timeout".split()),
}


def option_profiles(m):
    # Keep empty operands distinct from an empty argument list.
    for prefix in ((), (b"rustbox-env",), (b"rustbox-primitives",), (b"rustbox-primitives", b"rustbox-env")):
        cmd = (*prefix, b"hostname")
        for name in (b"", b"-", b"local", b"\xff", b"--", b"-f", b"--help"):
            expected = "Hostname" if name == b"-" or not name.startswith(b"-") else "Ordinary"
            require(m.run("primitives_startup", (*cmd, name)), expected)
            require(m.run("primitives_startup", (*cmd, name, b"--")), "Hostname" if name == b"--" else expected)
            require(m.run("primitives_startup", (*cmd, b"--", name)), "Hostname")
        for args in ((), (b"a", b"b"), (b"a", b"--", b"b")):
            require(m.run("primitives_startup", cmd + args), "Ordinary")
    samples = {
        "dmesg": ("KernelLog", ("", "-r"), ("-Flog", "--file=out", "-r -F path")),
        "ip": ("Network", ("addr add", "link set", "route del"), ("", "show", "addr local")),
        "find": ("Execute", (". -exec", "-ok", "-okdir", "-execdir"), ("", "-print", "-execx")),
        "ntpdig": ("Clock", ("-S", "--step"), ("", "host", "-s")),
        "hwclock": ("Clock", ("--hctosys", "--systohc", "-s", "-uw"), ("", "-r", "sw")),
    }
    for member, (profile, enabled, other) in samples.items():
        for case in enabled + other:
            argv = (member.encode(), *case.encode().split())
            require(m.run("primitives_startup", argv), profile if case in enabled else "Ordinary")


def observations(m):
    # Keep one result per distinct ABI path only after all traces agree.
    names, outcomes, count = [], {}, 0
    for line in SPEC.strip().splitlines():
        family, access, handler, *members = line.split()
        for member in members:
            names.append(member)
            fn = handler.format(member.replace("-", "_"))
            for argv, mode, case, calls, expected in scenarios(member, family, access, fn):
                if mode == 0 and expected:
                    require((member, m.run("primitives_startup", argv)), (member, expected))
                events, outcome = m.replay(argv, NONZERO if mode else 0, mode == 2, mode == 1)
                require(events, calls)
                if events and events[-1][0] == "stderr":
                    require(m.replay(argv, NONZERO, False, True, False), (events, outcome))
                require(outcomes.setdefault(case, outcome), outcome)
                count += 1
    require(sorted(names+["rustbox-"+x for x in "fs text env hash encode".split()]), sorted(installed()))
    require(any(k == b"ginstall" for k, *_ in m.constants["FS_PORTS"]), False)
    require(FUNCTIONS - m.seen, set())
    return outcomes, count


def definitions(rows):
    def term(*key):
        kind, status = rows[key]
        if kind == "return":
            return ("ok", "error")[status]
        return "passthrough" if status is NONZERO else f"immediate {status}"

    def bools(name, output):
        return f"(if failed then {term(name,output,1)} else {term(name,output,0)})"
    def info(name):
        return f"(if info then {bools(name,True)} else {bools(name,False)})"
    return f"""
def normal (bad : Bool) := if bad then {term('result',1)} else {term('result',0)}
def deny := {term('port',2)}
def port (rc : Nat) := if rc = 0 then {term('port',0)} else {term('port',1)}
def boolean (truth info failed : Bool) := if truth then {info('true')} else {info('false')}
"""


def validate(arch, out):
    deps = out/"build"/(arch+"-unknown-linux-musl/release/deps")
    path, = [p for p in deps.glob("rustbox_primitives-*.mir") if "fn primitives(" in p.read_text()]
    sys, = deps.glob("rustbox_sys-*.mir")
    text = sys.read_text()
    for name, op in (("stream::exit", "_exit(move _1) -> unwind unreachable;"),
                     ("write_stdout", "write_all(const 1_i32, move _2) -> [return: bb1, unwind unreachable];"),
                     ("write_stderr", "write_all(const 2_i32, move _2) -> [return: bb1, unwind unreachable];")):
        body, = re.findall(r"^fn (?:primitives::<impl [^\n]+>::)?"+name+r"\([^\n]+\n(.*?)^}", text, re.M|re.S)
        require(instructions(body), [["_0 = "+op]] + ([] if name=="stream::exit" else [["return;"]]))
    m = Machine(load(path))
    option_profiles(m)
    rows, count = observations(m)
    template = (here/"PortPaths.lean.in").read_text()
    names = re.findall(r"^theorem (\w+)", template, re.M)
    prefix = (out/(arch+"-copy-status.lean")).read_text() + "\nnamespace CRT\n"
    prefix += (out/(arch+"-abi.lean")).read_text().removeprefix("import Std") + "\nend CRT\n"
    require(len(names), 7)
    proof = out/(arch+"-ports.lean")
    proof.write_text(re.sub(r"^#print axioms .*\n", "", prefix, flags=re.M) +
                     template.replace("-- OUTCOMES", definitions(rows)) +
                     "".join("#print axioms "+n+"\n" for n in names)+"end Checked\n")
    check_lean(proof, names)
    print(arch, count, "dispatch paths and",len(names),"exit theorems checked")
    regression(arch, out, m, rows, template)


def regression(arch, out, m, rows, template):
    # Replay changed calls independently of the graph snapshots. Check the
    # precise observation for each before asking Lean to reject the claim.
    def change(name, old, new, argv, status=0):
        (block, i), = [(b, i) for b in m.code[name] for i, s in enumerate(b) if old in s]
        orig = block[i]
        block[i] = orig.replace(old, new)
        changed = Machine(m.code).replay(argv, status)
        block[i] = orig
        return changed

    events, _ = change("FS_PORTS::promoted[0]", "ports::cp::run as", "ports::mv::run as", (b"cp",))
    require(events[1][0], "ports::mv::run")
    require(events == m.replay((b"cp",))[0], False)
    # The old alias bug reached the right handler with the wrong profile.
    alias = (b"rustbox-fs", b"ginstall")
    require(m.run("primitives_startup", alias), "Ownership")
    require(m.code["command"][21][-1], "switchInt(move _23) -> [0: bb26, otherwise: bb22];")
    m.code["command"][21][-1] = "goto -> bb26;"
    require(m.run("primitives_startup", alias), "Ordinary")
    m.code["command"][21][-1] = "switchInt(move _23) -> [0: bb26, otherwise: bb22];"
    broken = rows.copy()
    _, broken["port",1] = change("invoke", "exit(move _11)", "exit(const 0_i32)", (b"cp",), NONZERO)
    _, broken["true",False,0] = change("run_true", "const true", "const false", (b"true",))
    bad = out/(arch+"-ports-negative.lean")
    source = ("import Std\nnamespace Checked\n" + template[template.index("inductive Termination"):template.index("def finishPort")]
              + template[template.index("theorem portNonzero"):template.index("theorem boolStatus")] + "end Checked\n")
    bad.write_text(source.replace("-- OUTCOMES", definitions(broken)))
    r = subprocess.run(["lean", "-j2", str(bad)], capture_output=True, text=True, timeout=120)
    bad.with_suffix(".log").write_text(r.stdout+r.stderr)
    errors = re.findall(r"\.lean:(\d+):\d+: error: Tactic .decide.", r.stdout)
    targets = [str(i+1) for i, line in enumerate(bad.read_text().splitlines()) if "by decide" in line]
    require((r.returncode, r.stderr, r.stdout.count("error:"), errors), (1, "", 2, targets))
    print(arch, "changed handler, alias policy, discarded failure and inverted true rejected")


def command_contract(arch, files, out):
    """Check both error exits and every alias decision before inventory."""
    path, = [p for p in files if p.name.startswith("rustbox_primitives-") and "fn command(" in p.read_text()]
    m = Machine(load(path))
    rows, tail = [], (object(), object())
    for family in (b"rustbox-env", b"rustbox-fs"):
        require(m.run("command", (), family), (1, '"missing command"'))
        require(m.run("command", (family,), family), (1, '"missing applet name"'))
        for grouped in (False, True):
            for name in (b"other", b"ginstall"):
                invocation = (family, name) if grouped else (b"/bin/"+name,)
                tag, (selected, rest) = m.run("command", invocation+tail, family)
                require((tag, rest), (0, tail))
                require(selected in (name, b"install"), True)
                rows.append(str(selected == b"install").lower())
    require(m.blocks, set(range(len(m.code["command"]))) - {4})
    require(m.code["command"][4], ["unreachable;"])
    proof = out/(arch+"-command.lean")
    proof.write_text("""import Std
namespace Checked
def aliases : List Bool := [""" + ", ".join(rows) + """]
def selectCommand (fs grouped alias : Bool) (original : String) (tail : List String) :=
  let change := aliases[4 * fs.toNat + 2 * grouped.toNat + alias.toNat]?.getD false
  (if change then "install" else original, tail)

theorem commandSelection (fs grouped : Bool) (name : String) (tail : List String) :
    selectCommand fs grouped (name == "ginstall") name tail =
      (if fs && name == "ginstall" then "install" else name, tail) := by
  cases fs <;> cases grouped <;> cases h : (name == "ginstall") <;> rfl
#print axioms commandSelection
end Checked
""")
    check_lean(proof, ["commandSelection"])
    (line, sig), = [(i, s) for i, s in enumerate(path.read_text().splitlines(), 1) if s.startswith("fn command(")]
    return {(path.name, line, sig): ("port_paths", "commandSelection")}
