"""Metadata, file type decisions and returning libc calls in PID 1's ABI.
Trust rustc, the release declarations, Result, cvt (checked in open_options),
and abstract returning callees. Closure dependencies are checked, never counted.
"""
import re
from json import dumps

from values import bodies, check_lean, here, instructions
from sys_calls import check, lowered, plan

fields = {"mode": "u32", "uid": "u32", "gid": "u32", "dev": "u64",
          "ino": "u64", "nlink": "u64", "len": "u64"}
types = {"is_dir": 4, "is_file": 8, "is_symlink": 10}
end = " -> [return: bb{}, unwind unreachable];"
error = "core::result::Result"
# libc adapters returning the raw value or discarding it on success.
policies = {
    "dup_cloexec_min": (("i32", "i32"), "i32", "libc::fcntl", 1, "1030_i32", 2),
    "inotify_open_nonblock_cloexec": ((), "i32", "libc::inotify_init1", "526336_i32"),
    "create_session": ((), "i32", "libc::setsid"),
    "wait_for_pid": (("i32", "&mut i32", "i32"), "i32", "libc::waitpid", 1, 2, 3),
    "open_raw": (("&CStr", "i32"), "i32", "open64", 1, 2, "0_u32"),
    "kill_process": (("i32", "i32"), "()", "libc::kill", 1, 2),
    "flock_exclusive_nonblock": (("i32",), "()", "libc::flock", 1, "6_i32"),
    "disable_ctrl_alt_del": ((), "()", "libc::reboot", "0_i32"),
    "dup2_to": (("i32", "i32"), "()", "libc::dup2", 1, 2),
    "close_fd": (("i32",), "()", "libc::close", 1),
}


def layout(path):
    libc, = (path.parent.parent / "declarations").glob("libc-*.rs")
    raw, = re.findall(r"pub struct stat \{([^}]+)\}", libc.read_text())
    check("pub struct winsize {\n    pub ws_row: c_ushort,\n    pub ws_col: c_ushort," in libc.read_text(),
          "winsize rows/columns")
    return [re.fullmatch(r"(?:pub )?(\w+): .+,", s.strip())[1] for s in raw.splitlines() if s.strip()]


def slot(op, reg, ty):
    m = re.fullmatch(rf"_{reg} = copy \(\(\(\*_1\)\.0: libc::stat\)\.(\d+): {ty}\);", op)
    check(m, op)
    return int(m[1])


def metadata(arch, name, g, sig, proof):
    ty = fields[name]
    check(sig == f"(_1: &Metadata) -> {ty} {{", sig)
    inner = "i64" if name == "len" else "u32" if name == "nlink" and arch == "aarch64" else ty
    tail = ["_0 = move _2 as u64 (IntToInt);"] if inner != ty else []
    check(len(g) == 1 and g[0][1:] == tail + ["return;"], g)
    i = slot(g[0][0], 2 if tail else 0, inner)
    key = "st_size" if name == "len" else "st_" + name
    # i64 -> u64 is bit preserving. ARM nlink widens from 32 to 64 bits.
    bits = inner[1:]
    ext = "BitVec.zeroExtend 64 " if bits == "32" and ty == "u64" else ""
    return (f"theorem {proof} (row : String → BitVec {bits}) : "
            f'{ext}(projection statFields {i} row) = {ext}(row "{key}") := by rfl\n')


def mask(g):
    check(len(g) == 2 and g[0] == ["_3 = Metadata::mode(move _1)" + end.format(1)]
          and len(g[1]) == 3 and g[1][2] == "return;", g)
    m = re.fullmatch(r"_2 = BitAnd\(move _3, const (\d+)_u32\); _0 = Eq\(move _2, const (\d+)_u32\);",
                     " ".join(g[1][:2]))
    check(m, g)
    return f"masked {m[1]} {m[2]}"


def path_kind(name, g, closures, proof):
    callee = re.fullmatch(r"_2 = (symlink_metadata|fs::metadata)::<&Path>\(move _1\)" + re.escape(end.format(1)), g[0][0])
    token, = re.findall(r"(?<=is_ok_and::<)(\{closure@[^}]+\})", g[1][0])
    check(callee and g == [[g[0][0]], [
        f"_0 = {error}::<Metadata, io::Error>::is_ok_and::<{token}>(move _2, const ZeroSized: {token})" + end.format(2)
    ], ["return;"]], g)
    check(closures[token] == [["_3 = &_2;", f"_0 = Metadata::{name}(move _3)" + end.format(1)], ["return;"]], name)
    follows = str(callee[1] == "fs::metadata").lower()
    expected = str(name != "is_symlink").lower()
    return (f"theorem {proof} (lookup : Bool → Option (BitVec 32)) :\n"
            f"  (lookup {follows}).any test_{name} = (lookup {expected}).any (kind {types[name]}) := by\n"
            f"  cases lookup {expected} <;> simp [init_meta_{name}]\n")


def boundary(name, g, sig, closures, proof):
    inputs, ret, target, *args = policies[name]
    params = ", ".join(f"_{i}: {ty}" for i, ty in enumerate(inputs, 1))
    check(sig == f"({params}) -> {error}<{ret}, io::Error> {{", sig)
    n = len(inputs)
    discard = ret == "()"
    reg = n + 1 + discard
    offset = int(name == "open_raw")
    prefix = ["_5 = &raw mut (*_2);"] if name == "wait_for_pid" else []
    if offset:
        check(g[0] == ["_4 = CStr::as_ptr(move _1)" + end.format(1)], name)
    call = g[offset][-1]
    check(g[offset][:-1] == prefix and call.startswith(f"_{reg} = ") and call.endswith(end.format(offset+1)), name)
    raw = call[len(f"_{reg} = "):-len(end.format(offset+1))]
    if offset:
        check(raw.startswith("open64(move _4, "), raw)
        raw = raw.replace("move _4,", "move _1,", 1)
    elif prefix:
        check(raw == "libc::waitpid(move _1, move _5, move _3)", raw)
        raw = raw.replace("move _5", "move _2")
    actual, slots = lowered([["_0 = " + raw + end.format(1)], ["return;"]], n, False)
    dst = reg-1 if discard else 0
    rest = [[f"_{dst} = cvt(move _{reg})" + end.format(offset+2)]]
    if discard:
        token, = re.findall(r"(?<=map::<\(\), )(\{closure@[^}]+\})", g[2][0])
        check(closures[token] == [["return;"]], token)
        rest.append([f"_0 = {error}::<i32, io::Error>::map::<(), {token}>(move _{dst}, const ZeroSized: {token})" + end.format(3)])
    check(g[offset+1:] == rest + [["return;"]], name)
    names = [f"a{i+1}" for i in range(n)]
    params = f" ({' '.join(names)} : Nat)" if names else ""
    wrap = "(fun _ => ())" if discard else "id"
    return (f"theorem {proof} {{S : Type}} (call : String → List Value → Sample S){params} :\n"
            f"  converted {wrap} (invoke call {dumps(actual)} [{', '.join(names)}] {plan(slots, True)}) =\n"
            f"  resultOf {wrap} (call {dumps(target)} {plan(args, False)}) := resultOf_eq _ _\n")


def validate(arch, files, out):
    files = tuple(files)
    path, = [p for p in files if p.name.startswith("rustbox_init_abi-")]
    text = path.read_text()
    closures = {}
    for _, sig, body in bodies(text):
        token = re.search(r"\(_1: (\{closure@[^}]+\}), _2: (?:Metadata|i32)\) -> (?:bool|\(\)) \{", sig)
        if token:
            check(token[1] not in closures, sig)
            closures[token[1]] = instructions(body)
    names = layout(path)
    source = (here / "sys_calls.lean.in").read_text()
    source += (here / "Words.lean.in").read_text().split("abbrev B :=")[0]
    source += (here / "sys_init.lean.in").read_text() + f"def statFields : List String := {dumps(names)}\n"
    hits, proofs, pairs = pair_closures(files)
    source += pairs
    late = ""
    abi = (path.parent.parent / "declarations" / path.with_suffix(".rs").name).read_text()
    cmd, = re.findall(r"pub struct Command \{([^}]+)\}", abi)
    check(re.findall(r"(\w+): ", cmd)[3] == "stdio" and "pub struct Metadata(c::stat);" in abi, "init layouts")
    for pos, sig, body in bodies(text):
        name, _, params = re.sub(r"<impl at crates/rustbox-init-abi/src/[^>]+>::", "", sig[3:]).partition("(")
        params = "(" + params
        if "closure" in name:
            continue
        g = instructions(body)
        proof = "init_" + name.replace("::", "_")
        if name in ("io::try_clone", "net::socket", "net::accept"):
            _, theorem = descriptor(name, params, g, proof)
            source += theorem
            if name == "net::socket":
                bad = instructions(body.replace("524288_i32", "0_i32"))
                flag, _ = descriptor(name, params, bad, proof)
                source += (f"theorem missing_cloexec : (1 : BitVec 32) ||| {flag} ≠ "
                           "1 ||| 0x80000 := by decide\n")
                proofs.append("missing_cloexec")
        elif name in policies:
            source += boundary(name, g, params, closures, proof)
        elif name in ("fs::exists", "fs::is_absolute", "fs::is_empty", "process::success",
                      "io::raw_os_error", "dup2_inheritable"):
            source += decision(name, params, g, proof)
        elif name in ("net::bind", "net::connect"):
            output = local(name, params, g, proof)
            if not output:
                continue
            ty, term = output
            proof += "_" + ty
            source += term
        elif name in ("process::stdin", "process::stdout", "process::stderr"):
            source += stdio(name, params, g, proof)
        elif name.startswith("fs::") and params.startswith("(_1: &Metadata)"):
            item = name[4:]
            proof = "init_meta_" + item
            if item in fields:
                source += metadata(arch, item, g, params, proof)
                if item == "uid":
                    old, new = names.index("st_uid"), names.index("st_gid")
                    bad = instructions(body.replace(f".{old}: u32", f".{new}: u32"))
                    actual = slot(bad[0][0], 0, "u32")
                    source += (f"theorem uid_is_not_gid : projection statFields {actual} "
                               '(fun name => name == "st_uid") ≠ true := by decide\n')
                    proofs.append("uid_is_not_gid")
            elif item in types:
                check(params == "(_1: &Metadata) -> bool {", sig)
                source += (f"def test_{item} := {mask(g)}\n"
                           f"theorem {proof} (m : BitVec 32) : test_{item} m = kind {types[item]} m := by\n"
                           f"  unfold test_{item} kind masked\n  rw [typeBits]; rfl\n")
                if item == "is_dir":
                    bad = mask(instructions(body.replace("61440_u32", "16384_u32")))
                    source += f"theorem socket_is_not_directory : {bad} 49152 ≠ kind 4 49152 := by decide\n"
                    proofs.append("socket_is_not_directory")
            elif item == "modified":
                check(params == f"(_1: &Metadata) -> {error}<SystemTime, io::Error> {{" and len(g) == 2
                      and g[0][2:] == ["_2 = SystemTime::from_parts(move _3, move _4)" + end.format(1)]
                      and g[1] == [f"_0 = {error}::<SystemTime, io::Error>::Ok(move _2);", "return;"], g)
                sec, ns = [slot(g[0][i], i+3, "i64") for i in range(2)]
                source += (f"theorem {proof} {{T : Type}} (build : Int → Int → T) (row : String → Int) :\n"
                           f"  some (build (projection statFields {sec} row) (projection statFields {ns} row)) =\n"
                           '  some (build (row "st_mtime") (row "st_mtime_nsec")) := by rfl\n')
            else:
                continue
        elif name.startswith("fs::") and name[4:] in types and params == "(_1: &Path) -> bool {":
            late += path_kind(name[4:], g, closures, proof)
        else:
            continue
        hits[path.name, text.count("\n", 0, pos)+1, sig] = "sys_init", proof
        proofs.append(proof)
    check(len(hits) == 47 and len(set(proofs)) == 50, proofs)
    dest = out / (arch + "-sys-init.lean")
    dest.write_text(source + late + "".join(f"#print axioms {n}\n" for n in proofs) + "end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "system and init ABI contracts and three disagreement witnesses")
    return hits


def stdio(name, params, g, proof):
    index = ("stdin", "stdout", "stderr").index(name[9:])
    ty = "Stdio" if index else "impl Into<Stdio>"
    check(params == f"(_1: &mut Command, _2: {ty}) -> &mut Command {{", params)
    if index == 0:
        check(g[0] == ["_4 = <impl Into<Stdio> as Into<Stdio>>::into(move _2)" + end.format(1)], g)
        g = g[1:]
    source = "copy _2" if index else "move _4"
    m = re.fullmatch(r"drop\(\(\(\*_1\)\.3: \[core::option::Option<process::Stdio>; 3\]\)\[(\d+) of (\d+)\]\)" +
                     re.escape(end.format(1 if index else 2)), g[0][1])
    check(m and int(m[1]) < int(m[2]) <= 3, g)
    slot = f"((*_1).3: [core::option::Option<process::Stdio>; 3])[{m[1]} of {m[2]}]"
    check(g == [[f"_3 = Option::<Stdio>::Some({source});", g[0][1]],
                [f"{slot} = move _3;", "_0 = copy _1;", "return;"]], g)
    slots = ["a", "b", "c"]
    old, slots[index] = slots[index], "some v"
    return (f"theorem {proof} {{A R : Type}} (close : Option A → R) (a b c : Option A) (v : A) :\n"
            f"  selectFd close [a,b,c] {m[1]} v = (close {old}, [{', '.join(slots)}]) := by rfl\n")


def local(name, params, g, proof):
    res = re.fullmatch(r"\(_1: &str\) -> core::result::Result<(UnixListener|UnixDatagram|File), io::Error> \{", params)
    if not res:
        return
    ty = res[1]
    listen = str(name == "net::bind").lower()
    kind = 2 if ty == "UnixDatagram" else 1
    reg = int(ty != "File") * 2
    call = re.fullmatch(rf"_{reg} = local\(move _1, const (\d+)_i32, const (true|false)\)" + re.escape(end.format(1)), g[0][0])
    tail = [[f"_0 = {error}::<File, io::Error>::map::<{ty}, fn(File) -> {ty} {{{ty}}}>(move _2, {ty})" + end.format(2)]] if reg else []
    check(call and g == [[g[0][0]], *tail, ["return;"]], g)
    impl = f"op path {call[1]} {call[2]}"
    spec = f"op path {kind} {listen}"
    head = f"theorem {proof}_{ty} {{E : Type}} (op : Nat → Nat → Bool → E ⊕ Nat) (path : Nat)"
    if not reg:
        return ty, f"{head} : {impl} = {spec} := by rfl\n"
    return ty, (f"{head} (wrap : Nat → Nat) :\n"
                f"  mapSocket wrap ({impl}) = socketResult wrap ({spec}) := socketResult_eq _ _\n")


def pair_closures(files):
    path, = [p for p in files if p.name.startswith("rustbox_sys-")]
    text = path.read_text()
    times = ("files::utimensat_path#0#0", "attributes::touch_time#0#0")
    clocks = ("primitives::clock_realtime_timespec#0", "primitives::clock_getres_id#0")
    hits, proofs, source = {}, [], ""
    for pos, sig, body in bodies(text):
        name = re.sub(r"<impl at [^>]+>::", "", sig[3:].split("(")[0])
        name = re.sub(r"::\{closure#(\d+)\}", r"#\1", name)
        if name not in times + clocks + ("descriptor_names#2", "terminal::size#0", "transfer::net_poll_fds#0"):
            continue
        proof = "sys_" + re.sub(r"::|#", "_", name)
        g = instructions(body)
        if name in clocks:
            m = re.fullmatch(r"_0 = copy _2\[([01]) of ([12])\];", g[0][0])
            check(sig.endswith("_2: [(i64, i64); 2]) -> (i64, i64) {") and m and int(m[1]) < int(m[2])
                  and g == [[g[0][0], "return;"]], sig)
            rhs = ("now", "resolution")[clocks.index(name)]
            source += f"theorem {proof} (now resolution : Int × Int) : [now,resolution][{m[1]}]! = {rhs} := by rfl\n"
        else:
            if name == "transfer::net_poll_fds#0":
                check(g == [["_3 = copy ((*_2).0: i32);", "_4 = copy ((*_2).1: i16);",
                             "_0 = pollfd { fd: copy _3, events: copy _4, revents: const 0_i16 };", "return;"]], sig)
                source += (f"theorem {proof} (fd events old : Int) : "
                           "((fd,events,old).1, (fd,events,old).2.1, (0 : Int)) = (fd,events,0) := by rfl\n")
            else:
                width = "i64" if name in times else "u16" if name == "terminal::size#0" else "u32"
                base = "(*_2)" if name == "descriptor_names#2" else "_2"
                def index(r):
                    m = re.fullmatch(rf"_{r} = copy \({re.escape(base)}\.([01]): {width}\);", g[0][r-3])
                    check(m, sig)
                    return int(m[1])+1
                a, b = index(3), index(4)
                result = "timespec { tv_sec: copy _3, tv_nsec: copy _4 }" if name in times else "(move _3, move _4)"
                check(g == [[*g[0][:2], f"_0 = {result};", "return;"]], sig)
                source += (f"theorem {proof} (x y : Int) : "
                           f"((x,y).{a}, (x,y).{b}) = (x,y) := by rfl\n")
        hits[path.name, text.count("\n", 0, pos)+1, sig] = "sys_init", proof
        proofs.append(proof)
    check(len(hits) == 7, proofs)
    return hits, proofs, source


def decision(name, sig, g, proof):
    head = f"theorem {proof} "
    if name.startswith("fs::"):
        check(sig == "(_1: &Path) -> bool {", name)
        if name == "fs::exists":
            check(g == [["_3 = fs::metadata::<&Path>(move _1)" + end.format(1)],
                        ["_2 = &_3;", f"_0 = {error}::<Metadata, io::Error>::is_ok(move _2)" + end.format(2)],
                        ["drop(_3)" + end.format(3)], ["return;"]], name)
            return head + "(m : Option Nat) : m.isSome = true ↔ ∃ mode, m = some mode := by cases m <;> simp\n"
        check(g[0][0] == "_2 = &((*_1).0: [u8]);" and g[1:] == [["return;"]], g)
        if name == "fs::is_absolute":
            m = re.fullmatch(r'_3 = const b"(.)" as &\[u8\] \(PointerCoercion\(Unsize, Implicit\)\);', g[0][1])
            check(m and g[0][2:] == ["_0 = core::slice::<impl [u8]>::starts_with(move _2, move _3)" + end.format(1)], name)
            return head + (f"(p : List Nat) : [{ord(m[1])}].isPrefixOf p = true ↔ "
                           "p.head? = some 47 := by cases p <;> simp [List.isPrefixOf] <;> grind\n")
        check(g[0][1:] == ["_0 = core::slice::<impl [u8]>::is_empty(move _2)" + end.format(1)], name)
        return head + "(p : List Nat) : p.isEmpty = true ↔ p = [] := by simp\n"
    if name == "io::raw_os_error":
        check(sig == "(_1: &io::Error) -> Option<i32> {" and g == [[
            "_3 = copy ((*_1).0: i32);", "_2 = Ne(move _3, const 0_i32);", "_4 = copy ((*_1).0: i32);",
            "_0 = core::bool::<impl bool>::then_some::<i32>(move _2, move _4)" + end.format(1)], ["return;"]], name)
        return head + "(e : Int) : (if e != 0 then some e else none) = (if e = 0 then none else some e) := by simp [ite_not]\n"
    if name == "process::success":
        check(sig == "(_1: &Status) -> bool {" and g == [["_2 = copy ((*_1).0: i32);",
              "_0 = Eq(move _2, const 0_i32);", "return;"]], name)
        return head + "(s : Int) : (s == 0) = true ↔ s = 0 := by simp\n"
    check(sig == f"(_1: i32, _2: i32) -> {error}<(), io::Error> {{" and g == [
        ["_3 = Eq(copy _1, copy _2);", "switchInt(move _3) -> [0: bb2, otherwise: bb1];"],
        ["_0 = clear_cloexec(move _2)" + end.format(3)], ["_0 = dup2_to(move _1, move _2)" + end.format(3)], ["return;"]], name)
    return head + ("{R : Type} (clear : Int → R) (dup : Int → Int → R) (a b : Int) :\n"
                   "  (if a == b then clear b else dup a b) = (if a = b then clear a else dup a b) := by simp; split <;> simp_all\n")


def descriptor(name, params, g, proof):
    # Close-on-exec must be requested in the allocating syscall.
    accept = name == "net::accept"
    if accept:
        start, reg, args = 4, 2, "_1: &UnixListener"
        check(g[:2] == [["_4 = copy (((*_1).0: io::File).0: i32);",
                         "_5 = null_mut::<sockaddr>()" + end.format(1)],
                        ["_6 = null_mut::<u32>()" + end.format(2)]], g)
        flag = re.fullmatch(r"_3 = accept4\(move _4, move _5, move _6, const (\d+)_i32\)" + re.escape(end.format(3)), g[2][0])
        check(len(g[2]) == 1, g)
    elif name == "net::socket":
        start, reg, args = 2, 3, "_1: i32, _2: i32"
        flag = re.fullmatch(r"_5 = BitOr\(copy _2, const (\d+)_i32\);", g[0][0])
        check(g[0][1:] == ["_4 = libc::socket(move _1, move _5, const 0_i32)" + end.format(1)], g)
    else:
        start, reg, args = 1, 2, "_1: &File"
        flag = re.fullmatch(r"_2 = dup_cloexec_min\(move _3, const (\d+)_i32\)" + re.escape(end.format(1)), g[0][1])
        check(g[0][:1] == ["_3 = copy ((*_1).0: i32);"] and len(g[0]) == 2, g)
    check(flag and params == f"({args}) -> {error}<File, io::Error> {{" and g[start:] == [[
        f"_0 = {error}::<i32, io::Error>::map::<File, fn(i32) -> File {{File}}>(move _{reg}, File)" + end.format(start+1)
    ], ["return;"]], g)
    if name == "io::try_clone":
        return flag[1], (f"theorem {proof} {{E : Type}} (dup : Nat → Nat → E ⊕ Nat) (fd : Nat) :\n"
                         f"  mapSocket id (dup fd {flag[1]}) = socketResult id (dup fd 3) := socketResult_eq _ _\n")
    check(g[start-1] == [f"_{reg} = cvt(move _{reg+1})" + end.format(start)], g)
    op = "op fd" if accept else "op family"
    before = "kind ||| " if not accept else ""
    vars = "fd" if accept else "family kind"
    return flag[1], (f"theorem {proof} {{S : Type}} (op : BitVec 32 → BitVec 32 → Sample S) ({vars} : BitVec 32) :\n"
                     f"  converted id ({op} ({before}{flag[1]})) = resultOf id ({op} ({before}0x80000)) := resultOf_eq _ _\n")
