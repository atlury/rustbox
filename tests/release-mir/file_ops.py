"""Translate Files methods to Lean requests and Result branches.

Assume well-typed rustc MIR, successful allocation and the standard contracts
for slices, Vec, CString, Result, Drop, and descriptor ownership. Paths here
are forward byte lists. Only calls capable of mutation enter the effect list.
"""
import re


def require(cond, value):
    if not cond:
        raise ValueError(value)


def split_path(mir, blocks):
    def body(name):
        return "\n".join(k + " " + " ".join(v) for k, v in blocks(mir, name).items())

    text = body(r"parts\(_1: &\[u8\]\) -> \(&\[u8\], &\[u8\]\)")
    loc, = set(re.findall(r"\{closure@crates/rustbox-sys/src/primitives/files.rs:\d+:\d+: \d+:\d+\}", text))
    pred = body(r"parts::\{closure#0\}\(_1: &mut " + re.escape(loc) + r", _2: &u8\) -> bool")
    byte, = re.fullmatch(r"bb0 _3 = copy \(\*_2\); _0 = Eq\(copy _3, const (\d+)_u8\); return;", pred).groups()
    shape = """bb0 _4 = core::slice::<impl [u8]>::iter(copy _1) -> [return: bb1, unwind unreachable];
bb1 _3 = &mut _4; _2 = <core::slice::Iter<'_, u8> as Iterator>::rposition::<PRED>(move _3, const ZeroSized: PRED) -> [return: bb2, unwind unreachable];
bb2 _5 = discriminant(_2); switchInt(move _5) -> [0: bb5, 1: bb4, otherwise: bb3];
bb3 unreachable;
bb4 switchInt(copy ((_2 as Some).0: usize)) -> [0: bb7, otherwise: bb6];
bb5 _14 = const b"." as &[u8] (PointerCoercion(Unsize, Implicit)); _0 = (copy _14, copy _1); goto -> bb11;
bb6 _8 = copy ((_2 as Some).0: usize); _10 = RangeTo::<usize> { end: copy _8 }; _9 = <[u8] as Index<RangeTo<usize>>>::index(copy _1, move _10) -> [return: bb9, unwind unreachable];
bb7 _6 = const b"/" as &[u8] (PointerCoercion(Unsize, Implicit)); _7 = <[u8] as Index<core::ops::RangeFrom<usize>>>::index(move _1, const core::ops::RangeFrom::<usize> {{ start: 1_usize }}) -> [return: bb8, unwind unreachable];
bb8 _0 = (copy _6, copy _7); goto -> bb11;
bb9 _13 = Add(copy _8, const 1_usize); _12 = core::ops::RangeFrom::<usize> { start: move _13 }; _11 = <[u8] as Index<core::ops::RangeFrom<usize>>>::index(move _1, move _12) -> [return: bb10, unwind unreachable];
bb10 _0 = (copy _9, copy _11); goto -> bb11;
bb11 return;"""
    require(text.replace(loc, "PRED") == shape, text)
    return f"""def splitName (xs : Bytes) : Bytes × Bytes :=
  match revIndex {byte} xs.reverse with
  | none => ([46], xs)
  | some 0 => ([47], xs.drop 1)
  | some i => (xs.take i, xs.drop ((i + 1) % 2^64))"""


# Ordered so delegated methods can reference earlier definitions.
methods = {
    "entry": ("p write", "R Key"), "inode": ("p follow write", "R Nat"),
    "reopen_data": ("pin write regular", "R Nat"),
    "data": ("p write regular", "R Nat"),
    "readlink": ("p", "R Bytes"), "euidaccess": ("p mode", "R Unit"),
    "open_file_read": ("p", "R Nat"), "open_wr_only_existing": ("p", "R Nat"),
    "open_truncate_target": ("p unused", "Report"), "open_create_mode": ("p mode trunc excl", "Report"),
    "mkdir": ("p mode", "Report"), "unlink_at": ("dirfd p dir", "Report"),
    "unlink": ("p", "Report"), "rmdir": ("p", "Report"),
    "symlink": ("s d", "Report"), "linkat_follow": ("s d follow", "Report"),
    "rename_flags": ("s d flags", "Report"), "rename_noreplace": ("s d no", "Report"),
    "rename_exchange": ("s d", "Report"), "mknod": ("p mode dev", "Report"), "mkfifo": ("p mode", "Report"),
}

types = {"&Inode": "Nat", "&[u8]": "Bytes", "u32": "Nat", "u64": "Nat", "i32": "Nat", "bool": "Bool"}
calls = {
    "Inode::metadata": "w.metadata", "null_device": "rb_null_device",
    "parts": "splitName", "ending": "tailBytes", "at2": "w.lookup", "c": "cstring",
    "Inode::target": "w.target", "Inode::check_access": "w.access",
    "core::slice::<impl [u8]>::is_empty": "List.isEmpty",
    "alloc::vec::Vec::<u8>::len": "List.length", "PtrMetadata": "List.length",
    "<u32 as From<bool>>::from": "Bool.toNat",
    "BitOr": "Nat.lor", "BitAnd": "Nat.land",
}
identity = {
    "StackCStr::<16>::as_ptr", "fd_num_cstr", "CStr::as_ptr", "files::take", "<Files<'_> as Deref>::deref",
    "<alloc::vec::Vec<u8> as Deref>::deref", "<alloc::ffi::CString as Deref>::deref"
}
events = {"mkdirat": "mkdir", "unlinkat": "unlink", "linkat": "link", "symlinkat": "symlink", "mknodat": "node"}
impl = r"files::<impl at crates/rustbox-sys/src/primitives/files.rs:[^>]*>::"


def check_pin_search(mir, blocks, graph):
    # The shared executor handles the miss and hit continuations. Collapse
    # only the exact Rust iterator construction, capture and find predicate.
    loc, = set(re.findall(r"\{closure@crates/rustbox-sys/src/primitives/files.rs:\d+:\d+: \d+:\d+\}", " ".join(graph["bb3"])))
    pred = blocks(mir, impl + r"data::\{closure#0\}\(_1: &mut " + re.escape(loc)
                  + r", _2: &&\(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>, Inode\)\) -> bool")
    require(pred == {"bb0": [
        "_5 = no_retag copy (*_2);", "_3 = &((*_5).0: alloc::vec::Vec<u8>);", "_4 = &_3;",
        "_6 = no_retag copy ((*_1).0: &&[u8]);",
        "_0 = <&alloc::vec::Vec<u8> as PartialEq<&[u8]>>::eq(move _4, move _6) -> [return: bb1, unwind unreachable];",
    ], "bb1": ["return;"]}, pred)
    search = "\n".join(" ".join(graph[f"bb{i}"]) for i in range(1, 5))
    require(search.replace(loc, "PRED") == """_9 = &((*_1).4: alloc::vec::Vec<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>, paths::Inode)>); _8 = <alloc::vec::Vec<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>, Inode)> as Deref>::deref(move _9) -> [return: bb2, unwind unreachable];
_7 = core::slice::<impl [(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>, Inode)]>::iter(move _8) -> [return: bb3, unwind unreachable];
_6 = &mut _7; _11 = &_2; _10 = PRED { p: copy _11 }; _5 = <core::slice::Iter<'_, (alloc::vec::Vec<u8>, alloc::vec::Vec<u8>, Inode)> as Iterator>::find::<PRED>(move _6, move _10) -> [return: bb4, unwind unreachable];
_12 = discriminant(_5); switchInt(move _12) -> [1: bb5, 0: bb7, otherwise: bb11];""", search)
    require(graph["bb11"] == ["unreachable;"] and graph["bb5"][:2] == [
        "_21 = no_retag copy ((_5 as Some).0: &(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>, paths::Inode));",
        "_13 = &((*_21).2: paths::Inode);"], graph["bb5"])


def conversions(mir, blocks):
    c = blocks(mir, r"c\(_1: &\[u8\]\) -> Result<alloc::ffi::CString, i32>")
    loc, = set(re.findall(r"\{closure@crates/rustbox-sys/src/primitives/files.rs:\d+:\d+: \d+:\d+\}", c["bb1"][0]))
    require(c == {
        "bb0": ["_2 = alloc::ffi::CString::new::<&[u8]>(move _1) -> [return: bb1, unwind unreachable];"],
        "bb1": [f"_0 = Result::<alloc::ffi::CString, NulError>::map_err::<i32, {loc}>(move _2, const ZeroSized: {loc}) -> [return: bb2, unwind unreachable];"],
        "bb2": ["return;"]}, c)
    err = blocks(mir, r"c::\{closure#0\}\(_1: " + re.escape(loc) + r", _2: NulError\) -> i32")
    code, = re.fullmatch(r"_0 = const (\d+)_i32;", err["bb0"][0]).groups()
    require(err == {"bb0": [err["bb0"][0], "drop(_2) -> [return: bb1, unwind unreachable];"], "bb1": ["return;"]}, err)
    return f"def cstring (xs : Bytes) : R Bytes := if 0 ∈ xs then .error {code} else .ok xs"


def descriptors(mir, blocks, arch):
    # Normalize the Linux return pair only for this exact branch and transfer.
    raw = blocks(mir, r"raw\(_1: i32\) -> Result<i32, i32>")
    cmp, = re.fullmatch(r"_2 = Lt\(copy _1, const (-?\d+)_i32\);", raw["bb0"][0]).groups()
    require(raw == {
        "bb0": [raw["bb0"][0], "switchInt(move _2) -> [0: bb3, otherwise: bb1];"],
        "bb1": ["_3 = errno() -> [return: bb2, unwind unreachable];"],
        "bb2": ["_0 = Result::<i32, i32>::Err(move _3);", "goto -> bb4;"],
        "bb3": ["_0 = Result::<i32, i32>::Ok(copy _1);", "goto -> bb4;"],
        "bb4": ["return;"]}, raw)
    take = blocks(mir, r"files::take\(_1: Fd\) -> i32")
    require(take == {
        "bb0": ["_0 = copy (_1.0: i32);", "_2 = core::mem::forget::<Fd>(move _1) -> [return: bb1, unwind unreachable];"],
        "bb1": ["return;"]}, take)
    # libc::stat field order differs on the two Linux targets.
    mode = 2 if arch == "aarch64" else 3
    null = blocks(mir, r"null_device\(_1: &libc::stat\) -> bool")
    kind, = re.fullmatch(r"switchInt\(copy _2\) -> \[(\d+): bb1, otherwise: bb2\];", null["bb0"][2]).groups()
    require(null == {
        "bb0": [f"_3 = copy ((*_1).{mode}: u32);", "_2 = BitAnd(move _3, const 61440_u32);", null["bb0"][2]],
        "bb1": [f"_4 = copy ((*_1).{mode+4}: u64);", "_5 = makedev(const 1_u32, const 3_u32) -> [return: bb3, unwind unreachable];"],
        "bb2": ["_0 = const false;", "goto -> bb4;"],
        "bb3": ["_0 = Eq(move _4, move _5);", "goto -> bb4;"],
        "bb4": ["return;"]}, null)
    return f"""def rb_raw (v : Int) (errno : Nat) : Except Nat Int :=
  if v < {cmp} then .error errno else .ok v
def rb_null_device (st : Nat × Nat) : Bool :=
  if st.1 &&& 61440 = {kind} then st.2 == 259 else false"""


def literal(mir, blocks, i):
    b = blocks(mir, rf"entry::promoted\[{i}\]: &&\[u8; \d+\] =")
    require(list(b) == ["bb0"] and b["bb0"][1:] == ["_0 = &_1;", "return;"], b)
    data, = re.fullmatch(r'_1 = const b"([/.]+)";', b["bb0"][0]).groups()
    return str(list(data.encode()))


def value(x, env):
    if m := re.fullmatch(r"(?:copy |move |&)(_\d+)", x):
        return env[m[1]]
    if m := re.fullmatch(r"const (true|false)", x):
        return m[1]
    if m := re.fullmatch(r"const (-?\d+)_([iu]\d+)", x):
        return str(int(m[1]) % 2**int(m[2][1:]))
    if m := re.fullmatch(r"copy \((_\d+)\.([01]): &\[u8\]\)", x):
        return f"{env[m[1]]}.{int(m[2])+1}"
    if m := re.fullmatch(r"copy \((?:\(\*(_\d+)\)|(_\d+))\.0: i32\)", x):
        return env[m[1] or m[2]]
    if m := re.fullmatch(r"(?:copy|move) \(\((_\d+) as (Break|Continue|Err|Ok)\)\.0: .+\)", x):
        return env[(m[1], m[2])]
    if m := re.fullmatch(r"move \(\(\((_\d+) as Continue\)\.0: \(.+\)\)\.([01]): .+\)", x):
        return env[(m[1], "Continue")] + "." + str(int(m[2])+1)
    raise ValueError(x)


def translate(name, graph, lit, arch):
    params, result = methods[name]
    visited = set()

    def execute(node, env, stack, trace):
        require(node not in stack, node)
        stack = stack | {node}
        visited.add(node)
        env = dict(env)
        lines = graph[node]

        def arg(x):
            return value(x, env)

        def follow(n):
            return execute(n, env, stack, trace)

        if name == "data" and node == "bb1":
            visited.update(["bb2", "bb3", "bb4", "bb11"])
            miss = follow("bb7")
            env["_13"] = "pin.2.2"
            hit = follow("bb5")
            return f"(match w.pins.find? (fun x => x.1 == {env['_2']}) with | none => {miss} | some pin => {hit})"
        if name == "data" and node == "bb5":
            require("_13" in env, node)
            lines = lines[2:]
        # Only a move may use the input search for removal or the source
        # of a rename. Job::Move is discriminant 3 in the checked layout.
        if (name, node) in (("unlink_at","bb2"), ("rename_flags","bb0")):
            require(lines[:3] == [
                "_11 = discriminant(((*_1).1: primitives::files::Job));",
                "_10 = Eq(copy _11, const 3_isize);",
                "_9 = Not(move _10);"], lines)
            env["_9"] = "(!w.layout.moving)"
            lines = lines[3:]
        for index, line in enumerate(lines):
            last = index == len(lines)-1
            if last and line == "return;":
                val = env["_0"]
                if result != "Report":
                    require(not trace, trace)
                    return val
                prefix = "[" + ", ".join(trace) + "]"
                if isinstance(val, tuple):
                    return f"(prepend {prefix} {val[0]})"
                return f"({prefix}, {val})"
            if last and (m := re.fullmatch(r"goto -> (bb\d+);", line)):
                return follow(m[1])
            if last and (m := re.fullmatch(r"drop\((_\d+)\) -> \[return: (bb\d+), unwind unreachable\];", line)):
                del env[m[1]]
                return follow(m[2])
            if last and (m := re.fullmatch(r"switchInt\(move (_\d+)\) -> \[0: (bb\d+), 1: (bb\d+), otherwise: (bb\d+)\];", line)):
                require(graph[m[4]] == ["unreachable;"], line)
                visited.add(m[4])
                tag = env[m[1]]
                ok, err = ("Continue", "Break") if ("try", tag) in env else ("Ok", "Err")
                a, b = "v" + tag, "e" + tag
                env[tag, ok] = a
                yes = follow(m[2])
                del env[tag, ok]
                env[tag, err] = b
                no = follow(m[3])
                return f"(match {env[tag]} with | .error {b} => {no} | .ok {a} => {yes})"
            if last and (m := re.fullmatch(r"switchInt\((.+)\) -> \[(\d+): (bb\d+), otherwise: (bb\d+)\];", line)):
                test = arg(m[1])
                if m[2] == "0":
                    return f"(if {test} then {follow(m[4])} else {follow(m[3])})"
                return f"(if {test} = {m[2]} then {follow(m[3])} else {follow(m[4])})"
            m = re.fullmatch(r"(_\d+) = (.+?)(?: -> \[return: (bb\d+), unwind unreachable\])?;", line)
            require(m and last == bool(m[3]), line)
            dest, x, nxt = m.groups()
            if m := re.fullmatch(r"discriminant\((_\d+)\)", x):
                val = m[1]
            elif m := re.fullmatch(r"<Result<.+, i32> as Try>::branch\(move (_\d+)\)", x):
                env["try", dest] = True
                val = env[m[1]]
            elif m := re.fullmatch(r"<Result<.+ as FromResidual<Result<Infallible, i32>>>::from_residual\(move (_\d+)\)", x):
                val = f"(.error {env[m[1]]})"
            elif m := re.fullmatch(r"(?:const )?Result::<.+, i32>::(Err|Ok)\((.+)\)", x):
                y = arg(("const " if x.startswith("const ") else "") + m[2])
                val = f"(.{'error' if m[1] == 'Err' else 'ok'} {y})"
            elif m := re.fullmatch(r"Result::<.+>::map::<.+>\(move (_\d+), (Fd|Inode|files::take|core::mem::drop::<i32>)\)", x):
                val = env[m[1]]
                if m[2].startswith("core::"):
                    val = f"(unitStatus {val})"
            elif m := re.fullmatch(r"\(move (_\d+), copy (_\d+)\)", x):
                val = f"({env[m[1]]}, {env[m[2]]})"
            elif name == "reopen_data" and x == f"copy (_10.{2 if arch == 'aarch64' else 3}: u32)":
                val = env["_10"] + ".1"
            elif name == "reopen_data" and x == "copy (((*_2).0: Fd).0: i32)":
                val = env["_2"]
            elif name == "reopen_data" and x == "copy (((*_1).8: Fd).0: i32)":
                val = "proc"
            elif m := re.fullmatch(r"&mut (_\d+)", x):
                val = m[1]
            elif m := re.fullmatch(r"core::ops::RangeFrom::<usize> \{ start: copy (_\d+) \}", x):
                val = env[m[1]]
            elif m := re.fullmatch(r"move (_\d+) as i32 \(IntToInt\)", x):
                # libc returns a descriptor or -1, both fitting i32.
                val = env[m[1]]
                require(("syscall", m[1]) in env, x)
            elif m := re.fullmatch(r"<&\[u8\] as PartialEq<&\[u8; \d+\]>>::eq\(move (_\d+), const primitives::files::Files::<'_>::entry::promoted\[(\d)\]\)", x):
                val = f"(decide ({env[m[1]]} = {lit[int(m[2])]}))"
            elif m := re.fullmatch(r"(.+?)\(((?:move |copy |const ).+)\)", x):
                fn = m[1]
                args = [arg(a) for a in m[2].split(", ")]
                if fn in identity or fn == "raw":
                    val, = args
                elif fn in calls:
                    val = "(" + " ".join([calls[fn], *args]) + ")"
                elif fn == "Sub":
                    val = f"((2^64 + {args[0]} - {args[1]}) % 2^64)"
                elif fn == "alloc::vec::Vec::<u8>::extend_from_slice":
                    target, tail = args
                    env[target] = f"({env[target]} ++ {tail})"
                    val = "()"
                elif fn == "<alloc::vec::Vec<u8> as Index<core::ops::RangeFrom<usize>>>::index":
                    val = f"(List.drop {args[1]} {args[0]})"
                elif fn.startswith("Files::<'_>::"):
                    method = fn.split("::")[-1]
                    require(args[0] == "w", x)
                    if method == "slot":
                        val = f"(rb_slot w {' '.join(args[1:])})"
                    else:
                        val = f"(rb_{method} {' '.join(args)})"
                        if methods[method][1] == "Report":
                            require(dest == "_0", line)
                            val = (val,)
                elif name == "reopen_data" and fn == "syscall":
                    require(args[:2] == ["56" if arch == "aarch64" else "257", "proc"] and len(args) == 4, x)
                    env["syscall", dest] = True
                    val = f"(w.procOpen {args[2]} {args[3]})"
                else:
                    if fn == "syscall":
                        action = ({"56": "create", "276": "rename"} if arch == "aarch64"
                                  else {"257": "create", "316": "rename"})[args.pop(0)]
                        env["syscall", dest] = True
                    elif fn == "transfer::<impl Sys>::ftruncate_fd":
                        require(args.pop(0) == "w", x)
                        action = "truncate"
                    else:
                        action = events[fn]
                    event = f"(Action.{action} {' '.join(args)})"
                    trace += (event,)
                    val = f"(w.run {event})"
            else:
                val = arg(x)
            env[dest] = val
            if last:
                return follow(nxt)
        raise ValueError(node)

    names = ["w"] + params.split()
    body = execute("bb0", {f"_{i}": n for i, n in enumerate(names, 1)}, set(), ())
    require(visited == set(graph), (name, set(graph)-visited))
    return body


def generate(mir, arch, blocks):
    lit = [literal(mir, blocks, i) for i in range(3)]
    directory, nofollow = (16384, 32768) if arch == "aarch64" else (65536, 131072)
    defs = [f"def directoryFlag : Nat := {directory}", f"def noFollowFlag : Nat := {nofollow}",
            split_path(mir, blocks), conversions(mir, blocks), descriptors(mir, blocks, arch)]
    for name, (params, result) in methods.items():
        head = impl + name
        signature, = re.findall("^fn " + head + r"\(_1: &Files<'_>, (.+?)\) -> Result<.+, i32> \{$", mir, re.M)
        args = signature.split(", ")
        binders = ""
        for i, field in enumerate(params.split(), 2):
            key, ty = args[i-2].split(": ")
            require(key == f"_{i}", key)
            binders += f" ({field} : {types[ty]})"
        require(len(args) == len(params.split()), name)
        graph = blocks(mir, head + r"\(_1: &Files<'_>, " + re.escape(signature) + r"\) -> Result<[^\n]+, i32>")
        if name == "data":
            check_pin_search(mir, blocks, graph)
        defs.append(f"def rb_{name} (w : World){binders} : {result} :=\n  " + translate(name, graph, lit, arch))
    return "\n\n".join(defs)
