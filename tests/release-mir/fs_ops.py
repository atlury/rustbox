"""Compose PID 1's checked path converter and cvt with the actual callers.
Trust validated MIR, AsRef byte views, CStr pointer identity, Result/Try,
and initialized metadata from successful stat calls. Raw OS calls are opaque.
"""
import re

from open_options import translate
from sys_calls import check
from values import bodies, check_lean, here, instructions

path = "impl AsRef<[u8]>"
result = "core::result::Result"
unit = result + "<(), io::Error>"
metadata = result + "<Metadata, io::Error>"
span = r"\{closure@crates/rustbox-init-abi/src/fs\.rs:[\d: ]+\}"
operations = {"fs::metadata": "libc::stat", "symlink_metadata": "lstat",
              "fs::rename": "libc::rename", "fs::symlink": "libc::symlink",
              "set_permissions": "chmod", "remove_file": "unlink", "remove_dir": "rmdir"}


def call(op, bb):
    return f"{op} -> [return: bb{bb}, unwind unreachable];"


def mapping(token, bb):
    return [call(f"_0 = {result}::<i32, io::Error>::map::<(), {token}>(move _3, const ZeroSized: {token})", bb)]


def lowered(name, graphs, toks):
    """Consume the whole continuation chain including the uncounted unit map."""
    outer, inner, *rest = graphs
    first, *nested = toks
    is_stat = name in ("fs::metadata", "symlink_metadata")
    pair = name in ("fs::rename", "fs::symlink")
    chmod = name == "set_permissions"
    ty = "Metadata" if is_stat else "()"
    ctor = [f"_3 = {first} {{ b: move _2 }};"] if pair else []
    if chmod:
        ctor = ["_4 = &(_2.0: u32);", f"_3 = {first} {{ m: copy _4 }};"]
    arg = "move _3" if ctor else "const ZeroSized: " + first
    check(outer == [[*ctor, call(f"_0 = with_cpath::<{ty}, {path}, {first}>(move _1, {arg})", 1)], ["return;"]], name)
    if is_stat:
        target, = nested
        leaf, = rest
        check(inner == [[f"_3 = {target} {{ p: copy _2 }};", call(f"_0 = fs::stat::<{target}>(move _3)", 1)],
                        ["return;"]], name)
        op = leaf[1][0].partition("(")[0].removeprefix("_0 = ")
        check(op in ("libc::stat", "lstat") and leaf == [
            ["_4 = no_retag copy (_1.0: &core::ffi::CStr);", call("_3 = CStr::as_ptr(move _4)", 1)],
            [call(f"_0 = {op}(move _3, move _2)", 2)], ["return;"]], name)
        return op, False
    check(rest.pop() == [["return;"]], name)
    discard = nested.pop()
    if pair:
        token, = nested
        leaf, = rest
        check(inner == [[f"_3 = move (_1.0: {path});", f"_4 = {token} {{ ca: copy _2 }};",
                         call(f"_0 = with_cpath::<(), {path}, {token}>(move _3, move _4)", 1)], ["return;"]], name)
        op, a, b = re.fullmatch(r"_4 = (libc::rename|libc::symlink)\(move _([56]), move _([56])\)"
                                + re.escape(call("", 3)), leaf[2][0]).groups()
        check(a != b and leaf == [
            ["_7 = no_retag copy (_1.0: &core::ffi::CStr);", call("_5 = CStr::as_ptr(move _7)", 1)],
            [call("_6 = CStr::as_ptr(move _2)", 2)], [leaf[2][0]], [call("_3 = cvt(move _4)", 4)],
            mapping(discard, 5), ["return;"]], name)
        return op, a == "6"
    op = inner[1][-1].partition("(")[0].removeprefix("_4 = ")
    request = (["_7 = no_retag copy (_1.0: &u32);", "_6 = copy (*_7);", call("_4 = chmod(move _5, move _6)", 2)]
               if chmod else [call(f"_4 = {op}(move _5)", 2)])
    check(not nested and not rest and op in ("chmod", "unlink", "rmdir") and inner == [
        [call("_5 = CStr::as_ptr(move _2)", 1)], request, [call("_3 = cvt(move _4)", 3)],
        mapping(discard, 4), ["return;"]], name)
    return op, False


def path_graphs(name, rows):
    """Bind exact FnOnce closure signatures, locations and capture layout."""
    pair = name in ("fs::rename", "fs::symlink")
    stat = name in ("fs::metadata", "symlink_metadata")
    second = ", _2: " + path if pair else ", _2: Permissions" if name == "set_permissions" else ""
    out = metadata if stat else unit
    headers = [f"_1: {path}{second}) -> {out}", f"_2: &CStr) -> {out}"]
    if pair:
        headers.append(headers[-1])
    headers.append("_2: *mut stat) -> i32" if stat else "_2: i32) -> ()")
    tokens, graphs, keys = [], [], []
    for i, header in enumerate(headers):
        fn = "fn " + name + "::{closure#0}" * i + "("
        rx = re.escape(fn) + (r"_1: (" + span + "), " if i else "") + re.escape(header + " {")
        (key, body, m), = [(key, b, match) for key, b in rows if (match := re.fullmatch(rx, key[2]))]
        if i:
            tokens.append(m[1])
        keys.append(key)
        graphs.append(instructions(body))
    return keys, graphs, tokens


def path_proofs(name, rows, hits):
    keys, graphs, tokens = path_graphs(name, rows)
    op, rev = lowered(name, graphs, tokens)
    expected = operations[name]
    base = "fsop_" + name.split("::")[-1]
    hits[keys[0]] = "fs_ops", base
    defs = {}
    if name in ("fs::rename", "fs::symlink"):
        args = "[y,x]" if rev else "[x,y]"
        impl = f'invokePath "{op}" {args} none rc err ()'
        spec = f'expectedCall "{expected}" [x,y] none rc err ()'
        defs[base] = (f'(a b : Bytes) (rc err : Word) : double "{op}" {str(rev).lower()} a b rc err = '
                      f'twoSpec "{expected}" a b rc err := double_result _ _ _ _ _')
        defs[base+"_second"] = (f'(x b : Bytes) (rc err : Word) : (pathThen b fun y => {impl}) = '
                                f'if 0 ∈ b then .invalid else {spec.replace("[x,y]", "[x,b ++ [0]]")} := by\n'
                                '  simp only [with_path, call_result]')
        defs[base+"_call"] = f"(x y : Bytes) (rc err : Word) : {impl} = {spec} := call_result _ _ _ _ _ _"
        hits[keys[1]] = "fs_ops", base+"_second"
        hits[keys[2]] = "fs_ops", base+"_call"
        if name == "fs::rename":
            graphs[2][2][0] = graphs[2][2][0].replace("move _5, move _6", "move _6, move _5")
            _, bad = lowered(name, graphs, tokens)
            defs["rename_order"] = (f': (if {str(bad).lower()} then [[2],[1]] else [[1],[2]] : List Bytes) '
                                    '≠ [[1],[2]] := by decide')
    else:
        stat = expected in ("libc::stat", "lstat")
        chmod = expected == "chmod"
        mode = "(some mode)" if chmod else "none"
        inp = ("{A : Type} (payload : A) " if stat else "(mode : Word) " if chmod else "") + "(rc err : Word)"
        payload = "payload" if stat else "()"
        impl = f'invokePath "{op}" [x] {mode} rc err {payload}'
        spec = f'expectedCall "{expected}" [x] {mode} rc err {payload}'
        defs[base] = (f'(p : Bytes) {inp} : (pathThen p fun x => {impl}) = '
                      f'if 0 ∈ p then .invalid else {spec.replace("[x]", "[p ++ [0]]")} := by\n'
                      '  simp only [with_path, call_result]')
        if chmod:
            hits[keys[1]] = "fs_ops", base+"_call"
            defs[base+"_call"] = f"(x : Bytes) {inp} : {impl} = {spec} := call_result _ _ _ _ _ _"
        if stat:
            hits[keys[2]] = "fs_ops", base+"_lookup"
            defs[base+"_lookup"] = (f'{{R : Type}} (call : String → Bytes → Nat → R) (p : Bytes) (buf : Nat) : '
                                    f'call "{op}" p buf = lookupStat call {str(expected == "libc::stat").lower()} p buf := by rfl')
            if expected == "lstat":
                graphs[2][1][0] = graphs[2][1][0].replace("lstat(", "libc::stat(")
                changed, _ = lowered(name, graphs, tokens)
                defs["wrong_lookup"] = (f': "{changed}" ≠ lookupStat (fun label _ _ => label) false [] 0 := by decide')
    return defs


def finish(g, prefix, flow, discr, stat=False):
    """Only the success edge can assume_init. Check every residual return."""
    n = len(prefix)
    ty = "Metadata" if stat else "()"
    done = f"goto -> bb{n + 7 + stat};"
    ok = [f"_{discr+2} = copy ((_{flow} as Continue).0: i32);"]
    if stat:
        ok += ["_14 = copy _2;", call("_13 = MaybeUninit::<stat>::assume_init(move _14)", n+7)]
    else:
        ok += [f"_0 = {result}::<(), io::Error>::Ok(const ());", done]
    tail = [
        [call(f"_{flow+1} = cvt(move _{flow+2})", n+1)],
        [call(f"_{flow} = <{result}<i32, io::Error> as Try>::branch(move _{flow+1})", n+2)],
        [f"_{discr} = discriminant(_{flow});", f"switchInt(move _{discr}) -> [0: bb{n+4}, 1: bb{n+5}, otherwise: bb{n+3}];"],
        ["unreachable;"], ok,
        [f"_{discr+1} = move ((_{flow} as Break).0: {result}<core::convert::Infallible, io::Error>);",
         call(f"_0 = <{result}<{ty}, io::Error> as FromResidual<{result}<Infallible, io::Error>>>::from_residual(move _{discr+1})", n+6)],
        [done]]
    if stat:
        tail += [["_12 = Metadata(move _13);", f"_0 = {result}::<Metadata, io::Error>::Ok(move _12);", done]]
    check(g == prefix + tail + [["return;"]], g)


file_ops = {
    "fs::stat": ("_1: impl FnOnce(*mut c::stat) -> i32", [
        [call("_2 = MaybeUninit::<stat>::uninit()", 1)],
        ["_8 = &mut _2;", call("_7 = MaybeUninit::<stat>::as_mut_ptr(move _8)", 2)],
        ["_6 = (copy _7,);", call("_5 = <impl FnOnce(*mut c::stat) -> i32 as FnOnce<(*mut stat,)>>::call_once(move _1, move _6)", 3)]], 3, 9),
    "fs::fchown": ("_1: &File, _2: Option<u32>, _3: Option<u32>", [
        ["_7 = copy ((*_1).0: i32);", call("_8 = Option::<u32>::unwrap_or(move _2, const u32::MAX)", 1)],
        [call("_9 = Option::<u32>::unwrap_or(move _3, const u32::MAX)", 2)],
        [call("_6 = libc::fchown(move _7, move _8, move _9)", 3)]], 4, 10),
    "fs::sync_all": ("_1: &File", [["_5 = copy ((*_1).0: i32);", call("_4 = fsync(move _5)", 1)]], 2, 6),
    "fs::set_len": ("_1: &File, _2: u64", [["_6 = copy ((*_1).0: i32);", "_7 = copy _2 as i64 (IntToInt);",
                                             call("_5 = ftruncate(move _6, move _7)", 1)]], 3, 8),
    "fs::set_permissions": ("_1: &File, _2: Permissions", [["_6 = copy ((*_1).0: i32);", "_7 = copy (_2.0: u32);",
                                                             call("_5 = fchmod(move _6, move _7)", 1)]], 3, 8),
}


def file_proofs(rows, hits):
    defs = {}
    for name, (args, prefix, flow, discr) in file_ops.items():
        stat = name == "fs::stat"
        header = f"fn {name}({args}) -> {metadata if stat else unit} {{"
        (key, body), = [(k, b) for k, b in rows if re.sub(r"<impl at [^>]+>::", "", k[2]) == header]
        g = instructions(body)
        finish(g, prefix, flow, discr, stat)
        proof = "fsop_file_" + name.split("::")[-1]
        hits[key] = "fs_ops", proof
        if stat:
            defs[proof] = ("{A : Type} (result : Word × Word × A) : finishOp result.1 result.2.1 result.2.2 = "
                           "if result.1 = -1 then .error result.2.1 else .ok result.2.2 := finished _ _ _")
        else:
            # Bind the operation and all arguments in addition to its return.
            # ftruncate takes the same 64 bits interpreted as signed off_t.
            op = g[len(prefix)-1][-1].split(" = ")[1].split("(")[0]
            expected, extra, actual, wanted = {
                "fs::fchown": ("libc::fchown", "(u g : Option Word)", "u.getD 0xffffffff, g.getD 0xffffffff",
                               "requested u, requested g"),
                "fs::sync_all": ("fsync", "", "()", "()"),
                "fs::set_permissions": ("fchmod", "(mode : Word)", "mode", "mode"),
                "fs::set_len": ("ftruncate", "(size : BitVec 64)", "size.toInt", "size.toInt"),
            }[name]
            defs[proof] = (f'(fd rc err : Word) {extra} : ("{op}", fd, ({actual}), finishOp rc err ()) = '
                           f'("{expected}", fd, ({wanted}), if rc = -1 then .error err else .ok ()) := by\n'
                           "  rw [finished]" + ("; cases u <;> cases g <;> rfl" if name == "fs::fchown" else ""))
    return defs


def validate(arch, files, out):
    abi, = [p for p in files if p.name.startswith("rustbox_init_abi-")]
    text = abi.read_text()
    rows = [((abi.name, text.count("\n", 0, pos)+1, sig), body) for pos, sig, body in bodies(text)]
    # Instantiate the same actual converter and cvt as the OpenOptions check.
    values, _ = translate(text)
    opts = (here / "Options.lean.in").read_text()
    source = opts.split("theorem option_bad_create")[0]
    source += "inductive PathStep" + opts.split("inductive PathStep")[1].split("theorem option_bad_limit")[0]
    source += (here / "fs_ops.lean.in").read_text()
    for name, value in values.items():
        source = source.replace("@" + name + "@", str(value))
    hits = {}
    defs = file_proofs(rows, hits)
    for name in operations:
        defs.update(path_proofs(name, rows, hits))
    source = error_proofs(abi, rows, hits, source, defs)
    lookups(rows, hits, defs)
    check(len(hits) == 25 and set(n for _, n in hits.values()) == defs.keys() - {"rename_order", "lost_enoent", "wrong_lookup"}, defs.keys())
    proof = out / (arch + "-fs-ops.lean")
    source += "".join(f"theorem {k} {v}\n" for k, v in defs.items())
    proof.write_text(source + "".join(f"#print axioms {k}\n" for k in defs) + "end Checked\n")
    check_lean(proof, defs)
    print(arch, len(hits), "filesystem bodies and three disagreement witnesses")
    return hits


def table(branch, n, fallback):
    match = re.fullmatch(rf"switchInt\(move _3\) -> \[((?:\d+: bb\d+, )+)otherwise: bb{fallback}\];", branch)
    check(match, branch)
    pairs = re.findall(r"(\d+): bb(\d+)", match[1])
    check(len(pairs) == n and len(set(k for k, _ in pairs)) == n, branch)
    return [(int(k), int(v)) for k, v in pairs]


def classify(g):
    check(len(g) == 9 and len(g[0]) == 1 and g[8] == ["return;"], g)
    cases = {}
    for i in range(1, 8):
        m = re.fullmatch(r"_0 = const io::ErrorKind::(\w+);", g[i][0])
        check(m and g[i][1:] == ["goto -> bb8;"], g[i])
        cases[i] = "." + m[1]
    check(g[0][0].startswith("switchInt(copy ((*_1).0: i32))"), g[0])
    arms = table(g[0][0].replace("copy ((*_1).0: i32)", "move _3", 1), 6, 1)
    return "".join(f"if n = {k} then {cases[v]} else " for k, v in arms) + cases[1]


def error_proofs(abi, rows, hits, source, defs):
    def take(label, header):
        (key, body), = [(k, b) for k, b in rows if re.sub(r"<impl at [^>]+>::", "", k[2]) == "fn io::" + header + " {"]
        hits[key] = "fs_ops", label
        return body
    kind = take("fsop_kind", "kind(_1: &io::Error) -> io::ErrorKind")
    source = source.replace("@classification@", classify(instructions(kind)))
    defs["fsop_kind"] = "(n : Nat) : readKind n = classify n := by unfold readKind classify; grind"
    bad = classify(instructions(kind.replace("2: bb7", "3: bb7")))
    defs["lost_enoent"] = f": (let n := 2; ({bad} : Kind)) ≠ classify 2 := by decide"
    expanded = (abi.parent.parent / "declarations" / abi.with_suffix(".rs").name).read_text()
    check(all(s in " ".join(expanded.split()) for s in (
        "pub struct File(pub(crate) i32);", "pub struct Permissions(u32);",
        "pub struct Metadata(c::stat);", "pub struct Error(i32, Option<String>);",
        "pub struct Entry { dir: alloc::rc::Rc<PathBuf>, name: PathBuf, d_type: u8, }"
    )), "file projections")
    tags, = re.findall(r"pub enum ErrorKind \{([^}]+)\}", expanded)
    names = [tag.strip() for tag in tags.split(",") if tag.strip()]
    check(len(names) == 7, names)
    g = instructions(take("fsop_from_kind", "from(_1: io::ErrorKind) -> io::Error"))
    check(len(g[0]) == 2 and g[0][0] == "_3 = discriminant(_1);" and g[1] == ["unreachable;"]
          and g[9:] == [[call("_0 = io::Error::from_raw_os_error(move _2)", 10)], ["return;"]], g)
    arms = table(g[0][1], 7, 1)
    check(sorted(b for _, b in arms) == list(range(2, 9)), arms)
    values = []
    for disc, block in arms:
        rc = re.fullmatch(r"_2 = const (\d+)_i32;", g[block][0])
        check(rc and g[block][1:] == ["goto -> bb9;"], g[block])
        values.append(f"  | .{names[disc]} => {rc[1]}")
    defs["fsop_from_kind"] = ("(k : Kind) : toError k = representative k ∧ readKind (toError k) = k := by\n"
                               "  cases k <;> decide")
    return source.replace("@representatives@", "\n".join(values))


def lookups(rows, hits, defs):
    def take(header, proof=None):
        rx = r"fn fs::<impl at crates/rustbox-init-abi/src/fs\.rs:[\d: ]+>::" + re.escape(header + " {")
        (key, body), = [(k, b) for k, b in rows if re.fullmatch(rx, k[2])]
        if proof:
            hits[key] = "fs_ops", proof
        return instructions(body)
    check(take("read(_1: &mut OpenOptions, _2: bool) -> &mut OpenOptions") ==
          [["((*_1).0: bool) = copy _2;", "_0 = copy _1;", "return;"]], "read setter")
    g = take(f"open(_1: {path}) -> {result}<File, io::Error>", "fsop_open")
    flag, = re.findall(r"read\(move _4, const (true|false)\)", g[1][1])
    check(g == [[call("_5 = OpenOptions::new()", 1)],
                ["_4 = &mut _5;", call(f"_3 = OpenOptions::read(move _4, const {flag})", 2)],
                ["_2 = &(*_3);", call(f"_0 = OpenOptions::open::<{path}>(move _2, move _1)", 3)], ["return;"]], g)
    defs["fsop_open"] = (f"(p : Bytes) (rc err : Word) : submit {flag} false 0 0o666 p rc err = "
                         "if 0 ∈ p then none else some (p ++ [0], (0o2000000, 0o666), "
                         "if rc = -1 then Except.error err else Except.ok rc) := by\n"
                         "  rw [option_submit]\n  by_cases h : 0 ∈ p <;> simp [h]")
    graph = take(f"metadata(_1: &File) -> {metadata}", "fsop_fd_metadata")
    tok, = re.findall(span, graph[0][0])
    check(graph == [[f"_2 = {tok} {{ self: copy _1 }};", call(f"_0 = fs::stat::<{tok}>(move _2)", 1)],
                    ["return;"]], graph)
    check(take(f"metadata::{{closure#0}}(_1: {tok}, _2: *mut stat) -> i32") == [
        ["_4 = no_retag copy (_1.0: &io::File);", "_3 = copy ((*_4).0: i32);",
         call("_0 = fstat(move _3, move _2)", 1)], ["return;"]], "fd stat")
    defs["fsop_fd_metadata"] = ("{A : Type} (fd rc err : Word) (value : A) : "
                                "(fd, finishOp rc err value) = (fd, if rc = -1 then .error err else .ok value) "
                                ":= by rw [finished]")
    g = take(f"metadata(_1: &fs::Entry) -> {metadata}", "fsop_entry_metadata")
    check(g == [[call("_2 = fs::Entry::path(move _1)", 1)],
                [call("_0 = symlink_metadata::<PathBuf>(move _2)", 2)], ["return;"]], g)
    defs["fsop_entry_metadata"] = ("{A : Type} (p : Bytes) (rc err : Word) (v : A) : "
        '(pathThen p fun x => invokePath "lstat" [x] none rc err v) = '
        'if 0 ∈ p then .invalid else expectedCall "lstat" [p ++ [0]] none rc err v := fsop_symlink_metadata p v rc err')
    g = take("is_dir_hint(_1: &fs::Entry) -> Option<bool>", "fsop_dir_hint")
    yes, unknown = re.fullmatch(r"switchInt\(copy \(\(\*_1\).2: u8\)\) -> \[(\d+): bb3, (\d+): bb2, otherwise: bb1\];", g[0][0]).groups()
    check(g == [[g[0][0]], *[[f"_0 = const Option::<bool>::{v};", "goto -> bb4;"]
                            for v in ("Some(false)", "None", "Some(true)")], ["return;"]], g)
    defs["fsop_dir_hint"] = (f"(d : Nat) : (if d = {yes} then some true else if d = {unknown} then none else some false)"
                             " = (if d = 0 then none else some (d == 4)) := by grind")
