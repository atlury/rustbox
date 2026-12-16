"""Decoder field updates, including the invalid-input and no-op paths."""
import re
from abi import capture, graph
from values import bodies, check_lean, declarations, here, instructions, lookup, quote

# Each rule gives a selector, the accepted byte values and the fallback writes.
invalid = [("error", 3)]
force = [("eosz", 3), ("osz", 0)]


def accept(field, writes, keys=range(3)):
    return field, dict.fromkeys(keys, writes), invalid


rules = {
    "one": accept("mode", [("imm_width", 8), ("uimm0", 1)]),
    "cr_width": ("mode", {0: [("eosz", 2), ("osz", 0)], 1: [("eosz", 2), ("osz", 0)], 2: force}, invalid),
    "simmz": ("eosz", {i: [("imm_width", 16 if i == 1 else 32), ("imm0signed", 1)] for i in (1, 2, 3)}, invalid),
    "se_imm8": ("", {}, [("imm_width", 8)]),
    "simm8": ("", {}, [("imm_width", 8), ("imm0signed", 1)]),
    "sae": accept("bcrc", [("sae", 1)], [1]),
    "nelem_mem128": accept("bcrc", [("element_size", 64), ("nelem", 2)], [0]),
    "remove_segment": accept("mode", [("seg0", 0)]),
    "force64": ("mode", {2: force}, []),
    "immune66_loop64": ("mode", {0: [], 1: [], 2: force}, invalid),
    "branch_hint": ("hint", {0: [], 1: [("hint", 3)], 2: [("hint", 4)]}, invalid),
    "cet_no_track": ("hint", {0: [], 1: [], 2: [("hint", 5)]}, invalid),
}
for name, dest, sizes in (("memdisp", "disp", [8, 32]), ("brdisp", "brdisp", [8, 32, 64]),
                          ("uimm", "imm", [8, 16, 32])):
    field = dest+"_width"
    for n in sizes:
        rules[name+str(n)] = "", {}, [(field, n)]
    rules[name+("z" if dest == "brdisp" else "v")] = (
        "easz" if dest == "disp" else "eosz",
        {i: [(field, min(32, 8 << i) if dest == "brdisp" else 8 << i)] for i in (1, 2, 3)}, invalid)
for size in (4, 8, 16, 32, 64, 128):
    rules[f"esize_{size}_bits"] = accept("rex", [("element_size", size)], [0])
for name, n in zip(("one", "tuple1_4x", "tuple2", "tuple4", "tuple8"), (1, 4, 2, 4, 8)):
    rules["nelem_"+name] = accept("vl", [("nelem", n)])
for i in (0, 1):
    rules[f"override_seg{i}"] = accept("mode", [])
    rules[f"fix_round_len{128 << (2*i)}"] = accept("mode", [("vl", 2*i)])


def decode(graph, state, fields):
    # A single optional switch precedes the writes. Only verified State
    # projections can create a new field reference.
    visited = set()

    def walk(pc, ref="", writes=(), switched=False, seen=(), reader=False):
        if pc in seen:
            raise ValueError("decoder cycle")
        visited.add(pc)
        block = graph[pc]
        seen += (pc,)
        if len(block) == 2 and block[0] == "_3 = &(*_1);" and block[1] == (
                "_2 = <State as Deref>::deref(move _3) -> [return: bb1, unwind unreachable];") and pc == 0:
            return walk(1, seen=seen, reader=True)
        for stmt in block[:-1]:
            m = re.fullmatch(r"\(\(\*(_\d+)\)\.(\d+): (u8|u16|u64)\) = const (\d+)_\3;", stmt)
            if not m or m[1] not in ("_1", ref):
                raise ValueError(stmt)
            name = (state if m[1] == "_1" else fields)[int(m[2])]
            width = "u16" if name in ("element_size", "nelem", "seg0") else "u8"
            if m[3] != ("u64" if name == "uimm0" else width):
                raise ValueError(stmt)
            writes += ((name, int(m[4])),)
        end = block[-1]
        if reader and not end.startswith("switchInt("):
            raise ValueError(end)
        if end == "return;":
            return list(writes)
        if m := re.fullmatch(r"goto -> bb(\d+);", end):
            return walk(int(m[1]), ref, writes, switched, seen)
        if m := re.fullmatch(r"(_\d+) = <State as DerefMut>::deref_mut\((?:copy|move) _1\)"
                             r" -> \[return: bb(\d+), unwind unreachable\];", end):
            if int(m[1][1:]) < 2:
                raise ValueError(end)
            return walk(int(m[2]), m[1], writes, switched, seen)
        m = re.fullmatch(r"switchInt\(copy \(\(\*(_[12])\)\.(\d+): u8\)\) -> "
                         r"\[((?:[0-3]: bb\d+, )+)otherwise: bb(\d+)\];", end)
        if not m or switched or writes or ref or m[1] != ("_2" if reader else "_1"):
            raise ValueError(end)
        field = (fields if reader else state)[int(m[2])]
        pairs = re.findall(r"(\d): bb(\d+)", m[3])
        cases = {int(i): walk(int(bb), switched=True, seen=seen) for i, bb in pairs}
        if len(pairs) != len(cases):
            raise ValueError(end)
        return field, cases, walk(int(m[4]), switched=True, seen=seen)

    result = walk(0)
    if visited != set(range(len(graph))):
        raise ValueError("unvisited decoder path")
    return result if isinstance(result, tuple) else ("", {}, result)


def theorem(rule, actual):
    key, expected, default = rule
    field, cases, fallback = actual

    def writes(seq):
        return "["+", ".join(f"({quote(k)}, {n})" for k, n in seq)+"]"

    if key != field:
        raise ValueError((key, field))
    if not key:
        return f": {writes(fallback)} = ({writes(default)} : Writes) := by rfl"
    arms = ", ".join(f"({i}, {writes(ws)})" for i, ws in cases.items())
    choices = "".join(f" | {i} => {writes(expected.get(i, default))}" for i in range(4))
    return (f"(s : State) : ((([{arms}] : List (Nat × Writes)).lookup (s {quote(field)})).getD "
            f"{writes(fallback)}) = (match s {quote(key)} with{choices} | _ => {writes(default)}) := by\n"
            f"  generalize s {quote(key)} = n\n  match n with\n  | 0 | 1 | 2 | 3 | _+4 => rfl")


def base_writes(sig, body, state, helpers):
    """Classify every use of &mut State reachable from either VSIB base call."""
    name = sig[3:].partition("(")[0]
    if name not in helpers:
        return
    if not re.fullmatch(r"fn \w+\(_1: &mut State(?:, _2: (?:bool|u16))?\) -> \(\) \{", sig):
        raise ValueError(sig)
    for block in instructions(body):
        for op in block:
            if not re.search(r"\b_1\b", op):
                continue
            if re.fullmatch(r"_\d+ = (?:&\(\*_1\)|copy \(\(\*_1\)\.\d+: u\d+\));", op):
                continue
            # DerefMut returns the disjoint Fields record, checked below.
            if re.fullmatch(r"_\d+ = <State as DerefMut>::deref_mut\((?:copy|move) _1\)"
                            r" -> \[return: bb\d+, unwind unreachable\];", op):
                continue
            call = re.fullmatch(r"_\d+ = (\w+)\((?:copy|move) _1(?:, (?:copy|move) _(?!1\b)\d+)?\)"
                                r" -> \[return: bb\d+, unwind unreachable\];", op)
            if call and call[1] in helpers:
                continue
            store = re.fullmatch(r"\(\(\*_1\)\.(\d+): u8\) = (?:const 3_u8|(?:copy|move) _\d+(?: as u8 \(IntToInt\))?);", op)
            if not store or state[int(store[1])] not in {"error", "need_memdisp"}:
                raise ValueError((name, op))
    return name


def error_table(types, text):
    errors = lookup(types, "DecodeError")
    if len(errors) != 14 or any(row[1:] != [str(i), "unit"] for i, row in enumerate(errors, 1)):
        raise ValueError("error discriminants")
    init = [f"_{i} = DecodeError::{row[0]};" for i, row in enumerate(errors, 1)]
    init += ["_0 = ["+", ".join(f"move _{i}" for i in range(1, 15))+"];", "return;"]
    for name, ty, steps in [
        ("ALL", "", init),
        (r"from_code::promoted\[0\]", "&", ["_1 = const error::DecodeError::ALL;", "_0 = &_1;", "return;"])
    ]:
        body, = re.findall(r"^const error::<impl at [^>]+>::"+name+": "+ty+r"\[DecodeError; 14\] = \{\n(.*?)^}", text, re.M | re.S)
        if instructions(body) != [steps]:
            raise ValueError(name)


def prefix_graphs(state, fields):
    def project(m):
        layout = state if m[2] == "_1" else fields
        return m[1]+layout[int(m[3])]+m[4]

    def normalize(body):
        return re.sub(r"(\(\(\*(_[13])\)\.)(\d+)(: u8\))", project, graph(body))

    patterns = dict(row.split("\n", 1) for row in (here/"x86_state.mir.in").read_text().strip().split("\n\n"))
    return patterns, normalize


def validate(arch, files, out):
    path, = [p for p in files if p.name.startswith("binbun_x86-")]
    types = declarations(out/(arch+".types"))[path.stem]

    def layout(name):
        [[row]] = lookup(types, name)
        return row.split()[1:]

    state, fields = layout("State"), layout("Fields")
    if state[0] != "fields" or set(state) & set(fields) or ["Invalid", "3", "unit"] not in lookup(types, "DecodeError"):
        raise ValueError("decoder layout")
    text = path.read_text()
    checks, accessors, claims = {}, set(), {"preserve": None}
    error_table(types, text)
    patterns, normalize = prefix_graphs(state, fields)
    extra = {"from_code": "readError", "fail": "writeError", "set_vex_prefix": "prefixBits", "vex3_payload": "payloadBits"}
    if {key.partition("(")[0] for key in patterns} != extra.keys() | {"mode64"}:
        raise ValueError("incomplete decoder patterns")
    claims.update(dict.fromkeys(extra.values()))
    helpers = {"nt_vsib_base", "nt_uisa_vsib_base", "run_base_tab", "apply_final_seg",
               "nt_memdisp32", "nt_sib", "nt_sib_base0"}
    seen = []
    for pos, sig, body in bodies(text):
        if m := re.fullmatch(r"fn (error|ild)::<impl at [^>]+>::(.+)", sig):
            if m[2] in patterns:
                name = m[2].partition("(")[0]
                if (m[1] == "error") != (name == "from_code") or capture(patterns.pop(m[2]), normalize(body)) is None:
                    raise ValueError(sig)
                if name in extra:
                    checks[path.name, text.count("\n", 0, pos)+1, sig] = "x86_state", extra[name]
        if name := base_writes(sig, body, state, helpers):
            seen.append(name)
        if sig.startswith("fn state::<impl ") and (m := re.search(r"::deref(_mut)?\(_1: &(mut )?State\)", sig)):
            mut = m[2] or ""
            if bool(m[1]) != bool(mut) or instructions(body) != [
                    [f"_0 = &{mut}((*_1).0: generated::state::Fields);", "return;"]]:
                raise ValueError(sig)
            accessors.add(mut)
        m = re.fullmatch(r"fn nt_(\w+)\(_1: &mut State\) -> \(\) \{", sig)
        if m and m[1] in rules:
            name = "nt_"+m[1]
            if name in claims:
                raise ValueError(sig)
            claims[name] = theorem(rules[m[1]], decode(instructions(body), state, fields))
            checks[path.name, text.count("\n", 0, pos)+1, sig] = "x86_state", name
    if patterns or sorted(seen) != sorted(helpers) or len(checks) != len(rules)+len(extra) or accessors != {"", "mut "}:
        raise ValueError((rules.keys()-{k[3:] for k in claims}, accessors))
    dest = out/(arch+"-x86-state.lean")
    with dest.open("w") as f:
        print((here/"x86_state.lean.in").read_text(), file=f)
        for name, claim in claims.items():
            if claim:
                print(f"theorem {name} {claim}\n#print axioms {name}", file=f)
    check_lean(dest, claims)
    print(arch, len(checks), "x86 decoder state checks and frame proof")
    return checks
