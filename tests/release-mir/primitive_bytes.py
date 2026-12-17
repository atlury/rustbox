"""Bind the byte builders used by help_text to their optimized release bodies.

Model valid Rust borrows, Vec append on successful allocation, and standard
slice/UTF-8 views. Slice lengths are at most isize::MAX on both targets.
"""
import re

from fragments import octets
from help_text import lit, mir_text, spec
from values import bodies, check_lean, here, instructions, root

vec = "alloc::vec::Vec::<u8>::"
extend = vec + "extend_from_slice"
cast = " as &[u8] (PointerCoercion(Unsize, Implicit));"
ty = "&mut alloc::vec::Vec<u8>"
views = {
    "u8": "byte", "&[u8]": "slice", "&&[u8]": "slice_ref", "&[u8; N]": "array",
    "&&[u8; N]": "array_ref", "&alloc::vec::Vec<u8>": "vec", "&&alloc::vec::Vec<u8>": "vec_ref",
    "&str": "str", "&alloc::string::String": "string",
}
diag = ("append_ancillary_info", "append_usage_builtin_warning", "append_exec_status")


def call(expr, target):
    return f"{expr} -> [return: bb{target}, unwind unreachable];"


def require(actual, expected):
    if actual != expected:
        raise ValueError(("unexpected byte construction", str(actual)[:250], str(expected)[:250]))


def constant(text, name, kind):
    [body] = re.findall(r"^const " + re.escape(name + ": " + kind) + r" = \{\n(.*?)^}", text, re.M | re.S)
    return instructions(body)


def byte_const(text, name):
    g = constant(text, name, "&[u8]")
    require(g, [[g[0][0], "_1 = &(*_2);", "_0 = move _1" + cast, "return;"]])
    m = re.fullmatch(r"_2 = const (b" + mir_text + r");", g[0][0])
    if not m:
        raise ValueError(name)
    return octets(m[1])


def tag(text):
    require(constant(text, "push_subst_prog::promoted[0]", "&&[u8]"),
            [["_1 = const common::push_subst_prog::TAG;", "_0 = &_1;", "return;"]])
    data = byte_const(text, "TAG")
    require(len(data), 6)
    return data


# i is _4, template length _7. Check both increments, the guarded slice,
# its exact equality test, byte fallback, assertion and both backedges.
loop = [
    ["_4 = const 0_usize;", "goto -> bb1;"],
    ["_6 = copy _4;", "_7 = PtrMetadata(copy _2);", "_5 = Lt(move _6, copy _7);",
     "switchInt(move _5) -> [0: bb14, otherwise: bb2];"],
    ["_10 = copy _4;", "_9 = Add(move _10, const 6_usize);", "_8 = Le(move _9, copy _7);",
     "switchInt(move _8) -> [0: bb9, otherwise: bb3];"],
    ["_16 = copy _4;", "_18 = copy _4;", "_17 = Add(move _18, const 6_usize);",
     "_15 = core::ops::Range::<usize> { start: move _16, end: move _17 };",
     call("_14 = <[u8] as Index<core::ops::Range<usize>>>::index(copy _2, move _15)", 4)],
    ["_13 = copy _14;", "_12 = &_13;",
     call("_11 = <&[u8] as PartialEq>::eq(move _12, const common::push_subst_prog::promoted[0])", 5)],
    ["switchInt(move _11) -> [0: bb8, otherwise: bb6];"],
    [call("_19 = " + extend + "(copy _1, copy _3)", 7)],
    ["_4 = Add(copy _4, const 6_usize);", "goto -> bb13;"],
    ["goto -> bb10;"], ["goto -> bb10;"],
    ["_22 = copy _4;", "_23 = Lt(copy _22, copy _7);",
     'assert(move _23, "index out of bounds: the length is {} but the index is {}", '
     'copy _7, copy _22) -> [success: bb11, unwind unreachable];'],
    ["_21 = copy (*_2)[_22];", call("_20 = " + vec + "push(copy _1, move _21)", 12)],
    ["_4 = Add(copy _4, const 1_usize);", "goto -> bb13;"],
    ["goto -> bb1;"], ["return;"],
]


def usage(graph):
    m = re.fullmatch(r"_12 = const (b" + mir_text + ")" + re.escape(cast), graph[1][1])
    if not m:
        raise ValueError("usage prefix")
    plan = [[
        "_8 = PtrMetadata(copy _2);", "_9 = PtrMetadata(copy _3);", "_7 = Add(move _8, move _9);",
        "_6 = Add(move _7, const 256_usize);", call("_5 = " + vec + "with_capacity(move _6)", 1)]]
    for i, (dest, op, arg) in enumerate([
            (10, extend, "move _12"), (13, extend, "copy _1"), (15, "push_subst_prog", "move _2, copy _1"),
            (17, extend, "const rustbox_primitive_core::diag::HELP_OPTION_DESCRIPTION"),
            (19, extend, "const rustbox_primitive_core::diag::VERSION_OPTION_DESCRIPTION"),
            (21, "push_subst_prog", "move _3, move _1"), (23, "append_ancillary_info", "move _4")], 2):
        plan.append([f"_{dest+1} = &mut _5;", *([graph[1][1]] if i == 2 else []),
                     call(f"_{dest} = {op}(move _{dest+1}, {arg})", i)])
    require(graph, plan + [["_0 = move _5;", "return;"]])
    return octets(m[1])


def piece(kind, graph):
    """Require the correct conversion, byte source and sole mutation of dst."""
    name = "piece_" + views[kind]
    blocks, ops = [], []
    src = 1
    if kind.startswith("&&"):
        ops.append("_5 = no_retag copy (*_1);")
        src = 5
    if "N]" in kind:
        ops.append(f"_4 = copy _{src}" + cast)
        src = 4
    elif kind == "&&[u8]":
        ops = ["_4 = no_retag copy (*_1);"]
        src = 4
    elif kind.endswith(("Vec<u8>", "str", "String")):
        view = {"str": "core::str::<impl str>::as_bytes", "string": "alloc::string::String::as_bytes"}.get(
            views[kind], "<alloc::vec::Vec<u8> as Deref>::deref")
        blocks.append(ops + [call(f"_4 = {view}(move _{src})", 1)])
        ops, src = [], 4
    op = vec + "push" if kind == "u8" else extend
    blocks.append(ops + [call(f"_3 = {op}(move _2, move _{src})", len(blocks)+1)])
    require(graph, blocks + [["return;"]])
    arg, value = ("UInt8", "[x]") if kind == "u8" else ("B", "x")
    if kind.endswith(("str", "String")):
        arg, value = "String", "(bytes x)"
    return name, (f"theorem {name} (dst : B) (x : {arg}) : Appends dst {value} (dst ++ {value}) "
                  ":= exact_append _ _\n")


def line(graph):
    m = re.fullmatch(r"_4 = alloc::vec::Vec::<u8>::push\(move _1, const (\d+)_u8\)"
                     + re.escape(" -> [return: bb2, unwind unreachable];"), graph[1][0])
    if not m:
        raise ValueError("line terminator")
    require(graph, [[call("_3 = " + extend + "(copy _1, move _2)", 1)], [m[0]], ["return;"]])
    return int(m[1])


def footer(name, graph, rust):
    """Read literals and UTF-8 views, independently parse the source expression."""
    terms, plan, moved = [], [], False
    while len(plan) < len(graph)-1:
        i = len(plan)
        dst = len(terms)*2 + 3
        block = graph[i]
        ref = f"_{dst+1}"
        if m := re.fullmatch(ref + r" = const b(" + mir_text + ")" + re.escape(cast), block[0]):
            terms.append(lit(bytes(octets(m[1])).decode("ascii")))
            ops = [block[0]]
        else:
            m = re.fullmatch(ref + r" = core::str::<impl str>::as_bytes\(((?:copy|move) _2|const "
                             + mir_text + r")\)" + re.escape(f" -> [return: bb{i+1}, unwind unreachable];"), block[0])
            if not m:
                raise ValueError(name)
            if m[1].endswith("_2"):
                require(moved, False)
                moved = m[1] == "move _2"
                terms.append("p")
            else:
                terms.append(lit(bytes(octets(m[1][6:])).decode("ascii")))
            plan.append([block[0]])
            ops = []
        how = "move" if len(plan) == len(graph)-2 else "copy"
        plan.append(ops + [call(f"_{dst} = Vec::<u8>::extend_from_slice({how} _1, move {ref})", len(plan)+1)])
    require(graph, plan + [["return;"]])
    if name == "append_ancillary_info":
        require(terms, [lit("\nReport Rustbox "), "p",
                        lit(" issues at https://github.com/atlury/rustbox/issues\n")])
    [body] = re.findall(r"^pub fn " + name + r"\(out: &mut Vec<u8>, program: &str\) \{(.*?)^}", rust, re.S | re.M)
    expected = spec("let mut out = Vec::new();" + body.replace("program.as_bytes()", "program_name") + "out")
    return " ++ ".join(terms), expected


def validate(arch, files, out):
    source = (here / "primitive_bytes.lean.in").read_text()
    proofs, hits = ["cursor_safe", "bad_marker", "bad_line"], {}
    for path in files:
        crate = path.name.split("-")[0]
        if crate not in ("rustbox_primitives", "rustbox_primitive_core"):
            continue
        text = path.read_text()
        if crate == "rustbox_primitive_core":
            rust = (root / "engines/primitive-core/src/diag.rs").read_text()
            for option in ("HELP", "VERSION"):
                key = option + "_OPTION_DESCRIPTION"
                [token] = re.findall(r"^pub const " + key + r": &\[u8\] =\s*(b" + mir_text + ");", rust, re.M)
                actual = lit(bytes(byte_const(text, key)).decode("ascii"))
                source = source.replace(f"@{option}@", actual).replace(
                    f"@{option}_SPEC@", lit(bytes(octets(token)).decode("ascii")))
        for pos, sig, body in bodies(text):
            if crate == "rustbox_primitive_core":
                name = sig[3:].split("(")[0]
                if name not in diag:
                    continue
                require(sig, f"fn {name}(_1: &mut Vec<u8>, _2: &str) -> () {{")
                actual, expected = footer(name, instructions(body), rust)
                if name == "append_ancillary_info":
                    source = source.replace("@FOOTER@", actual).replace("@FOOTER_SPEC@", expected)
                source += (f"theorem {name} (dst p : B) : Appends dst ({expected}) (dst ++ {actual}) "
                           ":= by simp only [List.append_assoc]; exact exact_append _ _\n")
            elif sig == f"fn push_subst_prog(_1: {ty}, _2: &[u8], _3: &[u8]) -> () {{":
                name = "subst_prog"
                require(instructions(body), loop)
                source = source.replace("@TAG@", str(tag(text))).replace(
                    "@BAD@", str(tag(text.replace('const b"@PROG@"', 'const b"@PR0G@"'))))
            elif sig == "fn gnu_help(_1: &[u8], _2: &[u8], _3: &[u8], _4: &str) -> alloc::vec::Vec<u8> {":
                name = "gnu_help"
                source = source.replace("@USAGE@", str(usage(instructions(body))))
            elif sig == f"fn append_line(_1: {ty}, _2: &[u8]) -> () {{":
                name = "append_line"
                source = source.replace("@LF@", str(line(instructions(body)))).replace(
                    "@CR@", str(line(instructions(body.replace("10_u8", "13_u8")))))
            elif m := re.fullmatch(r"fn common::<impl at applets/primitives/src/common\.rs:(\d+):1: \1:\d+>::"
                                   r"(push_piece|push_to)\((_1: .+)\) -> \(\) \{", sig):
                if m[2] == "push_piece":
                    name = "piece_dispatch"
                    require(m[3], f"_1: {ty}, _2: P")
                    require(instructions(body), [[call("_3 = <P as BytePiece>::push_to(move _2, move _1)", 1)],
                                                 ["return;"]])
                else:
                    [kind] = [k for k in views if m[3] == f"_1: {k}, _2: {ty}"]
                    name, theorem = piece(kind, instructions(body))
                    source += theorem
            else:
                continue
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "primitive_bytes", name
            proofs.append(name)
    if len(hits) != 16 or len(set(proofs)) != 19:
        raise ValueError(("incomplete byte builder check", proofs))
    dest = out / (arch + "-primitive-bytes.lean")
    dest.write_text(source + "".join(f"#print axioms {n}\n" for n in proofs) + "end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "byte builders, cursor bounds and two disagreement witnesses")
    return hits
