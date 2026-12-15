"""ELF range arithmetic, table calls and cursor effects, string lookup.

Assume validated release MIR and declarations for each 64-bit target, core
slice/position/split_at, Option/Result/Try and integer operations. UTF-8
decoding is abstract; From is checked as a dependency. ParseAt and size_for
are returning callbacks; lookup proves the exact call and result forwarding,
not that the callee accepts the offset or advances on success.
"""
import re

from fs_ops import call
from parse_ops import branch, discr, goto, ret
from values import bodies, check_lean, declarations, here, instructions

B = "slice::<impl [u8]>"
A = "<P as ParseAt>"
T, I = "ParsingTable<'_, E, P>", "ParsingIterator<'_, E, P>"
args = "(_1: E, _2: Class, _3: &[u8]) -> "
table, strings = "(_1: &" + T, "(_1: &StringTable<'_>, _2: usize) -> "
rng = "(usize, usize)"
# Distinguish the two new methods by their full signature.
names = {
    "parse::new" + args + T: "table_new",
    "parse::new" + args + I: "iterator_new",
    f"parse::next(_1: &mut {I}) -> Option<P>": "iterator_next",
    "parse::len" + table + ") -> usize": "table_len",
    "parse::is_empty" + table + ") -> bool": "table_empty",
    "parse::get" + table + ", _2: usize) -> Result<P, ParseError>": "table_get",
    "section::get_data_range(_1: &SectionHeader) -> Result<(usize, usize), ParseError>": "section_range",
    "segment::get_file_data_range(_1: &ProgramHeader) -> Result<(usize, usize), ParseError>": "segment_range",
    "string_table::get_raw" + strings + "Result<&[u8], ParseError>": "string_raw",
    "string_table::get" + strings + "Result<&str, ParseError>": "string_get",
}


def require(test, context):
    if not test:
        raise ValueError(("unexpected ELF MIR", context))


def attempt(src, ty, bb, error="ParseError"):
    return [call(f"_{src-1} = <Result<{ty}, {error}> as Try>::branch(move _{src})", bb)]


def residual(src, local, ty, bb, error="ParseError"):
    kind = {"ParseError": "parse::", "Utf8Error": "core::str::", "TryFromIntError": "core::num::"}[error]
    op = "move" if error == "ParseError" else "copy"
    return [f"_{local} = {op} ((_{src} as Break).0: core::result::Result<core::convert::Infallible, {kind}{error}>);",
            call(f"_0 = <Result<{ty}, ParseError> as FromResidual<Result<Infallible, {error}>>>::"
                 f"from_residual(move _{local})", bb)]


def overflow(src, bb):
    return [f"_{src+1} = ParseError::IntegerOverflow;",
            call(f"_{src-1} = Option::<usize>::ok_or::<ParseError>(move _{src}, move _{src+1})", bb)]


def file_range(start, size):
    def convert(src, field, bb):
        return [f"_{src} = copy ((*_1).{field}: u64);",
                call(f"_{src-1} = <u64 as TryInto<usize>>::try_into(move _{src})", bb)]
    e = "TryFromIntError"
    return [convert(4, start, 1), attempt(3, "usize", 2, e), discr(5, 2, 4, 5, 3), ["unreachable;"],
            ["_7 = copy ((_2 as Continue).0: usize);", *convert(10, size, 7)],
            residual(2, 6, rng, 6, e), [goto(19)], attempt(9, "usize", 8, e), discr(11, 8, 9, 10, 3),
            ["_13 = copy ((_8 as Continue).0: usize);",
             call("_16 = core::num::<impl usize>::checked_add(copy _7, move _13)", 12)],
            residual(8, 12, rng, 11, e), [goto(18)], overflow(16, 13), attempt(15, "usize", 14),
            discr(18, 14, 15, 16, 3),
            ["_20 = copy ((_14 as Continue).0: usize);", "_21 = (copy _7, copy _20);",
             "_0 = Result::<(usize, usize), ParseError>::Ok(move _21);", goto(20)],
            residual(14, 19, rng, 17), [goto(18)], [goto(19)], [goto(20)], ret]


def data(i, field=2):
    return f"_{i} = no_retag copy ((*_1).{field}: &[u8]);"


def bad(i, ty, target):
    return [f"_{i+1} = copy _2 as u64 (IntToInt);", f"_{i} = ParseError::BadOffset(move _{i+1});",
            f"_0 = Result::<{ty}, ParseError>::Err(move _{i});", goto(target)]


def empty(i, dst, field=2):
    return [[data(i, field), call(f"_{dst} = {B}::is_empty(move _{i})", 1)], [branch(dst, 3, 2)]]


def parse(i, buf, cursor, dst, target):
    return [f"_{i} = copy ((*_1).0: E);", f"_{i+1} = copy ((*_1).1: file::Class);",
            f"_{i+2} = &mut {cursor};", data(buf),
            call(f"_{dst} = {A}::parse_at::<E>(move _{i}, move _{i+1}, move _{i+2}, move _{buf})", target)]


def table_get(op):
    return [*empty(24, 3), bad(4, "P", 16),
            ["_7 = copy ((*_1).1: file::Class);", call(f"_6 = {A}::size_for(move _7)", 4)],
            [call("_11 = core::num::<impl usize>::checked_mul(copy _2, move _6)", 5)],
            overflow(11, 6), attempt(10, "usize", 7), discr(13, 9, 9, 10, 8), ["unreachable;"],
            ["_15 = copy ((_9 as Continue).0: usize);", "_8 = copy _15;", "_17 = copy _8;", data(25),
             "_18 = PtrMetadata(copy _25);", f"_16 = {op}(move _17, move _18);", branch(16, 13, 12)],
            residual(9, 14, "P", 11), [goto(15)], bad(19, "P", 15),
            parse(21, 26, "_8", 0, 14), [goto(16)], [goto(16)], ret]


def construct(iterator, start):
    ty = "ParsingIterator" if iterator else "ParsingTable"
    offset = f"offset: const {start}_usize, " if iterator else ""
    return [[f"_0 = {ty}::<'_, E, P> {{ endian: copy _1, class: copy _2, data: copy _3, "
             f"{offset}pd: const ZeroSized: PhantomData<&P> }};", "return;"]]


def raw(cb):
    return [*empty(25, 3, 0), bad(4, "&[u8]", 19),
            [data(26, 0), "_9 = core::ops::RangeFrom::<usize> { start: copy _2 };",
             call(f"_8 = {B}::get::<core::ops::RangeFrom<usize>>(move _26, move _9)", 4)],
            ["_11 = copy _2 as u64 (IntToInt);", "_10 = ParseError::BadOffset(copy _11);",
             call("_7 = Option::<&[u8]>::ok_or::<ParseError>(move _8, move _10)", 5)],
            attempt(7, "&[u8]", 6), discr(12, 6, 8, 9, 7), ["unreachable;"],
            ["_14 = copy ((_6 as Continue).0: &[u8]);", call(f"_19 = {B}::iter(copy _14)", 11)],
            residual(6, 13, "&[u8]", 10), [goto(19)],
            ["_18 = &mut _19;", call(f"_17 = <core::slice::Iter<'_, u8> as Iterator>::position::<{cb}>("
                                     f"move _18, const ZeroSized: {cb})", 12)],
            ["_20 = ParseError::StringTableMissingNul(copy _11);",
             call("_16 = Option::<usize>::ok_or::<ParseError>(move _17, move _20)", 13)],
            attempt(16, "usize", 14), discr(21, 15, 15, 16, 7),
            ["_23 = copy ((_15 as Continue).0: usize);", call(f"_24 = {B}::split_at(move _14, move _23)", 18)],
            residual(15, 22, "&[u8]", 17), [goto(19)],
            ["_27 = no_retag copy (_24.0: &[u8]);", "_0 = Result::<&[u8], ParseError>::Ok(copy _27);", goto(19)], ret]


fixed = {
    "from_utf8_error": [["_0 = ParseError::Utf8Error(copy _1);", "return;"]],
    "table_new": construct(False, 0),
    "iterator_next": [*empty(7, 2), ["_0 = Option::<P>::None;", goto(6)],
                      parse(4, 8, "((*_1).3: usize)", 3, 4), [call("_0 = Result::<P, ParseError>::ok(move _3)", 5)],
                      [goto(6)], ret],
    "table_len": [[data(6), "_2 = PtrMetadata(copy _6);", "_4 = copy ((*_1).1: file::Class);",
                   call(f"_3 = {A}::size_for(move _4)", 1)],
                  ["_5 = Eq(copy _3, const 0_usize);",
                   'assert(!move _5, "attempt to divide `{}` by zero", copy _2) -> [success: bb2, unwind unreachable];'],
                  ["_0 = Div(move _2, move _3);", "return;"]],
    "table_empty": [[call("_2 = ParsingTable::<'_, E, P>::len(move _1)", 1)],
                    ["_0 = Eq(move _2, const 0_usize);", "return;"]],
    "string_get": [[call("_4 = StringTable::<'_>::get_raw(move _1, move _2)", 1)], attempt(4, "&[u8]", 2),
                   discr(5, 3, 4, 5, 3), ["unreachable;"],
                   ["_7 = copy ((_3 as Continue).0: &[u8]);", call("_9 = from_utf8(move _7)", 7)],
                   residual(3, 6, "&str", 6), [goto(12)], attempt(9, "&str", 8, "Utf8Error"), discr(10, 8, 9, 10, 3),
                   ["_12 = copy ((_8 as Continue).0: &str);", "_0 = Result::<&str, ParseError>::Ok(copy _12);", goto(12)],
                   residual(8, 11, "&str", 11, "Utf8Error"), [goto(12)], ret],
}


def bind(graphs, fields, cb):
    values = {}
    for name, graph in fixed.items():
        require(graphs[name] == graph, name)
    for name, ty, prefix in (("section", "section::SectionHeader", "sh_"),
                             ("segment", "segment::ProgramHeader", "p_")):
        [[decl]] = fields[ty]
        kind, *members = decl.split()
        require(kind == "named", ty)
        g = graphs[name + "_range"]
        a, n = map(int, re.findall(r"copy \(\(\*_1\)\.(\d+): u64\)", str(g)))
        require(g == file_range(a, n), name)
        roles = {prefix+"offset": "offset", ("sh_size" if name == "section" else "p_filesz"): "size"}
        if name == "segment":
            roles["p_memsz"] = "_memorySize"
        values[name] = roles[members[a]] + " " + roles[members[n]]
    for ty, members in (("parse::ParsingTable", "endian class data pd"),
                        ("parse::ParsingIterator", "endian class data offset pd"),
                        ("string_table::StringTable", "data")):
        require(fields[ty] == [["named " + members]], ty)
    g = graphs["iterator_new"]
    values["initial"], = re.findall(r"offset: const (\d+)_usize", str(g))
    require(g == construct(True, values["initial"]), "iterator_new")
    g = graphs["table_get"]
    op, = re.findall(r"_16 = (Gt|Ge)\(", str(g))
    require(g == table_get(op), "table_get")
    values["strict"] = "true" if op == "Gt" else "false"
    require(graphs["string_raw"] == raw(cb), "string_raw")
    values["nul"], = re.findall(r"const (\d+)_u8", str(graphs["nul_test"]))
    require(graphs["nul_test"] == [["_3 = copy (*_2);", f"_0 = Eq(copy _3, const {values['nul']}_u8);", "return;"]],
            "string terminator")
    return values


def read(text, file):
    graphs, hits = {}, {}
    cb = None
    for pos, sig, body in bodies(text):
        match = re.fullmatch(r"fn (\w+)::<impl at engines/elf/src/\1\.rs:[\d: ]+>::(.+) \{", sig)
        if not match:
            continue
        name = "::".join(match.groups())
        if name.startswith("string_table::get_raw::{closure#0}("):
            cb, = re.findall(r"\{closure@engines/elf/src/string_table\.rs:[\d: ]+\}", sig)
            require(name == f"string_table::get_raw::{{closure#0}}(_1: &mut {cb}, _2: &u8) -> bool", sig)
            key = "nul_test"
        elif name == "parse::from(_1: Utf8Error) -> ParseError":
            key = "from_utf8_error"
        elif name in names:
            key = names[name]
            hits[file, text.count("\n", 0, pos)+1, sig] = "elf_ranges", key
        else:
            continue
        require(key not in graphs, key)
        graphs[key] = instructions(body)
    require(len(graphs) == len(names)+2 and cb is not None, ("incomplete ELF graphs", graphs.keys()))
    return graphs, hits, cb


def validate(arch, files, out):
    path, = [p for p in files if p.name.split("-")[0] == "elf"]
    fields = declarations(out / (arch + ".types"))[path.stem]
    graphs, hits, cb = read(path.read_text(), path.name)
    source = (here / "elf_ranges.lean.in").read_text()
    for key, value in bind(graphs, fields, cb).items():
        source = source.replace("@" + key + "@", value)
    # Re-bind changed graphs. The first mutation rejects offset == len;
    # the others read memory size instead of file size or scan for SOH.
    members = fields["segment::ProgramHeader"][0][0].split()[1:]
    size, memory = members.index("p_filesz"), members.index("p_memsz")
    changed = dict(graphs)
    for name, before, after in (("table_get", "Gt(", "Ge("),
                                ("segment_range", f"_10 = copy ((*_1).{size}:", f"_10 = copy ((*_1).{memory}:"),
                                ("nul_test", "0_u8", "1_u8")):
        changed[name] = [[s.replace(before, after) for s in block] for block in graphs[name]]
    wrong = bind(changed, fields, cb)
    source += f"""
theorem wrong_nul : raw {wrong['nul']} [65,0] 0 ≠ requiredRaw [65,0] 0 := by
  intro h
  cases h
theorem wrong_end : lookup {wrong['strict']} (table () () [0]) (fun _ => 1) 1 ≠
    request (table () () [0]) (fun _ => 1) 1 := by
  intro h
  cases h
theorem wrong_size :
    let offset := 4
    let _memorySize := 8
    fileRange {wrong['segment']} ≠ required offset 2 := by
  dsimp only
  intro h
  cases h
"""
    proofs = [*names.values(), "wrong_nul", "wrong_end", "wrong_size"]
    dest = out / (arch + "-elf-ranges.lean")
    dest.write_text(source + "".join(f"#print axioms {n}\n" for n in proofs) + "end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "ELF range, table and string contracts, three mutation witnesses")
    return hits
