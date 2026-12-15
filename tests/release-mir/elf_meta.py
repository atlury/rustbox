"""Release ELF loader calls, diagnostics and name lookup.

Assume validated 64-bit MIR, Rust Try, core slice, equality, iterator and
fmt bytecode semantics. Subparsers are arbitrary returning callbacks.
"""
import ast
import re

from elf_ranges import attempt, data, require, residual, rng
from fs_ops import call
from parse_ops import branch, discr, goto, ret
from values import bodies, check_lean, declarations, here, instructions, quote

ELF = "ElfBytes<'_, E>"
E = "ElfBytes::<'_, E>"
S = "ParsingTable<'_, E, SectionHeader>"
ST = "ParsingTable::<'_, E, SectionHeader>"
P = "ParsingTable<'_, E, ProgramHeader>"
FS = "parse::ParsingTable<'_, E, section::SectionHeader>"
FP = "parse::ParsingTable<'_, E, segment::ProgramHeader>"
STR = "StringTable<'_>"
STRO = "StringTable::<'_>"
TABLES = f"(Option<{S}>, Option<{STR}>)"
NAME = "Option<SectionHeader>"
GET = "<&[u8] as ReadBytesExt<'_>>::get_bytes"
SH = "SectionHeader"
BYTES = "&[u8]"
dead = ["unreachable;"]


def cont(dst, src, ty):
    return f"_{dst} = copy ((_{src} as Continue).0: {ty});"


def slice_call(src, start, buf, rg, dst, target, reverse=False):
    a, b = (start+1, start) if reverse else (start, start+1)
    return [*(f"_{start+i} = copy (((_{src} as Continue).0: {rng}).{i}: usize);" for i in range(2)),
            data(buf, 1), f"_{rg} = core::ops::Range::<usize> {{ start: copy _{a}, end: copy _{b} }};",
            call(f"_{dst} = {GET}(move _{buf}, move _{rg})", target)]


def segment(reverse):
    return [[call("_4 = ProgramHeader::get_file_data_range(move _2)", 1)], attempt(4, rng, 2),
            discr(5, 3, 4, 5, 3), dead, slice_call(3, 9, 8, 7, 0, 7, reverse),
            residual(3, 6, BYTES, 6), [goto(8)], [goto(8)], ret]


def minimal(short, long):
    return [
        [call(f"_3 = {GET}(copy _1, const core::ops::Range::<usize> "
              "{{ start: 0_usize, end: 16_usize }})", 1)],
        attempt(3, BYTES, 2), discr(4, 2, 4, 5, 3), dead,
        [cont(6, 2, BYTES), call("_8 = parse_ident::<E>(move _6)", 7)],
        residual(2, 5, ELF, 6), [goto(39)],
        attempt(8, "(E, Class, u8, u8)", 8), discr(9, 7, 9, 10, 3),
        [cont(11, 7, "(E, file::Class, u8, u8)"), "_13 = discriminant((_11.1: file::Class));",
         branch(13, 13, 12, 3)],
        residual(7, 10, ELF, 11), [goto(38)], [f"_12 = const {long}_usize;", goto(14)],
        [f"_12 = const {short}_usize;", goto(14)],
        ["_16 = core::ops::Range::<usize> { start: const 16_usize, end: move _12 };",
         call(f"_15 = {GET}(copy _1, move _16)", 15)],
        attempt(15, BYTES, 16), discr(17, 14, 17, 18, 3),
        [cont(19, 14, BYTES), call("_22 = FileHeader::<E>::parse_tail(move _11, move _19)", 20)],
        residual(14, 18, ELF, 19), [goto(37)], attempt(22, "FileHeader<E>", 21), discr(23, 21, 22, 23, 3),
        [cont(25, 21, "file::FileHeader<E>"), "_20 = copy _25;", "_28 = &_20;",
         call("_27 = find_shdrs::<E>(move _28, copy _1)", 25)],
        residual(21, 24, ELF, 24), [goto(36)], attempt(27, f"Option<{S}>", 26), discr(29, 26, 27, 28, 3),
        [cont(31, 26, f"core::option::Option<{FS}>"), "_34 = &_20;",
         call("_33 = find_phdrs::<E>(move _34, copy _1)", 30)],
        residual(26, 30, ELF, 29), [goto(35)], attempt(33, f"Option<{P}>", 31), discr(35, 32, 32, 33, 3),
        [cont(37, 32, f"core::option::Option<{FP}>"), "_39 = copy _20;",
         f"_38 = {E} {{ ehdr: move _39, data: copy _1, shdrs: copy _31, phdrs: copy _37 }};",
         f"_0 = Result::<{ELF}, ParseError>::Ok(move _38);", goto(39)],
        residual(32, 36, ELF, 34), *([goto(i)] for i in range(35, 40)), ret]


def strings(escape, link):
    def ok(src):
        return f"_0 = Result::<{TABLES}, ParseError>::Ok(move _{src});"
    hdr = "copy (((*_1).0: file::FileHeader<E>).16: u16);"
    opt, none = f"Option::<{S}>", f"const Option::<{STR}>::None"
    fields = [f"_{44+i} = copy (((_15 as Continue).0: section::SectionHeader).{i}: u{w});"
              for i, w in enumerate((32, 32, 64, 64, 64, 64, 32, 32, 64, 64))]
    return [
        [call(f"_3 = {E}::section_headers(copy _1)", 1)], discr(4, 3, 3, 4, 2), dead,
        [f"_7 = {opt}::None;", f"_6 = (move _7, {none});", ok(6), goto(33)],
        [f"_5 = copy ((_3 as Some).0: {FS});", "_2 = copy _5;", f"_8 = {hdr}",
         "switchInt(copy _8) -> [0: bb5, otherwise: bb6];"],
        ["_11 = copy _2;", f"_10 = {opt}::Some(move _11);", f"_9 = (move _10, {none});", ok(9), goto(33)],
        [f"_13 = {hdr}", "_12 = move _13 as usize (IntToInt);", f"_14 = {hdr}",
         f"switchInt(copy _14) -> [{escape}: bb7, otherwise: bb8];"],
        ["_17 = &_2;", call(f"_16 = {ST}::get(move _17, const 0_usize)", 9)], [goto(14)],
        attempt(16, SH, 10), discr(18, 15, 11, 12, 2),
        [*fields, f"_12 = copy _{link} as usize (IntToInt);", goto(14)],
        residual(15, 19, TABLES, 13), [goto(32)],
        ["_23 = &_2;", call(f"_22 = {ST}::get(move _23, move _12)", 15)],
        attempt(22, SH, 16), discr(24, 21, 17, 18, 2),
        [cont(26, 21, "section::SectionHeader"), "_20 = copy _26;", "_29 = &_20;",
         call("_28 = SectionHeader::get_data_range(move _29)", 20)],
        residual(21, 25, TABLES, 19), [goto(31)], attempt(28, rng, 21), discr(30, 27, 22, 23, 2),
        slice_call(27, 54, 43, 34, 33, 25), residual(27, 31, TABLES, 24), [goto(31)],
        attempt(33, BYTES, 26), discr(35, 32, 27, 28, 2),
        [cont(37, 32, BYTES), "_40 = copy _2;", f"_39 = {opt}::Some(move _40);",
         call(f"_42 = {STRO}::new(move _37)", 30)],
        residual(32, 36, TABLES, 29), [goto(31)],
        [f"_41 = Option::<{STR}>::Some(move _42);", "_38 = (move _39, move _41);", ok(38), goto(34)],
        [goto(32)], [goto(33)], [goto(34)], ret]


def find(cb):
    pair = (f"core::option::Option<{FS}>", f"core::option::Option<string_table::{STR}>")
    fields = [f"_{21+i} = copy (((_5 as Continue).0: ({', '.join(pair)})).{i}: {ty});"
              for i, ty in enumerate(pair)]
    return [
        [call(f"_6 = {E}::section_headers_with_strtab(move _1)", 1)], attempt(6, TABLES, 2),
        discr(7, 5, 4, 5, 3), dead,
        [*fields, "_10 = discriminant(_21);", "switchInt(move _10) -> [1: bb8, 0: bb7, otherwise: bb3];"],
        residual(5, 8, NAME, 6), [goto(12)],
        ["_13 = Option::<SectionHeader>::None;", f"_0 = Result::<{NAME}, ParseError>::Ok(move _13);", goto(12)],
        ["_9 = discriminant(_22);", "switchInt(move _9) -> [1: bb9, 0: bb7, otherwise: bb3];"],
        [f"_11 = copy ((_21 as Some).0: {FS});", f"_12 = copy ((_22 as Some).0: string_table::{STR});",
         "_3 = copy _11;", "_4 = copy _12;", "_17 = &_3;", call(f"_16 = {ST}::iter(move _17)", 10)],
        ["_15 = &mut _16;", "_19 = &_4;", "_20 = &_2;", f"_18 = {cb} {{ strtab: copy _19, name: copy _20 }};",
         call(f"_14 = <ParsingIterator<'_, E, SectionHeader> as Iterator>::find::<{cb}>(move _15, move _18)", 11)],
        [f"_0 = Result::<{NAME}, ParseError>::Ok(move _14);", goto(13)], [goto(13)], ret]


def predicate(skip):
    return [[f"_10 = no_retag copy ((*_1).0: &string_table::{STR});", "_6 = copy ((*_2).0: u32);",
             "_5 = move _6 as usize (IntToInt);", call(f"_4 = {STRO}::get(move _10, move _5)", 1)],
            discr(7, 4, 3, 2, 6), [f"_0 = const {skip};", goto(5)],
            ["_8 = copy ((_4 as Ok).0: &str);", "_3 = copy _8;", "_11 = no_retag copy ((*_1).1: &&str);",
             "_9 = &_3;", call("_0 = <&str as PartialEq>::eq(move _11, move _9)", 4)], [goto(5)], ret, dead]


# Rust's fmt argument bytecode is bound to this compiler release. Only the
# one- and two-payload forms occurring in ParseError are accepted.
FORMATS = [
    ("BadMagic", "[u8; 4]", "debug", 1),
    ("UnsupportedElfClass", "u8", "display", 1),
    ("UnsupportedElfEndianness", "u8", "display", 1),
    ("UnsupportedVersion", "u64", "display", 2),
    ("BadOffset", "u64", "upper_hex", 1),
    ("StringTableMissingNul", "u64", "upper_hex", 1),
    ("BadEntsize", "u64", "upper_hex", 2),
    ("UnexpectedSectionType", "u32", "display", 2),
    ("UnexpectedSegmentType", "u32", "display", 2),
    ("UnexpectedAlignment", "usize", "display", 1),
    ("SliceReadError", "usize", "upper_hex", 2)]
WRAPPED = [("Utf8Error", "str"), ("TryFromSliceError", "array"), ("TryFromIntError", "num")]
KINDS = [v[0] for v in FORMATS] + ["IntegerOverflow"] + [v[0] for v in WRAPPED]


def dispatch(local):
    targets = ", ".join(f"{i}: bb{16-i}" for i in range(15))
    return [[f"_{local} = discriminant((*_1));", f"switchInt(move _{local}) -> [{targets}, otherwise: bb1];"],
            dead] + [None]*15


def error_field(i, j):
    kind, module = WRAPPED[i]
    return f"_{j} = &(((*_1) as {kind}).0: core::{module}::{kind});"


def source(graph):
    g = dispatch(2)
    dyn = "&dyn core::error::Error"
    for i in range(3):
        j = 3+2*i
        g[4-i] = [error_field(i, j), f"_{j+1} = copy _{j} as {dyn} (PointerCoercion(Unsize, Implicit));",
                  f"_0 = Option::<{dyn}>::Some(copy _{j+1});", goto(17)]
    for i in range(5, 17):
        g[i] = [f"_0 = const Option::<{dyn}>::None;", goto(17)]
    require(graph == g+[ret], "source")
    return ", ".join("true" if "::Some(" in graph[16-i][-2] else "false" for i in range(15))


def literals(token, mode, n):
    marker = {"debug": b"\xc1 \x00\x00d", "display": b"\xc0", "upper_hex": b"\xc1 \x00\x80\x60"}[mode]
    raw = ast.literal_eval(token)
    fields = []
    rest = raw
    for _ in range(n):
        width = rest[0]
        require(0 < width < 128 and rest[width+1:].startswith(marker), token)
        fields.append(quote(rest[1:width+1].decode("ascii")))
        rest = rest[1+width+len(marker):]
    require(rest[-1:] == b"\0" and (len(rest) == 1 or 0 < rest[0] == len(rest)-2 < 128), token)
    return len(raw), fields + [quote(rest[1:-1].decode("ascii"))]


def display(graph):
    g, arms, base = dispatch(3), [], 4
    def write(i):
        g.extend([[call(f"_0 = Formatter::<'_>::write_fmt(move _2, move _{i})", len(g)+1)], [goto(60)]])
    for tag, (kind, ty, mode, n) in enumerate(FORMATS):
        expr = f"(((*_1) as {kind}).0: "
        if n == 1:
            init = "&" if not tag else "copy "
            block = [f"_{base} = {init}{expr}{ty});"]
            if not tag:
                ty = "&" + ty
        else:
            block = [f"_{base+j} = copy ({expr}({ty}, {ty})).{j}: {ty});" for j in range(n)]
        ref, args = base+n+1, base+2*n+1
        # Bind payload order from the MIR references, including BadEntsize.
        order = [int(re.fullmatch(r"_\d+ = &_(\d+);", graph[16-tag][n+j])[1])-base for j in range(n)]
        require(sorted(order) == list(range(n)), kind)
        block += [f"_{ref+j} = &_{base+k};" for j, k in enumerate(order)]
        for j in range(n):
            block.append(call(f"_{args+1+j} = fmt::rt::Argument::<'_>::new_{mode}::<{ty}>(move _{ref+j})", len(g)+j))
            if j == 0:
                g[16-tag] = block
            else:
                g.append(block)
            block = []
        vector = ", ".join(f"move _{args+1+j}" for j in range(n))
        token, = re.findall(r'const (b"[^"]*")', graph[len(g)][2])
        size, fields = literals(token, mode, n)
        end = args+n+1
        g.append([f"_{args} = [{vector}];", f"_{end} = &_{args};",
                  call(f"_{base+n} = Arguments::<'_>::new::<{size}, {n}>(const {token}, move _{end})", len(g)+1)])
        write(base+n)
        args = ", ".join(f"({fields[j]}, .{mode}, {'xy'[v]})" for j, v in enumerate(order))
        arms.append(f"  | {tag} => .text [{args}] {fields[-1]}")
        base = end+1
    g[5] = [call('_85 = Arguments::<\'_>::from_str(const "Integer overflow detected")', 55)]
    write(85)
    arms.append('  | 11 => .text [] "Integer overflow detected"')
    for i, (kind, _) in enumerate(WRAPPED):
        g[4-i] = [error_field(i, 86+i), call(f"_0 = <{kind} as Display>::fmt(move _{86+i}, move _2)", 57+i)]
        g.append([goto(60)])
        arms.append(f"  | {12+i} => .nested {i} x")
    require(graph == g+[ret], "display")
    return "\n".join(arms)


def validate(arch, files, out):
    path, = [p for p in files if p.name.startswith("elf-")]
    decl = declarations(out / (arch+".types"))[path.stem]
    require(decl["parse::ParseError"] == [[v, str(i), "unit" if i == 11 else "tuple 0"]
                                         for i, v in enumerate(KINDS)], "ParseError")
    require(decl["file::Class"] == [["ELF32", "0", "unit"], ["ELF64", "1", "unit"]], "Class")
    for kind, idx, field in [("elf_bytes::ElfBytes", 0, "ehdr"), ("elf_bytes::ElfBytes", 1, "data"),
                             ("file::FileHeader", 16, "e_shstrndx"), ("section::SectionHeader", 0, "sh_name"),
                             ("section::SectionHeader", 6, "sh_link"), ("section::SectionHeader", 7, "sh_info")]:
        require(decl[kind][0][0].split()[idx+1] == field, field)
    text, hits = path.read_text(), {}
    entries = [(pos, sig, body, re.sub(r"<impl at engines/elf/src/(?:parse|elf_bytes)\.rs:[\d: ]+>::", "", sig))
               for pos, sig, body in bodies(text)]

    def take(signature, theorem):
        (pos, sig, body), = [(i, s, b) for i, s, b, short in entries if short == f"fn {signature} {{"]
        hits[path.name, text.count("\n", 0, pos)+1, sig] = ("elf_meta", theorem)
        return instructions(body)

    def load(name, extra, ty):
        return take(f"elf_bytes::{name}(_1: &{ELF}{extra}) -> Result<{ty}, ParseError>", name)

    params = {}
    params["causes"] = source(take("parse::source(_1: &ParseError) -> Option<&dyn core::error::Error>", "cause"))
    fmt = "fn parse::fmt(_1: &ParseError, _2: &mut Formatter<'_>) -> Result<(), core::fmt::Error> {"
    # The derive(Debug) body has the same normalized name. Resolve the
    # handwritten Display implementation via its trait declaration.
    lines = (here.parents[1]/"engines/elf/src/parse.rs").read_text().splitlines()
    (pos, sig, body), = [(i, s, b) for i, s, b, short in entries if short == fmt and
                         lines[int(re.search(r"parse\.rs:(\d+):", s)[1])-1] == "impl core::fmt::Display for ParseError {"]
    hits[path.name, text.count("\n", 0, pos)+1, sig] = ("elf_meta", "diagnostic")
    params["arms"] = display(instructions(body))
    g = take(f"elf_bytes::minimal_parse(_1: &[u8]) -> Result<{ELF}, ParseError>", "minimal_parse")
    short, long = [int(re.fullmatch(r"_12 = const (\d+)_usize;", g[i][0])[1]) for i in (13, 12)]
    require(g == minimal(short, long), "minimal")
    params["ends"] = f"{short} {long}"
    g = load("section_headers_with_strtab", "", TABLES)
    escape = re.search(r"\[(\d+):", g[6][-1])[1]
    link = int(re.search(r"copy _(\d+) as", g[11][-2])[1])
    require(g == strings(escape, link), "strings")
    params["escape"], params["link"] = escape, {50: "Section.link", 51: "Section.info"}[link]
    g = load("section_header_by_name", ", _2: &str", NAME)
    cb, = re.findall(r"\{closure@engines/elf/src/elf_bytes\.rs:[\d: ]+\}", g[10][3])
    require(g == find(cb), "find")
    g = take(f"elf_bytes::section_header_by_name::{{closure#0}}(_1: &mut {cb}, _2: &SectionHeader) -> bool",
             "name_predicate")
    params["skip"] = re.fullmatch(r"_0 = const (false|true);", g[2][0])[1]
    require(g == predicate(params["skip"]), "predicate")
    g = load("segment_data", ", _2: &ProgramHeader", BYTES)
    rev = "start: copy _10," in g[4][3]
    require(g == segment(rev), "segment")
    params["range"] = "b a" if rev else "a b"
    src = (here / "elf_meta.lean.in").read_text()
    for k, v in params.items():
        src = src.replace(f"@{k}@", v)
    target = out / (arch+"-elf-meta.lean")
    names = [n for _, n in hits.values()]
    target.write_text(src + "".join(f"#print axioms {n}\n" for n in names) + "end Checked\n")
    check_lean(target, names)
    return hits
