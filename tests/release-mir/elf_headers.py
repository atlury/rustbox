"""ELF identification, class-specific file layout and header-table ranges.

Assume validated MIR and declarations, core slices, Try, widening casts on
the two 64-bit targets, and contracts of the checked ELF words, ParseAt and
ParsingTable constructors. Tables preserve the class/order and byte window.
The first section read at e_shoff is abstract. Its error takes precedence.
"""
import re
from elf_records import check, layout, match, size
from elf_ranges import attempt, residual
from parse_ops import branch, discr, goto, ret
from fs_ops import call
from values import bodies, check_lean, declarations, here, instructions

dead = ["unreachable;"]
ident = "(E, Class, u8, u8)"
header = "class endianness version osabi abiversion e_type e_machine e_entry e_phoff e_shoff e_flags e_ehsize e_phentsize e_phnum e_shentsize e_shnum e_shstrndx"


def exact(g, expected):
    check(len(g) == len(expected), len(g))
    for i, (a, b) in enumerate(zip(g, expected)):
        check(a == b, (i, a, b))


def promoted(text, sig, init):
    body, = re.findall(r"^const " + re.escape(sig) + r" = \{\n(.*?)^}", text, re.M | re.S)
    exact(instructions(body), [[*init, "return;"]])


def bounds(i, length, tag, target, op="copy"):
    return [f"_{tag} = Lt(const {i}_usize, copy _{length});",
            f'assert(move _{tag}, "index out of bounds: the length is {{}} but the index is {{}}", '
            f'{op} _{length}, const {i}_usize) -> [success: bb{target}, unwind unreachable];']


def index(dst, src, i):
    return f"_{dst} = copy (*_{src})[{i} of {i+1}];"


def verify(g):
    check(len(g) == 16 and len(g[0]) == 3 and len(g[11]) == 2, "unexpected verify_ident guard or version test")
    limit, = match(r"_2 = Le\(copy _3, const (\d+)_usize\);", g[0][1])
    ver, = match(r"switchInt\(copy _20\) -> \[(\d+): bb13, otherwise: bb12\];", g[11][1])
    exact(g, [["_3 = PtrMetadata(copy _1);", g[0][1], branch(2,2,1)],
              ["_4 = ParseError::SliceReadError(const (0_usize, 9_usize));",
               "_0 = Result::<(), ParseError>::Err(move _4);", goto(15)],
              [call("_6 = slice::<impl [u8]>::split_at(copy _1, const 4_usize)", 3)],
              ["_5 = copy (_6.0: &[u8]);", "_8 = &_5;",
               call("_7 = <&[u8] as PartialEq<[u8; 4]>>::ne(move _8, const file::verify_ident::promoted[0])", 4)],
              [branch(7,10,5)], ["_12 = PtrMetadata(copy _5);", *bounds(0,12,13,6)],
              *[[index(dst,5,i), *bounds(i+1,12,15+2*i,7+i)] for i,dst in enumerate([11,14,16])],
              [index(18,5,3), "_10 = [move _11, move _14, move _16, move _18];", "_9 = ParseError::BadMagic(move _10);",
               "_0 = Result::<(), ParseError>::Err(move _9);", goto(14)],
              bounds(6,3,21,11), [index(20,1,6),g[11][1]],
              ["_24 = copy _20 as u64 (IntToInt);", "_23 = (move _24, const 1_u64);", "_22 = ParseError::UnsupportedVersion(move _23);",
               "_0 = Result::<(), ParseError>::Err(move _22);", goto(14)],
              ["_0 = Result::<(), ParseError>::Ok(const ());", goto(15)], [goto(15)], ret])
    return f"{ver} {limit}"

def identification(take, text, proofs):
    promoted(text, "verify_ident::promoted[0]: &[u8; 4]", ["_1 = const abi::ELFMAGIC;", "_0 = &_1;"])
    promoted(text, "ELFMAGIC: [u8; 4]", ["_0 = [" + ", ".join(f"const abi::ELFMAG{i}" for i in range(4)) + "];"])
    magic = []
    for i in range(4):
        n, = re.findall(rf"^const ELFMAG{i}: u8 = const (\d+)_u8;$", text, re.M)
        magic.append(int(n))
    body = take("verify_ident(_1: &[u8]) -> Result<(), ParseError>", "verify_ident")
    version = verify(instructions(body))
    proofs["verify_ident"] = f"(d : Word.Bytes) : verify {magic} {version} d = verifySpec d := verified d"
    bad = verify(instructions(body.replace("[1: bb13", "[2: bb13")))
    proofs["bad_version"] = f": verify {magic} {bad} [127,69,76,70,1,2,1,0,0] ≠ some (.inr ()) := by decide"
    g = instructions(take(f"parse_ident(_1: &[u8]) -> Result<{ident}, ParseError>", "parse_ident"))
    a,b = match(r"switchInt\(copy _6\) -> \[(\d+): bb10, (\d+): bb9, otherwise: bb8\];", g[7][1])
    exact(g, [[call("_3 = verify_ident(copy _1)", 1)], attempt(3, "()", 2), discr(4, 2, 4, 5, 3), dead,
              ["_7 = PtrMetadata(copy _1);", *bounds(4, 7, 8, 7)], residual(2, 5, ident, 6), [goto(21)],
              [index(6, 1, 4), g[7][1]], ["_10 = ParseError::UnsupportedElfClass(copy _6);",
               f"_0 = Result::<{ident}, ParseError>::Err(move _10);", goto(20)],
              ["_9 = const Class::ELF64;", goto(11)], ["_9 = const Class::ELF32;", goto(11)],
              bounds(5, 7, 14, 12), [index(13, 1, 5), call("_12 = <E as EndianParse>::from_ei_data(move _13)", 13)],
              attempt(12, "E", 14), discr(15, 11, 15, 16, 3),
              ["_17 = copy ((_11 as Continue).0: E);", *bounds(7, 7, 20, 18)],
              residual(11, 16, ident, 17), [goto(20)], [index(19, 1, 7), *bounds(8, 7, 22, 19)],
              [index(21, 1, 8), "_18 = (copy _17, move _9, move _19, move _21);",
               f"_0 = Result::<{ident}, ParseError>::Ok(move _18);", goto(21)], [goto(21)], ret])
    proofs["ident_bounds"] = f"(d : Word.Bytes) : parseIdent {a} {b} d ≠ none := enough d"
    proofs["parse_ident"] = f"(d : Word.Bytes) : parseIdent {a} {b} d = identSpec d := identified d"


def cont(dst, src, ty="usize"):
    return f"_{dst} = copy ((_{src} as Continue).0: {ty});"


def tail(g):
    # Each lowered read consists of a call, Try branch, success binding and
    # error forwarding to a common epilogue. Track the class-specific join.
    graph = [[] for _ in range(98)]
    graph[0] = [f"_{3+i} = copy (_1.{i}: {ty});" for i, ty in enumerate(("E", "file::Class", "u8", "u8"))]
    graph[0].append("_7 = const 0_usize;")
    graph[3] = dead
    graph[17] = [branch(26, 34, 18)]
    starts = [0,4,9, 18,21,26, 34,37,42, 50,53,58,63,68,73,78]
    ends = [4,9,14, 21,26,31, 37,42,47, 53,58,63,68,73,78,83]
    widths = []
    for i,(start,end) in enumerate(zip(starts, ends)):
        dst = 8 + 6*i + (0 if i < 3 else 2)
        bits, = re.findall(r"::parse_u(16|32|64)_at", g[start][-1])
        widths.append(int(bits)//8)
        ty = "u" + bits
        bb = end-2 if i else 1
        op = "move" if i==15 else "copy"
        graph[start] += [f"_{dst+2} = &mut _7;",
                         call(f"_{dst+1} = <E as EndianParse>::parse_{ty}_at(copy _3, move _{dst+2}, {op} _2)", bb)]
        graph[bb] = attempt(dst+1, ty, bb+1)
        graph[bb+1] = discr(dst+3, dst, end, end+1, 3)
        graph[end] = [cont(dst+5, dst, ty)]
        if 3 <= i < 6:
            check(bits == "32", ty)
            graph[end].append(f"_{dst+23} = copy _{dst+5} as u64 (IntToInt);")
        graph[end+1] = residual(dst, dst+4, "FileHeader<E>", end+2)
        graph[end+2] = [goto([96,95,94,*([92]*6),91,90,89,88,87,86,86][i])]
    graph[14] += ["_27 = &_4;", call("_26 = <Class as PartialEq>::eq(move _27, const file::FileHeader::<E>::parse_tail::promoted[0])",17)]
    for n in (31,47):
        graph[n].append(goto(50))
    # Extract field order from the final constructor, including the same
    # three destinations assigned on both sides of the class branch.
    args, = match(r"_106 = FileHeader::<E> \{ (.*) \};", g[83][1])
    names = {}
    for arg in args.split(", "):
        name, reg = match(r"(\w+): (?:move|copy) _(\d+)", arg)
        names[int(reg)] = name
    fixed = {3:"endianness", 4:"class", 5:"osabi", 6:"abiversion"}
    check(len(args.split(", ")) == len(names) == 17 and fixed.items() <= names.items(), names)
    graph[83] += [g[83][1], "_0 = Result::<FileHeader<E>, ParseError>::Ok(move _106);", goto(97)]
    for i in range(86,97):
        graph[i] = [goto(93 if i==91 else i+1)]
    graph[97] = ret
    exact(g, graph)
    keys = [names[i] for i in [13,19,25,51,57,63,69,75,81,87,93,99,105]]
    return [layout(zip(keys, widths[:3]+widths[i:i+3]+widths[9:])) for i in (3,6)]


def table_graph(g, ph):
    name = "ProgramHeader" if ph else "SectionHeader"
    tab = f"ParsingTable<'_, E, {name}>"
    ty = f"Option<{tab}>"
    err = "TryFromIntError"
    # ELF64->usize and u32->usize are lossless on both supported targets.
    def convert(src, field, target):
        return [f"_{src} = copy ((*_1).{field}: u64);",
                call(f"_{src-1} = <u64 as TryInto<usize>>::try_into(move _{src})", target)]
    def count(src,field,yes,no):
        return [f"_{src} = copy ((*_1).{field}: u16);", "_25 = move _" + str(src) + " as usize (IntToInt);",
                f"_{src+1} = copy _25;", f"switchInt(copy _{src+1}) -> [{mark}: bb{yes}, otherwise: bb{no}];"]
    mark, = re.findall(r"\[(\d+): bb", g[2 if ph else 6][-1])
    off, unreachable, end = (8,7,57) if ph else (9,5,51)
    parse = ["_16 = copy ((*_1).1: E);", "_17 = copy ((*_1).0: file::Class);", "_18 = &mut _13;",
             call("_15 = <SectionHeader as ParseAt>::parse_at::<E>(move _16, move _17, move _18, copy _2)", 11)]
    graph = [[f"_3 = copy ((*_1).{off}: u64);", "switchInt(copy _3) -> [0: bb1, otherwise: bb2];"],
             [f"_4 = Option::<{tab}>::None;", f"_0 = Result::<{ty}, ParseError>::Ok(move _4);", goto(end)]]
    if ph:
        graph += [count(5,13,3,4), convert(9,9,5), [goto(21)], attempt(8,"usize",6,err),
                  discr(10,7,8,9,7), dead, [cont(12,7), "_13 = copy _12;", *parse], residual(7,11,ty,10,err), [goto(55)]]
    else:
        graph += [convert(7,9,3), attempt(6,"usize",4,err), discr(8,5,6,7,5), dead,
                  [cont(10,5), *count(11,15,9,10)], residual(5,9,ty,8,err), [goto(50)], ["_13 = copy _10;", *parse], [goto(21)]]
    base = end+6
    fields = [f"_{base+i} = copy (((_14 as Continue).0: section::SectionHeader).{i}: u{bits});"
              for i,bits in enumerate([32,32,64,64,64,64,32,32,64,64])]
    bits, slot = (32,7) if ph else (64,5)
    graph += [
        attempt(15,"SectionHeader",12), discr(19,14,13,14,unreachable),
        [*fields, call(f"_22 = <u{bits} as TryInto<usize>>::try_into(move _{base+slot})",16)],
        residual(14,20,ty,15), [goto(end-3)], attempt(22,"usize",17,err), discr(23,21,18,19,unreachable),
        [cont(25,21), goto(21)], residual(21,24,ty,20,err), [goto(end-3)],
        ["_28 = copy ((*_1).0: file::Class);", f"_30 = copy ((*_1).{12 if ph else 14}: u16);",
         "_29 = move _30 as usize (IntToInt);", call(f"_27 = <{name} as ParseAt>::validate_entsize(move _28, move _29)",22)],
        attempt(27,"usize",23), discr(31,26,24,25,unreachable),
        [cont(33,26)], residual(26,32,ty,26), [goto(end-4)]]
    if ph:
        graph[24] += convert(36,8,27)
        graph += [attempt(35,"usize",28,err), discr(37,34,29,30,7), [cont(39,34)], residual(34,38,ty,31,err), [goto(52)]]
    # Shared checked_mul -> checked_add -> get_bytes -> table construction.
    at, r, b = (39,42,32) if ph else (10,36,27)
    graph[b-3].append(call(f"_{r} = core::num::<impl usize>::checked_mul(move _33, move _25)", b))
    graph += [
        [f"_{r+1} = ParseError::IntegerOverflow;", call(f"_{r-1} = Option::<usize>::ok_or::<ParseError>(move _{r}, copy _{r+1})",b+1)],
        attempt(r-1,"usize",b+2), discr(r+2,r-2,b+3,b+4,unreachable),
        [cont(r+4,r-2), call(f"_{r+7} = core::num::<impl usize>::checked_add(copy _{at}, move _{r+4})",b+6)],
        residual(r-2,r+3,ty,b+5), [goto(b+19)],
        [call(f"_{r+6} = Option::<usize>::ok_or::<ParseError>(move _{r+7}, move _{r+1})",b+7)],
        attempt(r+6,"usize",b+8), discr(r+8,r+5,b+9,b+10,unreachable),
        [cont(r+10,r+5), f"_{r+13} = core::ops::Range::<usize> {{ start: copy _{at}, end: copy _{r+10} }};",
         call(f"_{r+12} = <&[u8] as ReadBytesExt<'_>>::get_bytes(move _2, move _{r+13})",b+12)],
        residual(r+5,r+9,ty,b+11), [goto(b+18)], attempt(r+12,"&[u8]",b+13),
        discr(r+14,r+11,b+14,b+15,unreachable),
        [cont(r+16,r+11,"&[u8]"), f"_{r+19} = copy ((*_1).1: E);", f"_{r+20} = copy ((*_1).0: file::Class);",
         call(f"_{r+18} = ParsingTable::<'_, E, {name}>::new(move _{r+19}, move _{r+20}, move _{r+16})",b+17)],
        residual(r+11,r+15,ty,b+16), [goto(b+18)],
        [f"_{r+17} = Option::<{tab}>::Some(move _{r+18});", f"_0 = Result::<{ty}, ParseError>::Ok(move _{r+17});", goto(end)]]
    skip = 53 if ph else 47
    graph += [[goto((56 if ph else 49) if i == skip else i+1)] for i in range(b+18,end)] + [ret]
    exact(g, graph)
    return mark


def validate(arch, files, out):
    path, = [p for p in files if p.name.startswith("elf-")]
    text = path.read_text()
    decl = declarations(out / (arch + ".types"))[path.stem]
    check(decl["file::Class"] == [["ELF32","0","unit"], ["ELF64","1","unit"]], "Class")
    check(decl["file::FileHeader"] == [["named " + header]], "FileHeader")
    check(decl["section::SectionHeader"] == [["named sh_name sh_type sh_flags sh_addr sh_offset sh_size sh_link sh_info sh_addralign sh_entsize"]], "SectionHeader")
    defs = list(bodies(text))
    hits, proofs = {}, {}

    def take(sig, name):
        (i,s,body), = [(i,s,b) for i,s,b in defs if re.sub(r"<impl at engines/elf/src/file\.rs:[\d: ]+>::","",s) == f"fn {sig} {{"]
        hits[path.name,text.count("\n",0,i)+1,s] = "elf_headers", name
        if name == "parse_tail":
            promoted(text, s[3:].partition("(")[0] + "::promoted[0]: &Class", ["_1 = Class::ELF32;", "_0 = &_1;"])
        return body

    identification(take, text, proofs)
    body = take(f"file::parse_tail(_1: {ident}, _2: &[u8]) -> Result<FileHeader<E>, ParseError>", "parse_tail")
    a, b = tail(instructions(body))
    def spec(w):
        keys = "type machine version entry phoff shoff flags ehsize phentsize phnum shentsize shnum shstrndx".split()
        return layout(zip((k if k=="version" else "e_"+k for k in keys),[2,2,4,w,w,w,4,2,2,2,2,2,2]))
    proofs["parse_tail"] = (f": correct {a} {spec(4)} 36 ∧ correct {b} {spec(8)} 48 :=\n"
                            "  ⟨record_ok _ _ _ (by decide) (by decide), record_ok _ _ _ (by decide) (by decide)⟩")
    swap = body.replace("e_phoff: move _57, e_shoff: move _63", "e_phoff: move _63, e_shoff: move _57")
    bad = tail(instructions(swap))[0]
    proofs["swapped_offsets"] = f": ({bad} : Layout) ≠ {spec(4)} := by decide"
    for name, record, ph in [("find_shdrs","SectionHeader",False), ("find_phdrs","ProgramHeader",True)]:
        body = take(f"{name}(_1: &FileHeader<E>, _2: &[u8]) -> Result<Option<ParsingTable<'_, E, {record}>>, ParseError>", name)
        mark = table_graph(instructions(body), ph)
        mode = str(ph).lower()
        args = "shoff off" if ph else "off off"
        module = "segment" if ph else "section"
        size_body, = [b for _,s,b in defs if s.startswith(f"fn {module}::<impl at ") and
                      s.endswith("::size_for(_1: Class) -> usize {")]
        x,y = size(instructions(size_body))
        expected = "(if elf32 then 32 else 56)" if ph else "(if elf32 then 40 else 64)"
        proofs[name] = (f"(first : First) (elf32 : Bool) (off {'shoff ' if ph else ''}count width len : Nat) : "
                        f"table {mark} {mode} first {args} count width (if elf32 then {x} else {y}) len = "
                        f"lookupSpec {mode} first {args} count width {expected} len := lookup_ok {mode} first {args} _ _ _ _")
        if ph:
            bad = table_graph(instructions(body.replace("[65535: bb3", "[65534: bb3")), ph)
            example = "true (fun _ => .inr (3,1)) 64 128 65535 56 56 184"
        else:
            bad = table_graph(instructions(body.replace("[0: bb9,", "[1: bb9,")), ph)
            example = "false (fun _ => .inr (3,1)) 64 64 0 64 64 256"
        proofs[name+"_extended"] = f": table {bad} {example} ≠ lookupSpec {example} := by decide"
    proofs["exact_window"] = ("(off n w expected len lo hi : Nat) (found : checkedRange off n w expected len = .inr (some (lo,hi))) : "
                              "lo = off ∧ w = expected ∧ hi - lo = n * expected ∧ hi ≤ len ∧ hi < 2^64 := window _ _ _ _ _ _ _ found")
    src = (here / "elf_words.lean.in").read_text().replace("namespace Checked", "namespace Checked.Word")
    src += "end Checked.Word\n" + (here / "elf_records.lean.in").read_text().removeprefix("import Std\n")
    src += (here / "elf_headers.lean.in").read_text()
    dest = out / (arch + "-elf-headers.lean")
    dest.write_text(src + "".join(f"\ntheorem {k} {v}\n#print axioms {k}\n" for k,v in proofs.items()) + "end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "ELF identification, header and lookup operations")
    return hits
