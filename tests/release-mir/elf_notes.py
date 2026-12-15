"""Check ELF note decoding, names and numeric label selection.

Trust validated release MIR and declarations on the two 64-bit targets, core
checked arithmetic, Option/Result/Try, slices and character trimming. UTF-8
decoding is an input to the name theorem. Compose the AnyEndian word and
record contracts, rechecking NoteHeader and NoteGnuAbiTag as dependencies.
"""
import re

from elf_ranges import attempt, fixed, residual
from elf_records import check, layout, match, parse
from fs_ops import call
from parse_ops import branch, discr, goto, ret
from values import bodies, check_lean, declarations, here, instructions

# Independent ABI names by contiguous run. Keys omitted here must return None.
labels = {
    "e_osabi": ("u8", "ELFOSABI", {0: "SYSV HPUX NETBSD LINUX",
        6: "SOLARIS AIX IRIX FREEBSD TRU64 MODESTO OPENBSD OPENVMS NSK AROS FENIXOS CLOUDABI OPENVOS"}),
    "sh_type": ("u32", "SHT", {0: "NULL PROGBITS SYMTAB STRTAB RELA HASH DYNAMIC NOTE NOBITS REL SHLIB DYNSYM",
        14: "INIT_ARRAY FINI_ARRAY PREINIT_ARRAY GROUP SYMTAB_SHNDX",
        0x6ffffff5: "GNU_ATTRIBUTES GNU_HASH GNU_LIBLIST", 0x6ffffffd: "GNU_VERDEF GNU_VERNEED GNU_VERSYM"}),
    "p_type": ("u32", "PT", {0: "NULL LOAD DYNAMIC INTERP NOTE SHLIB PHDR TLS",
        0x6474e550: "GNU_EH_FRAME GNU_STACK GNU_RELRO GNU_PROPERTY"}),
    "st_symtype": ("u8", "STT", {0: "NOTYPE OBJECT FUNC SECTION FILE COMMON TLS", 10: "GNU_IFUNC"}),
    "st_bind": ("u8", "STB", {0: "LOCAL GLOBAL WEAK", 10: "GNU_UNIQUE"}),
    "st_vis": ("u8", "STV", {0: "DEFAULT INTERNAL HIDDEN PROTECTED"}),
    "d_tag": ("i64", "DT", {
        0: "NULL NEEDED PLTRELSZ PLTGOT HASH STRTAB SYMTAB RELA RELASZ RELAENT STRSZ SYMENT INIT FINI SONAME "
           "RPATH SYMBOLIC REL RELSZ RELENT PLTREL DEBUG TEXTREL JMPREL BIND_NOW INIT_ARRAY FINI_ARRAY "
           "INIT_ARRAYSZ FINI_ARRAYSZ RUNPATH FLAGS",
        32: "PREINIT_ARRAY PREINIT_ARRAYSZ SYMTAB_SHNDX",
        0x37146000: "GUILE_GC_ROOT GUILE_GC_ROOT_SZ GUILE_ENTRY GUILE_VM_VERSION GUILE_FRAME_MAPS",
        0x6000000d: "LOOS",
        0x6ffffdf5: "GNU_PRELINKED GNU_CONFLICTSZ GNU_LIBLISTSZ CHECKSUM PLTPADSZ MOVEENT MOVESZ FEATURE_1 "
                    "POSFLAG_1 SYMINSZ SYMINENT",
        0x6ffffef5: "GNU_HASH TLSDESC_PLT TLSDESC_GOT GNU_CONFLICT GNU_LIBLIST CONFIG DEPAUDIT AUDIT PLTPAD "
                    "MOVETAB SYMINFO",
        0x6ffffff0: "VERSYM", 0x6ffffff9: "RELACOUNT RELCOUNT FLAGS_1 VERDEF VERDEFNUM VERNEED VERNEEDNUM",
        0x6ffff000: "HIOS", 0x70000000: "LOPROC", 0x7fffffff: "HIPROC"}),
}


def switches(g):
    last = len(g) - 1
    check(len(g[0]) == 1 and g[-1] == ret and
          g[1] == ["_0 = const Option::<&str>::None;", goto(last)], g[:2])
    cases, = match(r"switchInt\(copy _1\) -> \[(.+), otherwise: bb1\];", g[0][0])
    out, seen = {}, set()
    for case in cases.split(", "):
        key, bb = map(int, match(r"(\d+): bb(\d+)", case))
        check(key not in out and 2 <= bb < last and g[bb][1:] == [goto(last)], case)
        out[key], = match(r'_0 = Option::<&str>::Some\(const "([A-Z0-9_]+)"\);', g[bb][0])
        seen.add(bb)
    check(seen == set(range(2, last)), seen)
    return out


def pairs(values):
    return "[" + ",".join(f'({k},"{v}")' for k, v in values.items()) + "]"


def label_proof(name, g):
    _, prefix, runs = labels[name]
    spec = {start+i: prefix+"_"+key for start, run in runs.items() for i, key in enumerate(run.split())}
    actual = pairs(switches(g))
    return (f"theorem {name}_to_str (x : Int) : dispatch x {actual} = List.lookup x {pairs(spec)} "
            f":= labels_ok _ _ rfl x\n")


N = "Note<'_>"
ADD = "core::num::<impl usize>::checked_add"
SIZE = "TryFromIntError"


def name_graph():
    return [["_8 = no_retag copy ((*_1).1: &[u8]);", call("_3 = from_utf8(move _8)", 1)],
            attempt(3, "&str", 2, "Utf8Error"), discr(4, 2, 4, 5, 3), ["unreachable;"],
            ["_6 = copy ((_2 as Continue).0: &str);",
             call(r"_7 = str::<impl str>::trim_end_matches::<char>(move _6, const '\0')", 7)],
            residual(2, 5, "&str", 6, "Utf8Error"), [goto(8)],
            ["_0 = Result::<&str, ParseError>::Ok(copy _7);", goto(8)], ret]


def checked(src, bb, mode="copy"):
    return call(f"_{src-1} = Option::<usize>::ok_or::<ParseError>(move _{src}, {mode} _20)", bb)


def field(first):
    """Name and descriptor share checked sizing, slice, cursor and padding edges."""
    bb, i, k, fail = (9, 11, 23, 76) if first else (34, 43, 54, 74)
    literal = ["_20 = ParseError::IntegerOverflow;"] if first else []
    data = "copy" if first else "move"
    return [
        attempt(i+2, "usize", bb+1, SIZE), discr(i+3, i+1, bb+2, bb+3, 5),
        [f"_{i+5} = copy ((_{i+1} as Continue).0: usize);",
         call(f"_{i+8} = {ADD}(copy _{i}, move _{i+5})", bb+5)],
        residual(i+1, i+4, N, bb+4, SIZE), [goto(fail+1)],
        [*literal, checked(i+8, bb+6)], attempt(i+7, "usize", bb+7), discr(k-2, i+6, bb+8, bb+9, 5),
        [f"_{k} = copy ((_{i+6} as Continue).0: usize);",
         f"_{k+3} = core::ops::Range::<usize> {{ start: copy _{i}, end: copy _{k} }};",
         call(f"_{k+2} = <&[u8] as ReadBytesExt<'_>>::get_bytes({data} _5, move _{k+3})", bb+11)],
        residual(i+6, k-1, N, bb+10), [goto(fail)],
        attempt(k+2, "&[u8]", bb+12), discr(k+4, k+1, bb+13, bb+14, 5),
        [f"_{k+6} = copy ((_{k+1} as Continue).0: &[u8]);", f"(*_4) = copy _{k};", f"_{k+9} = copy (*_4);",
         f"_{k+8} = Rem(move _{k+9}, copy _3);", f"_{k+7} = Gt(move _{k+8}, const 0_usize);",
         branch(k+7, bb+23, bb+16)],
        residual(k+1, k+5, N, bb+15), [goto(fail)],
        [f"_{k+13} = copy (*_4);", f"_{k+16} = copy (*_4);", f"_{k+15} = Rem(move _{k+16}, copy _3);",
         f"_{k+14} = Sub(copy _3, move _{k+15});", call(f"_{k+12} = {ADD}(move _{k+13}, move _{k+14})", bb+17)],
        [checked(k+12, bb+18, data)], attempt(k+11, "usize", bb+19), discr(k+17, k+10, bb+20, bb+21, 5),
        [f"_{k+19} = copy ((_{k+10} as Continue).0: usize);", f"(*_4) = copy _{k+19};", goto(bb+24)],
        residual(k+10, k+18, N, bb+22), [goto(fail)], [goto(bb+24)]]


def success(local):
    return [f"_0 = Result::<Note<'_>, ParseError>::Ok(move _{local});", goto(73)]


def fallback(local):
    return [f"_{local+1} = NoteAny::<'_> {{ n_type: copy _91, name: copy _29, desc: copy _60 }};",
            f"_{local} = Note::<'_>::Unknown(move _{local+1});", *success(local)]


def note_graph(magic, abi, build, fields):
    return [
        ["switchInt(copy _3) -> [0: bb1, otherwise: bb2];"],
        ["_6 = ParseError::UnexpectedAlignment(copy _3);", "_0 = Result::<Note<'_>, ParseError>::Err(move _6);", goto(79)],
        [call("_8 = <NoteHeader as ParseAt>::parse_at::<E>(copy _1, const Class::ELF32, copy _4, copy _5)", 3)],
        attempt(8, "NoteHeader", 4), discr(9, 7, 6, 7, 5), ["unreachable;"],
        [*(f"_{89+i} = move (((_7 as Continue).0: note::NoteHeader).{col}: u64);" for i,col in enumerate(fields)),
         "_11 = copy (*_4);", call("_13 = <u64 as TryInto<usize>>::try_into(move _89)", 9)],
        residual(7, 10, N, 8), [goto(78)], *field(True),
        ["_43 = copy (*_4);", call("_45 = <u64 as TryInto<usize>>::try_into(move _90)", 34)], *field(False),
        ["_74 = PtrMetadata(copy _29);", "switchInt(copy _74) -> [4: bb60, otherwise: bb59];"], fallback(87),
        *([f"switchInt(copy (*_29)[{i} of 4]) -> [{x}: bb{61+i}, otherwise: bb59];"] for i,x in enumerate(magic)),
        [f"switchInt(copy _91) -> [{abi}: bb67, {build}: bb66, otherwise: bb65];"], fallback(85),
        ["_84 = NoteGnuBuildId::<'_>(copy _60);", "_83 = Note::<'_>::GnuBuildId(move _84);", *success(83)],
        ["_75 = const 0_usize;", "_79 = &mut _75;",
         call("_78 = <NoteGnuAbiTag as ParseAt>::parse_at::<E>(move _1, move _2, move _79, move _60)", 68)],
        attempt(78, "NoteGnuAbiTag", 69), discr(80, 77, 70, 71, 5),
        ["_82 = copy ((_77 as Continue).0: note::NoteGnuAbiTag);",
         "_76 = Note::<'_>::GnuAbiTag(copy _82);", *success(76)], residual(77, 81, N, 72),
        [goto(74)], [goto(79)], *([goto(i)] for i in range(75, 80)), ret]


def bind(g):
    magic = [int(match(r"switchInt\(copy \(\*_29\)\[\d of 4\]\) -> \[(\d+): bb\d+, otherwise: bb59\];", bb[0])[0])
             for bb in g[60:64]]
    abi, build = match(r"switchInt\(copy _91\) -> \[(\d+): bb67, (\d+): bb66, otherwise: bb65\];", g[64][0])
    fields = [match(r"_\d+ = move \(\(\(_7 as Continue\)\.0: note::NoteHeader\)\.(\d+): u64\);", stmt)[0]
              for stmt in g[6][:3]]
    check(sorted(fields) == ["0","1","2"], fields)
    expected = note_graph(magic, abi, build, fields)
    check(len(g) == len(expected), len(g))
    for index, (a, b) in enumerate(zip(g, expected)):
        check(a == b, (index, a, b))
    return {"codes": f"{magic} {abi} {build}", "namesz": fields[0], "descsz": fields[1], "kind": fields[2]}


def validate(arch, files, out):
    path, = [p for p in files if p.name.startswith("elf-")]
    text = path.read_text()
    table = declarations(out / (arch+".types"))[path.stem]
    check(table["file::Class"] == [["ELF32","0","unit"], ["ELF64","1","unit"]], "Class")
    check(table["note::NoteHeader"] == [["named n_namesz n_descsz n_type"]], "NoteHeader")
    check(table["note::NoteAny"] == [["named n_type name desc"]], "NoteAny")
    check(table["note::NoteGnuBuildId"] == [["tuple 0"]], "NoteGnuBuildId")
    hits, graphs, records, conversions = {}, {}, {}, []
    signatures = {f"fn {k}_to_str(_1: {t}) -> Option<&str> {{": k for k, (t, *_) in labels.items()}
    signatures.update({
        "parse_at(_1: E, _2: Class, _3: usize, _4: &mut usize, _5: &[u8]) -> Result<Note<'_>, ParseError> {": "note_parse",
        "name_str(_1: &NoteAny<'_>) -> Result<&str, ParseError> {": "note_name",
    })
    for pos, sig, body in bodies(text):
        m = re.fullmatch(r"fn (note::<impl at engines/elf/src/note\.rs:[\d: ]+>)::(.+)", sig)
        method = m[2] if m else sig
        if re.fullmatch(r"fn parse::<impl at engines/elf/src/parse\.rs:[\d: ]+>::from\(_1: Utf8Error\) -> ParseError \{", sig):
            conversions.append(instructions(body))
        elif method in signatures:
            name = signatures[method]
            check(name not in graphs, method)
            graphs[name] = instructions(body)
            theorem = name+"_to_str" if name in labels else name
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "elf_notes", theorem
        elif m and (record := re.fullmatch(r"parse_at\(_1: E, _2: Class, _3: &mut usize, _4: &\[u8\]\) -> "
                                           r"Result<(NoteHeader|NoteGnuAbiTag), ParseError> \{", method)):
            key = record[1]
            check(key not in records, key)
            narrow, wide = parse(key, m[1], instructions(body), text)
            if key == "NoteGnuAbiTag":
                check(narrow == wide, key)
            records[key] = layout(narrow)
    check(conversions == [fixed["from_utf8_error"]], "UTF-8 error conversion")
    check(set(graphs) == set(signatures.values()), graphs.keys())
    check(graphs["note_name"] == name_graph(), "name_str")
    template = (here / "elf_words.lean.in").read_text().replace("namespace Checked", "namespace Checked.Word")
    template += "end Checked.Word\n" + (here / "elf_records.lean.in").read_text().removeprefix("import Std\n")
    terms = bind(graphs["note_parse"])
    terms.update(header=records["NoteHeader"], tag=records["NoteGnuAbiTag"])
    source = template + (here / "elf_notes.lean.in").read_text()
    for key, value in terms.items():
        source = source.replace("@"+key+"@", value)
    source += "".join(label_proof(k, graphs[k]) for k in labels)
    # Re-decode mutations in GNU recognition, header fields and visibility labels.
    bad_tag = bind([[s.replace("3: bb66", "4: bb66") for s in bb] for bb in graphs["note_parse"]])["codes"]
    swapped = bind([[re.sub(r"NoteHeader\)\.([01]):", lambda m: f"NoteHeader).{1-int(m[1])}:", s)
                     for s in bb] for bb in graphs["note_parse"]])
    bad_vis = switches([[s.replace("STV_DEFAULT", "STV_HIDDEN") for s in bb] for bb in graphs["st_vis"]])
    source += f"""
theorem wrong_length :
    member [("n_namesz",4),("n_descsz",16),("n_type",1)] {swapped['namesz']} ≠ 4 := by decide
theorem wrong_build (tag : Bytes → Result) :
    classify {bad_tag} tag [71,78,85,0] [255] 3 ≠ identify tag [71,78,85,0] [255] 3 := by
  intro h
  cases h
theorem wrong_vis : dispatch 0 {pairs(bad_vis)} ≠ some "STV_DEFAULT" := by decide
"""
    proofs = [name for _, name in hits.values()] + ["wrong_length", "wrong_build", "wrong_vis"]
    dest = out / (arch+"-elf-notes.lean")
    dest.write_text(source + "".join(f"#print axioms {p}\n" for p in proofs) + "end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "ELF note and label contracts and three disagreement witnesses")
    return hits
