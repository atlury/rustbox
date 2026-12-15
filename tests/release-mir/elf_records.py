"""Lower complete ParseAt graphs to ordered typed reads, including failure edges.

Assume validated MIR, Try/FromResidual for Result, a valid Class and a scalar
reader which advances by its width only on success. Positive widths are
unsigned. Underscore consumes the reserved ELF64 compression word.
"""
import json
import re

from values import bodies, check_lean, declarations, here, instructions

# gABI record order, independent of Rust field order. W is the class word.
layouts = {
    "CompressionHeader": ("ch_", "type4 sizeW addralignW", "type4 _4 sizeW addralignW"),
    "Dyn": ("d_", "tag-W unW"),
    "Rel": ("r_", "offsetW infoW"),
    "Rela": ("r_", "offsetW infoW addend-W"),
    "SectionHeader": ("sh_", "name4 type4 flagsW addrW offsetW sizeW link4 info4 addralignW entsizeW"),
    "ProgramHeader": ("p_", "type4 offsetW vaddrW paddrW fileszW memszW flags4 alignW",
                      "type4 flags4 offsetW vaddrW paddrW fileszW memszW alignW"),
    "Symbol": ("st_", "name4 valueW sizeW info1 other1 shndx2", "name4 info1 other1 shndx2 valueW sizeW"),
    "VerDef": ("vd_", "!2 flags2 ndx2 cnt2 hash4 aux4 next4"),
    "VerDefAux": ("vda_", "name4 next4"),
    "VerNeed": ("vn_", "!2 cnt2 file4 aux4 next4"),
    "VerNeedAux": ("vna_", "hash4 flags2 other2 name4 next4"),
    "NoteGnuAbiTag": ("", "os4 major4 minor4 subminor4"),
    "NoteHeader": ("n_", "nameszW descszW typeW"),
}


def spec(name, word):
    prefix, *formats = layouts[name]
    result = []
    for item in formats[-1 if word == 8 else 0].replace("W", str(word)).split():
        field, width = re.fullmatch(r"(\w+|!)(-?\d)", item).groups()
        result.append((field if field in ("!", "_") else prefix + field, int(width)))
    return result


def check(cond, detail):
    if not cond:
        raise ValueError(("ELF graph", detail))


def match(pattern, stmt):
    m = re.fullmatch(pattern, stmt)
    check(m, stmt)
    return m.groups()


def size(g):
    if len(g) == 1 and g[0][1:] == ["return;"]:
        return [int(match(r"_0 = const (\d+)_usize;", g[0][0])[0])] * 2
    if len(g) == 2:
        check(g[0] == ["_2 = core::mem::size_of::<u32>() -> [return: bb1, unwind unreachable];"]
              and g[1][1:] == ["return;"], g)
        return [4 * int(match(r"_0 = Mul\(move _2, const (\d+)_usize\);", g[1][0])[0])] * 2
    check(len(g) == 5 and g[:2] == [["_2 = discriminant(_1);",
          "switchInt(move _2) -> [0: bb3, 1: bb2, otherwise: bb1];"], ["unreachable;"]]
          and g[-1] == ["return;"] and all(g[i][1:] == ["goto -> bb4;"] for i in (2, 3)), g)
    return [int(match(r"_0 = const (\d+)_usize;", g[i][0])[0]) for i in (3, 2)]


def parse(name, owner, g, text):
    seen = set()

    def block(i):
        seen.add(i)
        return g[i]

    def finish(i):
        for _ in range(len(g)):
            if block(i) == ["return;"]:
                return
            stmt, = block(i)
            i = int(match(r"goto -> bb(\d+);", stmt)[0])
        raise ValueError("cyclic ELF return")

    def path(word):
        i = 0
        if block(0)[0] == "_5 = discriminant(_2);":
            check(g[0][1:] == ["switchInt(move _5) -> [0: bb3, 1: bb2, otherwise: bb1];"]
                  and block(1) == ["unreachable;"], owner)
            i = 3 if word == 4 else 2
        elif g[0][0] == "_6 = &_2;":
            module = owner.split("::")[0]
            check(g[0][1:] == [f"_5 = <Class as PartialEq>::eq(move _6, const <{module}::{name} as "
                  "parse::ParseAt>::parse_at::<E>::promoted[0]) -> [return: bb1, unwind unreachable];"], owner)
            promoted, = re.findall(re.escape(f"const {owner}::parse_at::promoted[0]: &Class = {{\n") +
                                    r"(.*?)^}", text, re.M | re.S)
            check(instructions(promoted) == [["_1 = Class::ELF32;", "_0 = &_1;", "return;"]], owner)
            stmt, = block(1)
            j, k = match(r"switchInt\(move _5\) -> \[0: bb(\d+), otherwise: bb(\d+)\];", stmt)
            i = int(k if word == 4 else j)
        # Each successful read gets a unique ordinal. Reconstruct the returned
        # fields by data flow, allowing class-specific field reorderings.
        regs, reads, fields = {}, [], {}
        result = f"Result<{name}, ParseError>"
        call = r" -> \[return: bb(\d+), unwind unreachable\];"
        queue = list(block(i))
        for _ in range(len(g)):
            stmt = queue.pop(0)
            if stmt.startswith("goto "):
                check(not queue, stmt)
                queue = list(block(int(match(r"goto -> bb(\d+);", stmt)[0])))
                continue
            if "as EndianParse" in stmt:
                check(not queue, stmt)
                value, ty, j = match(r"(_\d+) = <E as EndianParse>::parse_([iu]\d+)_at\("
                    r"(?:copy|move) _1, (?:copy|move) _3, (?:copy|move) _4\)" + call, stmt)
                sign = -1 if ty.startswith("i") else 1
                reads.append(sign * (int(ty[1:]) // 8))
                branch, = block(int(j))
                var, k = match(r"(_\d+) = " + re.escape(f"<Result<{ty}, ParseError> as Try>::branch(move {value})")
                               + call, branch)
                tag, switch = block(int(k))
                disc, = match(r"(_\d+) = discriminant\(" + var + r"\);", tag)
                ok, err, dead = match(r"switchInt\(move " + disc +
                                      r"\) -> \[0: bb(\d+), 1: bb(\d+), otherwise: bb(\d+)\];", switch)
                check(block(int(dead)) == ["unreachable;"], switch)
                br, ret = block(int(err))
                tmp, = match(r"(_\d+) = move \(\(" + var + r" as Break\)\.0: "
                             r"core::result::Result<core::convert::Infallible, parse::ParseError>\);", br)
                target, = match(re.escape(f"_0 = <{result} as FromResidual<Result<Infallible, ParseError>>"
                                          f">::from_residual(move {tmp})") + call, ret)
                finish(int(target))
                first, *queue = block(int(ok))
                dst, = match(r"(_\d+) = copy " + re.escape(f"(({var} as Continue).0: {ty});"), first)
                regs[dst] = len(reads)-1, ty, ""
            elif stmt.startswith("switchInt("):
                # Both GNU version records reject unsupported versions after one read.
                check(not queue and reads == [2] and stmt == "switchInt(copy _9) -> [1: bb8, otherwise: bb7];"
                      and regs["_9"] == (0, "u16", ""), stmt)
                *err, go = block(7)
                check(err == ["_12 = copy _9 as u64 (IntToInt);", "_11 = (move _12, const 1_u64);",
                     "_10 = ParseError::UnsupportedVersion(move _11);",
                     f"_0 = Result::<{name}, ParseError>::Err(move _10);"], err)
                finish(int(match(r"goto -> bb(\d+);", go)[0]))
                fields[0] = "!"
                queue = list(block(8))
            elif "IntToInt" in stmt:
                dst, src, target = match(r"(_\d+) = (?:copy|move) (_\d+) as ([ui]\d+) \(IntToInt\);", stmt)
                idx, ty, op = regs[src]
                check((not op and (ty, target) in (("i32","i64"), ("u32","u64"))) or
                      (op and (ty, target) == ("u64","u32")), stmt)
                regs[dst] = idx, target, op
            elif "Shr(" in stmt or "BitAnd(" in stmt:
                dst, op, src, n, t = match(r"(_\d+) = (Shr|BitAnd)\(copy (_\d+), const (\d+)_(\w+)\);", stmt)
                idx, ty, prev = regs[src]
                bits = 8 if word == 4 else 32
                check(not prev and ty == f"u{word*8}" and (int(n), t) ==
                      ((bits,"i32") if op == "Shr" else (2**bits-1,ty)), stmt)
                regs[dst] = idx, ty, op
            else:
                rec, args = match(r"(_\d+) = " + name + r" \{ (.*) \};", stmt)
                ok, go = queue
                check(ok == f"_0 = Result::<{name}, ParseError>::Ok(move {rec});", ok)
                finish(int(match(r"goto -> bb(\d+);", go)[0]))
                parts = {}
                for arg in args.split(", "):
                    field, src = match(r"(\w+): (?:copy|move) (_\d+)", arg)
                    idx, ty, op = regs[src]
                    if op:
                        check(ty == "u32" and idx not in fields, arg)
                        parts.setdefault(idx, []).append((field, op))
                    else:
                        check(idx not in fields and idx not in parts, arg)
                        fields[idx] = field
                for idx, pair in parts.items():
                    check(sorted(pair) == [("r_sym","Shr"), ("r_type","BitAnd")], pair)
                    fields[idx] = "r_info"
                return [(fields.get(j, "_"), width) for j, width in enumerate(reads)]
        raise ValueError(("no ELF result", name))

    paths = [path(w) for w in (4, 8)]
    check(seen == set(range(len(g))), (name, set(range(len(g))) - seen))
    return paths


def layout(fields):
    return "[" + ",".join(f'({json.dumps(k)},{n})' for k, n in fields) + "]"


def validate(arch, files, out):
    path, = [p for p in files if p.name.startswith("elf-")]
    text = path.read_text()
    table = declarations(out / (arch + ".types"))[path.stem]
    check(table["file::Class"] == [["ELF32","0","unit"], ["ELF64","1","unit"]], "Class")
    src = (here / "elf_words.lean.in").read_text().replace("namespace Checked", "namespace Checked.Word")
    src += "end Checked.Word\n" + (here / "elf_records.lean.in").read_text().removeprefix("import Std\n")
    hits, proofs, sizes, records = {}, {}, {}, {}

    def bind(pos, sig, label):
        key = (path.name, text.count("\n", 0, pos)+1, sig)
        check(key not in hits, key)
        hits[key] = "elf_records", label

    for pos, sig, body in bodies(text):
        owner, sep, method = sig[3:].partition(">::")
        if not sep:
            continue
        owner += ">"
        if method == "size_for(_1: Class) -> usize {":
            check(owner not in sizes, owner)
            sizes[owner] = pos, sig, size(instructions(body))
        elif m := re.fullmatch(r"parse_at\(_1: E, _2: Class, _3: &mut usize, _4: &\[u8\]\) -> "
                               r"Result<(\w+), ParseError> \{", method):
            name = m[1]
            check(name in layouts and name not in records, name)
            records[name] = owner, parse(name, owner, instructions(body), text)
            bind(pos, sig, "read_" + name)
            if name == "VerNeedAux":
                swap = body.replace("vna_name: copy _25, vna_next: copy _30",
                                    "vna_name: copy _30, vna_next: copy _25")
                wrong = parse(name, owner, instructions(swap), text)[0]
                proofs["wrong_field"] = f": ({layout(wrong)} : Layout) ≠ {layout(spec(name,4))} := by decide"
        elif method == "is_undefined(_1: &Symbol) -> bool {":
            check(table["symbol::Symbol"][0][0].split()[2] == "st_shndx", method)
            check(instructions(body) == [["_2 = copy ((*_1).1: u16);",
                  "_0 = Eq(move _2, const 0_u16);", "return;"]], method)
            proofs["undefined_symbol"] = "(n : UInt16) : (n == 0) = true ↔ n.toNat = 0 := by rw [beq_iff_eq, ← UInt16.toNat_inj]; rfl"
            bind(pos, sig, "undefined_symbol")
        elif m := re.fullmatch(r"(dynamic|symbol_table|dynamic_symbol_table)::\{closure#(\d)\}"
                r"\(_1: &mut \{closure@engines/elf/src/elf_bytes.rs:[\d: ]+\}, _2: &(\w+)\) -> bool \{", method):
            ty, tag = {("dynamic","0"): ("SectionHeader",6), ("dynamic","1"): ("ProgramHeader",2),
                       ("symbol_table","0"): ("SectionHeader",2), ("dynamic_symbol_table","0"): ("SectionHeader",11)
                      }[m[1],m[2]]
            key, field = ("section::SectionHeader","sh_type") if ty == "SectionHeader" else ("segment::ProgramHeader","p_type")
            idx = table[key][0][0].split()[1:].index(field)
            g = instructions(body)
            n, = match(r"_0 = Eq\(move _3, const (\d+)_u32\);", g[0][1])
            check(m[3] == ty and g == [[f"_3 = copy ((*_2).{idx}: u32);", g[0][1], "return;"]], method)
            label = "find_" + m[1] + m[2]
            bind(pos, sig, label)
            proofs[label] = f"(n : UInt32) : (n == {n}) = true ↔ n.toNat = {tag} := by rw [beq_iff_eq, ← UInt32.toNat_inj]; rfl"

    check(records.keys() == layouts.keys(), records.keys())
    for name, (owner, actual) in records.items():
        pos, sig, widths = sizes.pop(owner)
        bind(pos, sig, "size_" + name)
        targets = [layout(spec(name,w)) for w in (4,8)]
        a, b = map(layout, actual)
        x, y = targets
        u, v = widths
        proofs["size_" + name] = f": span {x} = {u} ∧ span {y} = {v} := by decide"
        proofs["read_" + name] = (f": correct {a} {x} {u} ∧ correct {b} {y} {v} :=\n"
            f"  ⟨record_ok _ _ _ (by decide) size_{name}.1, record_ok _ _ _ (by decide) size_{name}.2⟩")
    check(not sizes and len(hits) == 31 and len(proofs) == 32, proofs.keys())
    dest = out / (arch + "-elf-records.lean")
    dest.write_text(src + "".join(f"\ntheorem {k} {v}\n#print axioms {k}\n" for k,v in proofs.items())
                    + "end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "ELF structure and selector contracts, swapped column witness")
    return hits
