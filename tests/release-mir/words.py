"""Translate fixed-width release operations to Lean BitVec expressions."""
import re
from collections import Counter

from values import bodies, instructions, here, check_lean

# Exact crate, input types and result. Both supported targets have 64-bit usize.
profiles = {
    "fARM64": {
        "from_fields from_encoding": ("u8 " * 5, "SystemReg"),
        "op0 op1 crn crm op2": ("SystemReg", "u8"), "packed": ("SystemReg", "u16")},
    "libc": {
        "major minor": ("u64", "u32"), "makedev": ("u32 u32", "u64"),
        "WIFEXITED WIFSTOPPED WIFCONTINUED WIFSIGNALED WCOREDUMP": ("i32", "bool"),
        "WSTOPSIG WEXITSTATUS WTERMSIG W_STOPCODE": ("i32", "i32"), "W_EXITCODE": ("i32 i32", "i32")},
    "rustbox_primitives": {"cache_position": ("u32", "usize")},
    "rustbox_sedes": {"zero_mask": ("u64", "u64")},
    "rustbox_primitive_core": {
        "linux_major linux_minor": ("u64", "u32"), "linux_makedev": ("u32 u32", "u64"),
        "bsd_step": ("u16 u8", "u16"), "sysv_fold": ("u32", "u16"),
        "stat_perm_bits mkdir_default_mode": ("u32", "u32"), "bf16_to_f32_bits": ("u16", "u32")},
    "compcol": {
        "kind code_len value total_len": ("u32", "u32"), "sym_literal": ("u8", "u32"),
        "sym_match": ("usize usize", "u32"), "sym_unpack": ("u32", "(usize, usize)")},
}


def ty(t):
    return {"SystemReg": "BitVec 16", "usize": "BitVec 64", "bool": "Bool",
            "(usize, usize)": "BitVec 64 × BitVec 64"}.get(t, "BitVec " + t[1:])


def translate(body, args, result, constant):
    env = {f"_{i}": f"x{i}" for i in range(1, len(args)+1)}
    types = {f"_{i}": t for i, t in enumerate(args, 1)}
    types.update(re.findall(r"let (?:mut )?(_\d+): ([ui]\d+|usize);", body))
    graph = instructions(body)
    if not graph or graph[-1][-1:] != ["return;"]:
        raise ValueError(body)

    def read(s):
        if m := re.fullmatch(r"(?:copy|move) (_\d+)", s):
            return env[m[1]]
        if m := re.fullmatch(r"const (\d+)_([ui]\d+|usize)", s):
            return f"({m[1]} : {ty(m[2])})"
        if s == "copy (_1.0: u16)" and args == ["SystemReg"]:
            return env["_1"]
        raise ValueError(s)

    def expr(s, call):
        if call:
            if m := re.fullmatch(r"<u16 as From<u8>>::from\((move _\d+)\)", s):
                return f"(BitVec.setWidth 16 {read(m[1])})"
            if m := re.fullmatch(r"core::num::<impl u16>::wrapping_add\((move _\d+), (move _\d+)\)", s):
                return f"({read(m[1])} + {read(m[2])})"
            if m := re.fullmatch(r"<u32 as From<u8>>::from\((move _\d+)\)", s):
                return f"(BitVec.setWidth 32 {read(m[1])})"
            if m := re.fullmatch(r"SystemReg::from_fields\((move _\d+(?:, move _\d+){4})\)", s):
                return "(from_fields " + " ".join(map(read, m[1].split(", "))) + ")"
            raise ValueError(s)
        if m := re.fullmatch(r"SystemReg\((move _\d+)\)", s):
            return read(m[1])
        if m := re.fullmatch(r"\((move _\d+), (move _\d+)\)", s):
            return f"({read(m[1])}, {read(m[2])})"
        if m := re.fullmatch(r"(.+) as (u\d+|usize|i8) \(IntToInt\)", s):
            operand = types[m[1].split()[-1]]
            if operand.startswith("i") and int(ty(operand).split()[1]) < int(ty(m[2]).split()[1]):
                raise ValueError("signed widening")
            return f"(BitVec.setWidth {ty(m[2]).split()[1]} {read(m[1])})"
        if m := re.fullmatch(r"Not\((.+)\)", s):
            return f"(~~~{read(m[1])})"
        if m := re.fullmatch(r"(Shl|Shr)\((.+), const (\d+)_i32\)", s):
            op, val, shift = m.groups()
            operand = types[val.split()[-1]]
            if shift == "0":
                return read(val)
            if int(shift) >= int(ty(operand).split()[1]):
                raise ValueError(s)
            if op == "Shr" and operand.startswith("i"):
                return f"(BitVec.sshiftRight {read(val)} {shift})"
            return f"({read(val)} {'<<<' if op=='Shl' else '>>>'} {shift})"
        if m := re.fullmatch(r"(\w+)\(([^,]+), (.+)\)", s):
            op, a, b = m[1], read(m[2]), read(m[3])
            if op in ("Eq", "Ne"):
                return f"(decide ({a} {'=' if op=='Eq' else '≠'} {b}))"
            if op == "Ge" and m[3].endswith("_i8"):
                return f"(decide (BitVec.toInt {a} ≥ BitVec.toInt {b}))"
            sign = dict(BitAnd="&&&", BitOr="|||", Add="+", Sub="-", Mul="*")[op]
            return f"({a} {sign} {b})"
        return read(s)

    for i, block in enumerate(graph):
        last = i == len(graph)-1
        for j, line in enumerate(block):
            call = not last and j == len(block)-1
            if call:
                suffix = f" -> [return: bb{i+1}, unwind unreachable];"
                if not line.endswith(suffix):
                    raise ValueError(line)
                line = line[:-len(suffix)] + ";"
            elif (line == "ConstEvalCounter;" and constant) or (last and j == len(block)-1):
                continue
            stmt = re.fullmatch(r"(_\d+) = (.+);", line)
            if not stmt:
                raise ValueError(line)
            env[stmt[1]] = expr(stmt[2], call)
    return env["_0"]


def generate(files, dest, ctfe):
    definitions, controls, hits = {}, {}, {}
    mutations = {
        "linux_major": ("1048320_u64", "1048064_u64", "256"),
        "bsd_step": ("15_i32", "14_i32", "1 0"),
        "sysv_fold": ("_2 = Add(", "_2 = Sub(", "65536"),
        "cache_position": ("24_usize", "23_usize", "1"),
        "makedev": ("4095_u64", "4094_u64", "1 0"),
        "op0": ("14_i32", "13_i32", "16384"),
        "sym_match": ("3_usize", "2_usize", "3 1"),
        "WIFEXITED": ("127_i32", "126_i32", "1"),
    }
    for path in files:
        crate = path.name.split("-")[0]
        if crate not in profiles:
            continue
        targets = {n: (a.split(), r) for names, (a,r) in profiles[crate].items() for n in names.split()}
        text = path.read_text()
        line, previous = 1, 0
        for offset, sig, body in bodies(text):
            line += text.count("\n", previous, offset)
            previous = offset
            key = path.name, line, sig
            name = sig.split("(")[0][3:].split("::")[-1]
            if name not in targets:
                continue
            args, result = targets[name]
            params = ", ".join(f"_{i}: {t}" for i,t in enumerate(args,1))
            prefix = r"sysreg::<impl at engines/farm64/src/sysreg\.rs:[\d: ]+>::" if crate=="fARM64" else ""
            if not re.fullmatch("fn " + prefix + re.escape(f"{name}({params}) -> {result} {{"), sig):
                continue
            if key in ctfe and name in ("kind", "zero_mask"):  # only the folded runtime body
                continue
            binders = " ".join(f"(x{i} : {ty(t)})" for i,t in enumerate(args,1))
            header = f"{binders} : {ty(result)} :=\n  "
            code = header + translate(body, args, result, key in ctfe)
            if definitions.setdefault(name, code) != code:
                raise ValueError((name, code, definitions[name]))
            hits[key] = "word", "word_" + name
            if name in mutations and key not in ctfe:
                old, new, witness = mutations[name]
                if body.count(old) != 1:
                    raise ValueError(name)
                bad = translate(body.replace(old,new), args, result, False)
                controls[name] = f"def bad_{name} {header}{bad}\ntheorem word_bad_{name} : " \
                    f"bad_{name} {witness} ≠ {name} {witness} := by decide +kernel\n"
    expected = [n for table in profiles.values() for names in table for n in names.split()]
    counts = Counter((proof[5:], key in ctfe) for key, (_, proof) in hits.items())
    if set(controls) != mutations.keys() or counts != Counter({
            (n, const): 1 for n in expected for const in (False, True)
            if not const or (not n.startswith("sym_") and n not in ("kind", "zero_mask", "cache_position", "bsd_step", "sysv_fold"))}):
        raise ValueError(counts)
    source = "import Std\nnamespace Checked\nset_option autoImplicit false\n"
    for name in expected:
        source += f"def {name} {definitions[name]}\n"
    source += (here / "Words.lean.in").read_text() + "".join(controls.values())
    proofs = re.findall(r"^theorem (word_\w+) ", source, re.M)
    if not all("word_"+name in proofs for name in expected):
        raise ValueError(proofs)
    dest.write_text(source + "".join(f"#print axioms {n}\n" for n in proofs) + "end Checked\n")
    return hits, proofs


def validate(arch, files, out, ctfe):
    dest = out / (arch + "-words.lean")
    hits, proofs = generate(files, dest, ctfe)
    check_lean(dest, proofs)
    print(arch, len(proofs), "word theorems including eight witnesses for", len(hits), "MIR bodies")
    return hits
