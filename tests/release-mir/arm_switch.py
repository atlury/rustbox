"""Translate fARM64 integer switches into Lean, keeping word arithmetic in BitVec."""
import re
from values import bodies, check_lean, declarations, instructions, lookup

# A mnemonic is encoded by its dense discriminant plus one. Zero represents None.
# Shift pairs use concatenation and a presence bit.
def specs():
    mn = "Mnemonic"
    yield "single_code", "bool u8", "(Mnemonic, Mnemonic)", (
        "let n := if a = 1 then @Ld1 else @St1; "
        "let p := if b = 1 then n else if b = 2 then (if a = 1 then @Ld2 else @St2) "
        "else if b = 3 then (if a = 1 then @Ld3 else @St3) else (if a = 1 then @Ld4 else @St4); (p, p)")
    yield "qword_struct_code", "u8 bool bool", mn, (
        "if b = 1 then (if a = 2 then @St2q else if a = 3 then @St3q else @St4q) "
        "else (if a = 2 then @Ld2q else if a = 3 then @Ld3q else @Ld4q)")
    yield "pair_code_gp", "u32 u32 GpPairKind", "Option<Mnemonic>", (
        "if a > 3 then 0 else if c = 2 then (if a = 0 then 0 else @Ldpsw) "
        "else if b = 1 then (if a = 0 then @Ldnp else @Ldp) else (if a = 0 then @Stnp else @Stp)")
    yield "mlal_code", "bool u32 u32 bool", "Option<Mnemonic>", (
        "if b > 1 ∨ c > 1 then 0 else if c = 0 then "
        "(if b = 0 then (if a = 1 then @Bfmlalb else @Fmlalb) else (if a = 1 then @Bfmlslb else @Fmlslb)) "
        "else (if b = 0 then (if a = 1 then @Bfmlalt else @Fmlalt) else (if a = 1 then @Bfmlslt else @Fmlslt))")

    def size(prefix):
        return f"(if b = 1 then @{prefix}h else if b = 2 then @{prefix}w else @{prefix}d)"

    yield "incdec_vec_mnemonic", "u32 u32", mn, (
        f"if a / 1048576 % 2 ≠ 0 then (if a / 1024 % 2 = 0 then {size('Inc')} else {size('Dec')}) "
        f"else if a / 1024 % 2 = 0 then (if a / 2048 % 2 = 0 then {size('Sqinc')} else {size('Sqdec')}) "
        f"else (if a / 2048 % 2 = 0 then {size('Uqinc')} else {size('Uqdec')})")
    for mode in ("left", "right", "narrow"):
        bound = 7 if mode == "narrow" else 15
        amount = "value - width" if mode == "left" else "width + width - value"
        yield mode+"_shift_size", "u32 u32", "Option<(u32, u32)>", (
            f"if a = 0 ∨ a > {bound} then 0 else "
            "let width : BitVec 32 := if a &&& 8 ≠ 0 then 64 else if a &&& 4 ≠ 0 then 32 "
            "else if a &&& 2 ≠ 0 then 16 else 8; let value := a * 8 + b; "
            f"(1#1 ++ width ++ ({amount}))")


def translate(blocks, args, names, shift):
    seen = set()
    suffix = "#32" if shift else ""

    def walk(i, env, path):
        if i in path:
            raise ValueError("cycle")
        seen.add(i)

        def go(dest):
            return walk(int(dest), env.copy(), path | {i})

        def read(expr):
            if m := re.fullmatch(r"(?:move|copy) (_\d+)", expr):
                return env[m[1]]
            if m := re.fullmatch(r"const (\d+)_u32", expr):
                return m[1]+suffix
            if m := re.fullmatch(r"const Mnemonic::(\w+)", expr):
                return names[m[1]]
            if m := re.fullmatch(r"const \(Mnemonic::(\w+), Mnemonic::(\w+)\)", expr):
                return f"({names[m[1]]}, {names[m[2]]})"
            if m := re.fullmatch(r"\((move _\d+), (move _\d+)\)", expr):
                return f"({read(m[1])} ++ {read(m[2])})"
            if m := re.fullmatch(r"Option::<(Mnemonic|\(u32, u32\))>::Some\((move _\d+)\)", expr):
                x = read(m[2])
                return x if m[1] == "Mnemonic" else f"(1#1 ++ {x})"
            if expr in ("const Option::<Mnemonic>::None", "Option::<(u32, u32)>::None"):
                return "0"
            if expr == "discriminant(_3)" and args[-1] == "GpPairKind":
                return env["_3"]
            if shift and (m := re.fullmatch(r"Shl\((copy _\d+), const 3_i32\)", expr)):
                return f"({read(m[1])} <<< 3)"
            if m := re.fullmatch(r"(Eq|Le|BitOr|Mul|Sub)\((.+), (.+)\)", expr):
                op = {"Eq": "=", "Le": "≤", "BitOr": "|||", "Mul": "*", "Sub": "-"}[m[1]]
                if not shift and op != "=":
                    raise ValueError(expr)
                x = f"({read(m[2])} {op} {read(m[3])})"
                return f"(if {x} then 1{suffix} else 0{suffix})" if op in ("=", "≤") else x
            raise ValueError(expr)

        *stmts, term = blocks[i]
        for stmt in stmts:
            reg, rhs = re.fullmatch(r"(_\d+) = (.+);", stmt).groups()
            env[reg] = read(rhs)
        if term == "return;":
            return env["_0"]
        if term == "unreachable;" and "GpPairKind" in args:
            return "4294967295"
        if m := re.fullmatch(r"goto -> bb(\d+);", term):
            return go(m[1])
        if m := re.fullmatch(r"(_\d+) = bit\(((?:copy|move) _1), const (\d+)_u32\) -> "
                             r"\[return: bb(\d+), unwind unreachable\];", term):
            if int(m[3]) >= 32:
                raise ValueError(term)
            x = read(m[2])
            env[m[1]] = f"(({x} >>> {m[3]}) &&& 1)" if shift else f"({x} / {1 << int(m[3])} % 2)"
            return go(m[4])
        x, cases, default = re.fullmatch(
            r"switchInt\(((?:copy|move) _\d+)\) -> \[((?:\d+: bb\d+, )+)otherwise: bb(\d+)\];", term).groups()
        value = go(default)
        for k, dest in reversed(re.findall(r"(\d+): bb(\d+)", cases)):
            value = f"(if {read(x)} = {k} then {go(dest)} else {value})"
        return value

    result = walk(0, {f"_{i}": x for i, x in enumerate("abcd"[:len(args)], 1)}, set())
    if len(seen) != len(blocks):
        raise ValueError("unused block")
    return result


def validate(arch, files, out):
    path, = [p for p in files if p.name.startswith("fARM64-")]
    text = path.read_text()
    types = declarations(out/(arch+".types"))[path.stem]
    if lookup(types, "GpPairKind") != [[v, str(i), "unit"] for i, v in enumerate(("W", "X", "Sw"))]:
        raise ValueError("pair kinds")
    rows = lookup(types, "Mnemonic")
    names = {r[0]: str(i+1) for i, r in enumerate(rows) if r[1] == str(i)}
    if not rows or len(names) != len(rows):
        raise ValueError("mnemonics")
    pending = {}
    for name, params, result, spec in specs():
        args = params.split()
        sig = ", ".join(f"_{i}: {t}" for i, t in enumerate(args, 1))
        pending[f"fn {name}({sig}) -> {result} {{"] = name, args, result, spec
    hits, proofs = {}, []
    lean = "import Std\nnamespace Checked\n"
    for pos, sig, body in bodies(text):
        if sig not in pending:
            continue
        name, args, result, spec = pending.pop(sig)
        shift = result == "Option<(u32, u32)>"
        expr = translate(instructions(body), args, names, shift)
        goal = re.sub(r"@(\w+)", lambda m: names[m[1]], spec)
        if shift:
            claim = (": ∀ x : Fin 16, ∀ y : Fin 8, let a := BitVec.ofNat 32 x.val; let b := BitVec.ofNat 32 y.val; "
                     f"({expr} : BitVec 65) = ({goal}) := by decide +kernel")
        else:
            params = " ".join("abcd"[:len(args)])
            bounds = {"bool": 1, "GpPairKind": 2}
            limits = "".join(f"(_{x}Lim : {x} ≤ {bounds[t]}) " for x, t in zip("abcd", args) if t in bounds)
            value = "Nat × Nat" if result.startswith("(") else "Nat"
            claim = f"({params} : Nat) {limits}: ({expr} : {value}) = ({goal}) := by grind"
        lean += f"theorem {name} {claim}\n#print axioms {name}\n"
        hits[path.name, text.count("\n", 0, pos)+1, sig] = "arm_switch", name
        proofs.append(name)
    if pending:
        raise ValueError(pending.keys())
    dest = out/(arch+"-arm-switch.lean")
    dest.write_text(lean+"end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "ARM shift and mnemonic proofs")
    return hits
