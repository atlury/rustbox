"""A64 instruction capacity, invalidation and masked enum conversions."""
import re
from values import bodies, check_lean, declarations, here, instructions, lookup

records = {
    ("len(_1: &Instruction) -> usize", True): ("length", ["_0 = const INSN_LEN; return;"]),
    ("is_invalid(_1: &Instruction) -> bool", False): ("invalid", [
        "_2 = discriminant(((*_1).2: mnemonic::Mnemonic)); _0 = Eq(copy _2, const 0_u16); return;"]),
    ("reset_invalid(_1: &mut Instruction, _2: u32, _3: u64) -> ()", False): ("reset", [
        "((*_1).0: u32) = copy _2; ((*_1).1: u64) = copy _3; ((*_1).2: mnemonic::Mnemonic) = const Mnemonic::Invalid; "
        "((*_1).3: u8) = const 0_u8; return;"]),
    ("default() -> Instruction", False): ("initial", [
        "_2 = Operand::None; _1 = [move _2; 5]; _0 = Instruction { word: const 0_u32, ip: const 0_u64, "
        "mnemonic: const Mnemonic::Invalid, op_count: const 0_u8, operands: move _1 }; return;"]),
    ("push_operand(_1: &mut Instruction, _2: Operand) -> ()", False): ("pushOperand", [
        "_4 = copy ((*_1).3: u8); _3 = move _4 as usize (IntToInt); _5 = Lt(copy _3, const 5_usize); "
        "switchInt(move _5) -> [0: bb3, otherwise: bb1];",
        '_6 = Lt(copy _3, const 5_usize); assert(move _6, "index out of bounds: the length is {} but the index is {}", '
        "const 5_usize, copy _3) -> [success: bb2, unwind unreachable];",
        "((*_1).4: [operand::Operand; 5])[_3] = copy _2; _7 = Add(copy _3, const 1_usize); "
        "((*_1).3: u8) = move _7 as u8 (IntToInt); goto -> bb3;", "return;"]),
}

tags = {
    "Condition": "Eq Ne Cs Cc Mi Pl Vs Vc Hi Ls Ge Lt Gt Le Al Nv",
    "ShiftType": "None Lsl Lsr Asr Ror Msl",
    "ExtendType": "Uxtb Uxth Uxtw Uxtx Sxtb Sxth Sxtw Sxtx",
}


def graphs(ct):
    for ty, variants in tags.items():
        names = variants.split()
        if ty == "ShiftType":
            names = names[1:-1]
        size = len(names)
        arms = "".join(f"{i}: bb{size-i}, " for i in range(size-1))
        read = "_3 = copy _1; _2 = BitAnd(move _3" if ct else "_2 = BitAnd(copy _1"
        yield f"from_bits(_1: u8) -> {ty}", "read"+ty, [
            f"{read}, const {size-1}_u8); switchInt(copy _2) -> [{arms}otherwise: bb1];",
            *(f"_0 = {'' if ct else 'const '}{ty}::{v}; goto -> bb{size+1};" for v in reversed(names)),
            "return;"]
    for name, ty in (("as_bits", "ExtendType"), ("as_u4", "Condition")):
        yield f"{name}(_1: {ty}) -> u8", "write"+ty, [
            "_2 = copy _1; _3 = discriminant(_2); _0 = move _3 as u8 (IntToInt); return;" if ct else
            "_0 = discriminant(_1); return;"]
    prefix = ("_4 = copy _1; _5 = discriminant(_4); _3 = move _5 as u8 (IntToInt); "
              "_2 = BitXor(move _3, const 1_u8); ConstEvalCounter; " if ct else
              "_3 = discriminant(_1); _2 = BitXor(copy _3, const 1_u8); ")
    yield "invert(_1: Condition) -> Condition", "invert", [
        prefix + "_0 = Condition::from_bits(move _2) -> [return: bb1, unwind unreachable];", "return;"]


def register(text, table):
    entries = lookup(table, "Register")
    if len(entries) != 344:
        raise ValueError("register count")
    expected = []
    for i, (name, tag, kind) in enumerate(entries):
        if (tag, kind) != (str(i), "unit"):
            raise ValueError(name)
        if name in ("Wzr", "Xzr", "Wsp", "Sp"):
            expected.append(31)
        elif name in ("None", "Nzcv", "Ffr", "Za", "Pc"):
            expected.append(0)
        elif m := re.fullmatch(r"(?:[WXBHSDQVZP]|Pf|Zt)(\d+)", name):
            expected.append(int(m[1]))
        else:
            raise ValueError(name)
    block, = re.findall(r"^static REG_NUM: \[u8; 344\] = \{\n(.*?)\n\}", text, re.M | re.S)
    [[row, end]] = instructions(block+"\n")
    if end != "return;" or not re.fullmatch(r"_0 = \[const \d+_u8(?:, const \d+_u8){343}\];", row):
        raise ValueError("register table")
    return list(map(int, re.findall(r"const (\d+)_u8", row))), expected


def number(ct, block):
    head = re.match(r"_2 = const <static\(DefId\(0:\d+ ~ fARM64\[[0-9a-f]+\]::register::REG_NUM\)\)>; ", block)
    if not head:
        raise ValueError(block)
    tag = "_4 = copy _1; _5 = discriminant(_4); _3 = move _5" if ct else "_4 = discriminant(_1); _3 = move _4"
    test = "_6" if ct else "_5"
    return [head[0]+tag+f" as usize (IntToInt); {test} = Lt(copy _3, const 344_usize); "
            f'assert(move {test}, "index out of bounds: the length is {{}} but the index is {{}}", '
            'const 344_usize, copy _3) -> [success: bb1, unwind unreachable];', "_0 = copy (*_2)[_3]; return;"]


def validate(arch, files, out):
    p, = [path for path in files if path.name.startswith("fARM64-")]
    text = p.read_text()
    table = declarations(out/(arch+".types"))[p.stem]
    if (lookup(table, "Instruction") != [["named word ip mnemonic op_count operands"]]
            or lookup(table, "Mnemonic")[0] != ["Invalid", "0", "unit"]
            or lookup(table, "Operand")[0] != ["None", "0", "unit"]
            or text.count("\nconst INSN_LEN: usize = const 4_usize;\n") != 1):
        raise ValueError("instruction layout")
    for ty, names in tags.items():
        if lookup(table, ty) != [[v, str(i), "unit"] for i, v in enumerate(names.split())]:
            raise ValueError(ty)
    enums = {(sig, ct): (name, graph) for ct in (False, True) for sig, name, graph in graphs(ct)}
    seen, hits = set(), {}
    for pos, sig, body in bodies(text):
        m = re.fullmatch(r"fn (enums|instruction|register)::<impl at engines/farm64/src/\1\.rs:[\d: ]+>::(.+) \{", sig)
        if not m:
            continue
        key = m[2], text.endswith("// MIR FOR CTFE\n", 0, pos)
        blocks = [" ".join(b) for b in instructions(body)]
        if m[1] == "register":
            if m[2] != "number(_1: Register) -> u8":
                continue
            expected = {key: ("number", number(key[1], blocks[0]))}
        else:
            expected = records if m[1] == "instruction" else enums
        if key in expected:
            name, graph = expected[key]
            if key in seen or blocks != graph:
                raise ValueError(key)
            seen.add(key)
            hits[p.name, text.count("\n", 0, pos)+1, sig] = "arm_operand", name
    if len(seen) != 19 or not seen.issuperset(records.keys() | enums.keys()):
        raise ValueError((records.keys() | enums.keys()) - seen)
    dest = out/(arch+"-arm-operand.lean")
    with dest.open("w") as f:
        pre, post = (here/"arm_operand.lean.in").read_text().split("-- switches")
        print(pre, file=f)
        for ty, names in tags.items():
            base = int(ty == "ShiftType")
            size = len(names.split())-base*2
            rhs = str(size-1+base)
            for i in reversed(range(size-1)):
                rhs = f"if y = {i} then {i+base} else {rhs}"
            print(f"def {ty} (x : BitVec 8) : BitVec 8 := let y := x &&& {size-1}; {rhs}", file=f)
        actual, expected = register(text, table)
        print(f"def stored : List Nat := {actual}\ndef named : List Nat := {expected}", file=f)
        print(post, file=f)
    check_lean(dest, ("pushOperand", "reset", "initial", "invalid", "length", "readCondition", "readShiftType",
                      "readExtendType", "writeCondition", "writeExtendType", "invert", "number"))
    print(arch, len(hits), "A64 instruction and enum checks")
    return hits
