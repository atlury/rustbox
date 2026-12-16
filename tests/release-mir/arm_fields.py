"""Prove fARM64 register selection from the banks and user bodies in release MIR.

The spec numbers registers by residue. The reader recognizes complete,
side-effect-free bodies, including the result constructor and
every optional field. We trust rustc's valid scalar inputs, lossless u8/u32 to
usize widening on the two targets, and the usual erasure of storage markers.
"""
import re
from pathlib import Path
from abi import graph
from values import bodies, check_lean, instructions

# Architectural register file, encoded field width, operand form, function names.
# SME governing predicates use only P0..P7 despite the 16-register file.
groups = [
    ("Z", 5, "raw", "sve_register"),
    ("V", 5, "raw", "v_numbered"),
    ("V", 5, "arr", "crypto::vreg simd_arith::vreg simd_data::vreg"),
    ("V", 5, "indexed", "crypto::vreg_idx simd_arith::vreg_idx vreg_lane"),
    ("V", 5, "d1", "v_d1"),
    ("V", 5, "list", "vlist1"),
    ("V", 5, "narrow", "vidx"),
    ("Z", 5, "arr", "sme::zreg sve::zreg"),
    ("Z", 5, "indexed", "zreg_idx"),
    ("Z", 5, "bare", "plain_z zbare"),
    ("Z", 5, "lane", "plain_z_idx"),
    ("Z", 5, "narrow", "sve_lut::zidx"),
    ("Z", 5, "sq", "zreg_q"),
    ("Z", 5, "list", "zlist1"),
    ("P", 3, "merge", "preg_m"),
    ("P", 3, "qual", "sme::preg_q"),
    ("P", 4, "qual", "sve::preg_q"),
    ("P", 4, "bare", "preg pg_plain pbare"),
    ("P", 4, "arr", "preg_sz"),
    ("P", 4, "zero", "pg_z"),
]
contracts = {name: (bank, bits, form) for bank, bits, form, names in groups for name in names.split()}
widths = {"dp_imm::width_of", "dp_reg::width_of", "w_of", "scalar_fp::width_of"}
# A symbolic tag for each result form. Raw is a Register. List is MultiReg
# with count one, three None sentinels and no lane. All Reg forms have no
# shift and no extension. Dynamic arrangement/qualifier/lane inputs are
# transported unchanged except for the explicitly narrowed u32 lane.
arr, qual = "VectorArrangement", "PredQual"
params = {"raw": ["u8"], "arr": ["u32", arr], "indexed": ["u32", arr, "u8"],
          "list": ["u32", arr], "lane": ["u32", "u8"], "qual": ["u32", qual],
          "narrow": ["u32", "u32"]}
arg = {arr: ("a", "String"), qual: ("q", "String"), "u8": ("l", "Nat"), "u32": ("l", "Nat")}
# Independent expected arrangement, lane and predicate after field selection.
spec = {
    "raw": "Output.raw $", "list": "Output.multi [some $, none, none, none] 1 (some a) none",
    "arr": "Output.reg $ (some a) none none", "indexed": "Output.reg $ (some a) (some l) none",
    "bare": "Output.reg $ none none none", "lane": "Output.reg $ none (some l) none",
    "narrow": "Output.reg $ none (some (l % 256)) none", "qual": "Output.reg $ none none (some q)",
    "sq": 'Output.reg $ (some "Sq") none none', "d1": 'Output.reg $ (some "V2D") (some 1) none',
    "merge": 'Output.reg $ none none (some "Merging")', "zero": 'Output.reg $ none none (some "Zeroing")',
}
lean = """import Std
namespace Checked
abbrev Reg := String × Nat
inductive Output
  | raw (r : Reg)
  | reg (r : Reg) (arr : Option String) (lane : Option Nat) (pred : Option String)
  | mem (base : Reg) (imm : Int) (mode : String)
  | multi (regs : List (Option Reg)) (count : Nat) (arr : Option String) (lane : Option Nat)
def readBank {α : Type} (tab : List α) (cap mask n : Nat) :=
  if n &&& mask < cap then tab[n &&& mask]? else none

theorem valid (tab : List Nat) (cap bits n : Nat) (h : tab = List.range cap)
    (fit : 2^bits ≤ cap) :
    readBank tab cap (2^bits - 1) n = some (n % 2^bits) := by
  have lt := Nat.lt_of_lt_of_le (Nat.mod_lt n (Nat.pow_pos (by decide : 0 < 2) (n := bits))) fit
  simp [readBank, h, lt]
"""


def entries(text, name, cap, ty="Register", rows=1):
    element = f"[{ty}; {cap}]"
    shape = element if rows == 1 else f"[{element}; {rows}]"
    (body,) = re.findall(rf"^const {name}: {re.escape(shape)} = \{{\n(.*?)^}}", text, re.M | re.S)
    (block,) = instructions(body)

    def array(reg, start, width, step=1):
        args = ", ".join(f"move _{start+i*step}" for i in range(width))
        return f"_{reg} = [{args}];"

    result = []
    for row in range(rows):
        reg = 0 if rows == 1 else 1+row*(cap+1)
        ids = []
        for i in range(reg+1, reg+1+cap):
            line = block.pop(0)
            m = re.fullmatch(rf"_{i} = {ty}::([A-Za-z0-9]+);", line)
            if not m:
                raise ValueError(line)
            ids.append(m[1])
        if block.pop(0) != array(reg, reg+1, cap):
            raise ValueError(name)
        result.append(ids)
    if rows > 1 and block.pop(0) != array(0, 1, rows, cap+1):
        raise ValueError(name)
    if block != ["return;"]:
        raise ValueError(name)
    return result[0] if rows == 1 else result


def table(text, bank, cap):
    ids = entries(text, "BANK_" + bank, cap)
    if any(not re.fullmatch(bank + r"(0|[1-9]\d*)", r) for r in ids):
        raise ValueError(ids)
    ids = [int(r[1:]) for r in ids]
    return f"def tab{bank} : List Nat := {ids}\n"


def result(lines, types, reg, tmp, multi):
    """Translate the complete constructor, with symbolic metadata arguments."""
    if reg == 0:
        if lines != ["return;"]:
            raise ValueError(lines)
        return "Output.raw $"
    if multi:
        if lines.pop(0) != f"_{reg-1} = [move _{reg}, const Register::None, const Register::None, const Register::None];":
            raise ValueError("unexpected singleton register list")
    options = {(ty, f"const Option::<{ty}>::None"): "none" for ty in (arr, "u8", qual)}
    for i, ty in enumerate(types[1:], 2):
        value = arg[ty][0]
        src = f"copy _{i}"
        if ty == "u32":
            if lines.pop(0) != f"_{tmp+1} = {src} as u8 (IntToInt);":
                raise ValueError("missing lane truncation")
            src, ty, value = f"move _{tmp+1}", "u8", "(BitVec.ofNat 8 l).toNat"
        if lines.pop(0) != f"_{tmp} = Option::<{ty}>::Some({src});":
            raise ValueError("unexpected register argument")
        options[ty, f"move _{tmp}"] = f"(some {value})"
        tmp += 1
    for ty, variant in [(arr, "V2D"), (arr, "Sq"), (qual, "Merging"), (qual, "Zeroing")]:
        options[ty, f"const Option::<{ty}>::Some({ty}::{variant})"] = f'(some "{variant}")'
    options["u8", "const Option::<u8>::Some(1_u8)"] = "(some 1)"
    output, ret = lines
    if multi:
        head = rf"_0 = Operand::MultiReg \{{ regs: move _{reg-1}, count: const (\d+)_u8, "
        m = re.fullmatch(head + r"arr: ([^,]+), lane: ([^,]+) };", output)
    else:
        src = "copy _1" if reg is None else f"move _{reg}"
        head = rf"_0 = Operand::Reg \{{ reg: {src}, arr: ([^,]+), lane: ([^,]+), "
        m = re.fullmatch(head + r"shift: const Option::<\(ShiftType, u8\)>::None, "
                         r"extend: const Option::<ExtendType>::None, pred: ([^,]+) };", output)
    if not m or ret != "return;":
        raise ValueError(output)
    if multi:
        return f"Output.multi [some $, none, none, none] {m[1]} {options[arr, m[2]]} {options['u8', m[3]]}"
    return f"Output.reg $ {options[arr, m[1]]} {options['u8', m[2]]} {options[qual, m[3]]}"


def decode(name, sig, body, ctfe):
    graph = instructions(body)
    if len(graph) != 2 or len(graph[0]) != 5+ctfe or not graph[1]:
        raise ValueError(sig)
    start, end = graph
    form = contracts[name][2]
    types = params.get(form, ["u32"])
    args = ", ".join(f"_{i}: {ty}" for i, ty in enumerate(types, 1))
    raw = form == "raw"
    if sig != f"fn {name}({args}) -> {'Register' if raw else 'Operand'} {{" or ctfe and not raw:
        raise ValueError(sig)
    reg = 0 if raw else len(types) + 1 + (form == "list")
    bank, cap, mask, tmp = bank_read(sig, start, end, types, reg, ctfe)
    return bank, cap, mask, result(end[1:], types, reg, tmp, form == "list")


def bank_read(sig, start, end, types, reg, ctfe):
    """Read a complete array selection through the first instruction of the success block."""
    tab = 2 if reg == 0 else reg + 1
    idx, val, check = tab + 1, tab + 2, tab + 3 + ctfe
    bank = re.fullmatch(rf"_{tab} = const register::BANK_([VPZQS]);", start[0])
    src = f"move _{val+1}" if ctfe else "copy _1"
    mask = re.fullmatch(rf"_{val} = BitAnd\({src}, const (\d+)_{types[0]}\);", start[1+ctfe])
    cap = re.fullmatch(rf"_{check} = Lt\(copy _{idx}, const (\d+)_usize\);", start[-2])
    if not (bank and mask and cap) or start != [
        start[0], *([f"_{val+1} = copy _1;"] if ctfe else []), start[1+ctfe],
        f"_{idx} = move _{val} as usize (IntToInt);", start[-2],
        f'assert(move _{check}, "index out of bounds: the length is {{}} but the index is {{}}", '
        f'const {cap[1]}_usize, copy _{idx}) -> [success: bb1, unwind unreachable];'
    ] or end[0] != f"_{reg} = copy _{tab}[_{idx}];":
        raise ValueError((sig, start, end))
    return bank[1], int(cap[1]), int(mask[1]), check+1


def width(sig, name, body, theorem):
    graph = instructions(body)
    if not graph or not graph[0]:
        raise ValueError(sig)
    m = re.fullmatch(r"_2 = BitAnd\(copy _1, const (\d+)_u32\);", graph[0][0])
    if sig != f"fn {name}(_1: u32) -> RegWidth {{" or not m or graph != [
        [graph[0][0], "switchInt(copy _2) -> [1: bb1, otherwise: bb2];"],
        ["_0 = const RegWidth::X64;", "goto -> bb3;"],
        ["_0 = const RegWidth::W32;", "goto -> bb3;"], ["return;"]
    ]:
        raise ValueError(sig)
    return (f"theorem {theorem} (n : Nat) : (if n &&& {m[1]} = 1 then 64 else 32) = "
            "(if n % 2 = 0 then 32 else 64) := by rw [Nat.and_one_is_mod]; split <;> split <;> omega\n")


pext = """fn pext(_1: u32, _2: u32) -> u32 {
_0 = const 0_u32; _3 = const 0_u32; goto -> bb1;
_4 = copy _2; switchInt(copy _4) -> [0: bb7, otherwise: bb2];
_6 = copy _2; _8 = copy _2; _7 = core::num::<impl u32>::wrapping_neg(move _8) -> [return: bb3, unwind unreachable];
_5 = BitAnd(move _6, move _7); _9 = BitAnd(copy _1, copy _5); switchInt(copy _9) -> [0: bb5, otherwise: bb4];
_11 = copy _3; _10 = Shl(const 1_u32, move _11); _0 = BitOr(copy _0, move _10); goto -> bb6;
goto -> bb6;
_3 = Add(copy _3, const 1_u32); _13 = copy _2; _12 = Sub(move _13, const 1_u32); _2 = BitAnd(copy _2, move _12); goto -> bb1;
return;"""


def validate(arch, files, out):
    (path,) = [p for p in files if p.name.startswith("fARM64-")]
    text = path.read_text()
    source = lean + "".join(table(text, b, n) for b, n in [("V", 32), ("Z", 32), ("P", 16)])
    hits, proofs = {}, []
    for pos, sig, body in bodies(text):
        name = sig[3:].split("(")[0]
        if name == "pext":
            if sig+"\n"+graph(body) != pext or text.endswith("// MIR FOR CTFE\n", 0, pos):
                raise ValueError(sig)
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "arm_field", "arm_pext"
            continue
        if name not in contracts and name not in widths:
            continue
        ctfe = text.endswith("// MIR FOR CTFE\n", 0, pos)
        theorem = "arm_" + name.replace("::", "_") + ("_ctfe" if ctfe else "")
        if name in widths:
            if ctfe:
                raise ValueError(sig)
            source += width(sig, name, body, theorem)
        else:
            bank, cap, mask, form = decode(name, sig, body, ctfe)
            expected, bits, shape = contracts[name]
            extra = [arg[ty] for ty in params.get(shape, [])[1:]]
            binders = "".join(f" ({v} : {ty})" for v, ty in extra)
            actual = form.replace("$", f'("{bank}", i)')
            goal = spec[shape].replace("$", f'("{expected}", n % {2**bits})')
            source += f"""theorem {theorem} (n : Nat){binders} :
    (readBank tab{bank} {cap} {mask} n).map (fun i => {actual}) =
      some ({goal}) := by
  have h : readBank tab{bank} {cap} {mask} n = some (n % {2**bits}) :=
    valid tab{bank} {cap} {bits} n (by decide) (by decide)
  rw [h]; rfl
"""
            if name == "sme::preg_q":
                bad = body.replace("const 7_u32", "const 15_u32")
                b, c, m, _ = decode(name, sig, bad, ctfe)
                source += (f"theorem arm_wrong_predicate : readBank tab{b} {c} {m} 8 ≠ "
                           "some (8 % 8) := by decide\n")
                proofs.append("arm_wrong_predicate")
        hits[path.name, text.count("\n", 0, pos)+1, sig] = "arm_field", theorem
        proofs.append(theorem)
    if len(hits) != len(contracts) + len(widths) + 3 or len(set(proofs)) != len(hits):
        raise ValueError(("missing fARM64 body", proofs))
    dest = out / (arch + "-arm-fields.lean")
    source += Path(__file__).with_name("Pext.lean.in").read_text()
    proofs.extend(["isolated", "zeroMask", "evenAnd", "clears", "pop", "scanBound", "gathers", "arm_pext"])
    dest.write_text(source + "".join(f"#print axioms {n}\n" for n in proofs) + "end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "fARM64 register and bit selections and incorrect mask witness")
    return hits
