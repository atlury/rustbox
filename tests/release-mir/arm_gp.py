"""fARM64 register and operand contracts, including the called selectors.

Valid RegWidth values are represented by the bit x (true = X64). Valid scalar
inputs and rustc storage markers follow arm_fields. The register 31 contract
distinguishes zero and stack-pointer roles even when both use the same index.
"""
import re

import arm_fields as fields
from values import bodies, check_lean, instructions

# Caller contracts: parameter order, use-SP policy, width and memory indexing.
groups = [
    ("n", "false", "true", "", "xn xm x_reg sme_zero_movt::xreg"),
    ("sn", "s", "true", "", "branch_sys::xreg"),
    ("sxn", "s", "x", "", "branch_sys::reg dp_imm::reg dp_reg::reg gp"),
    ("xn", "false", "x", "", "scalar_fp::gpr simd_data::gpr"),
    ("nx", "false", "x", "", "sve_int::gpr sve_perm::gpr"),
    ("nx", "true", "x", "", "gpr_sp"),
    ("ni", "true", "true", "Offset", "mem_off"),
    ("ni", "true", "true", "PostImm", "mem_post mem_post_imm"),
    ("ni", "true", "true", "PreIndex", "mem_pre"),
    ("n", "true", "true", "PostReg", "mem_post_reg"),
]
contracts = {n: (args, sp, x, mode) for args, sp, x, mode, names in groups for n in names.split()}
plain = {"simd_op", "crypto::plain", "scalar_fp::plain", "simd_arith::plain", "simd_data::plain"}
scalar = {"qreg": "Q", "sreg": "S"}
vectors = {
    "zsrc": ("na", "Z", "arr"), "zsrc_idx": ("nal", "Z", "idx"),
    "sme_lut::zidx": ("nl", "Z", "narrow"), "sme_zero_movt::zreg": ("n", "Z", "bare"),
    "sve_fp::vreg": ("na", "V", "arr"), "sve_int::vreg": ("na", "V", "arr"),
}
targets = plain | contracts.keys() | scalar.keys() | vectors.keys() | {"gp_register"}
callees = {"sve_register": "Z", "v_numbered": "V"}
types = {"a": (fields.arr, "String"), "l": ("u32", "Nat"),
         "s": ("bool", "Bool"), "x": ("RegWidth", "Bool"), "n": ("u32", "Nat"), "i": ("i64", "Int")}

lean = """
def gpr (sp x : Bool) (n : Nat) : Reg :=
  if n % 32 = 31 then
    (if x then if sp then "Sp" else "Xzr" else if sp then "Wsp" else "Wzr", 31)
  else (if x then "X" else "W", n % 32)

theorem dispatch (tab : List Reg) (sp x : Bool) (n : Nat)
    (h : tab = (List.range 32).map (gpr sp x)) :
    readBank tab 32 31 n = some (gpr sp x n) := by
  have reduce : n &&& 31 = n % 32 := Nat.and_two_pow_sub_one_eq_mod n 5
  have lt := Nat.mod_lt n (by decide : 0 < 32)
  simp [readBank, reduce, lt, h, gpr]

theorem cast5 (n : Nat) : (BitVec.ofNat 8 n).toNat % 32 = n % 32 := by
  change n % 256 % 32 = _
  omega

theorem mask5 (n : Nat) : (n &&& 31) % 32 = n % 32 := by
  have reduce : n &&& 31 = n % 32 := Nat.and_two_pow_sub_one_eq_mod n 5
  simp [reduce]

def bare : Output → Option Reg
  | .reg r none none none => some r
  | _ => none
"""


def tables(text):
    if re.findall(r"^const RegWidth::(\w+)::\{constant#0\}: u8 = const (\d+)_u8;$",
                  text, re.M) != [("W32", "0"), ("X64", "1")]:
        raise ValueError("unexpected register-width tags")
    source = ""
    for key in ("GP_W_ZR", "GP_W_SP", "GP_X_ZR", "GP_X_SP"):
        data = []
        for reg in fields.entries(text, key, 32):
            if reg in ("Wsp", "Sp", "Xzr", "Wzr"):
                data.append(f'("{reg}", 31)')
            elif re.fullmatch(r"[WX](0|[1-9]\d*)", reg):
                data.append(f'("{reg[0]}", {reg[1:]})')
            else:
                raise ValueError(reg)
        source += f"def {key} : List Reg := [{', '.join(data)}]\n"
    return source


def selector(sig, body, ctfe):
    """Reconstruct the branch table, following both Boolean edges and all asserts."""
    g = instructions(body)
    if sig != "fn gp_register(_1: bool, _2: RegWidth, _3: u8) -> Register {" or len(g) != 13:
        raise ValueError(sig)
    if ctfe:
        head = ["_6 = copy _3;", "_5 = BitAnd(move _6, const 31_u8);", "_4 = move _5 as usize (IntToInt);",
                "_8 = copy _2;", "_9 = copy _1;", "_7 = (move _8, move _9);",
                "_10 = discriminant((_7.0: register::RegWidth));"]
        tag, flag = 10, "(_7.1: bool)"
    else:
        head = ["_5 = BitAnd(copy _3, const 31_u8);", "_4 = move _5 as usize (IntToInt);", "_6 = discriminant(_2);"]
        tag, flag = 6, "_1"
    if g[:4] != [
        [*head, f"switchInt(move _{tag}) -> [0: bb2, 1: bb3, otherwise: bb1];"],
        ["unreachable;"], [f"switchInt(copy {flag}) -> [0: bb6, otherwise: bb7];"],
        [f"switchInt(copy {flag}) -> [0: bb4, otherwise: bb5];"]
    ] or g[12] != ["return;"]:
        raise ValueError("unexpected register dispatch")
    keys = []
    for i in range(4):
        tab = (11 + 3*i) if ctfe else (7 + 2*i)
        index = tab+1 if ctfe else 4
        test = tab+1+ctfe
        block = g[7-i]
        if not block:
            raise ValueError("missing GP lookup")
        m = re.fullmatch(rf"_{tab} = const register::(GP_[WX]_(?:SP|ZR));", block[0])
        if not m or block != [
            block[0], *([f"_{index} = copy _4;"] if ctfe else []),
            f"_{test} = Lt(copy _{index}, const 32_usize);",
            f'assert(move _{test}, "index out of bounds: the length is {{}} but the index is {{}}", '
            f'const 32_usize, copy _{index}) -> [success: bb{8+i}, unwind unreachable];'
        ] or g[8+i] != [f"_0 = copy _{tab}[_{index}];", "goto -> bb12;"]:
            raise ValueError(("unexpected GP lookup", i))
        keys.append(m[1])
    ws, wz, xs, xz = keys
    return f"readBank (if x then (if sp then {xs} else {xz}) else (if sp then {ws} else {wz})) 32 31 n"


def fp_reg(name, sig, body, theorem):
    start, end, ret = instructions(body)
    if sig != f"fn {name}(_1: u32) -> Operand {{" or len(start) != 5 or len(end) != 2 or (
        end[1] != "_0 = crypto::plain(move _2) -> [return: bb2, unwind unreachable];" or ret != ["return;"]
    ):
        raise ValueError(sig)
    bank, cap, mask, _ = fields.bank_read(sig, start, end, ["u32"], 2, False)
    return f"""theorem {theorem} (n : Nat) :
    (readBank tab{bank} {cap} {mask} n).map (fun i => crypto_plain ("{bank}", i)) =
      some (Output.reg ("{scalar[name]}", n % 32) none none none) := by
  have h : readBank tab{bank} {cap} {mask} n = some (n % 32) :=
    valid tab{bank} {cap} 5 n (by decide) (by decide)
  rw [h]; rfl
"""


def vector_helper(name, sig, body):
    bank, cap, mask, form = fields.decode(name, sig, body, False)
    if form != "Output.raw $":
        raise ValueError(sig)
    return f"""def {name} (n : Nat) :=
  (readBank tab{bank} {cap} {mask} n).map (fun i => ("{bank}", i))
theorem select_{name} (n : Nat) : {name} n = some ("{callees[name]}", n % 32) := by
  have h : readBank tab{bank} {cap} {mask} n = some (n % 32) :=
    valid tab{bank} {cap} 5 n (by decide) (by decide)
  unfold {name}; rw [h]; rfl
"""


def wrapper(name, sig, body, theorem):
    args = (vectors if name in vectors else contracts)[name][0]
    params = ", ".join(f"_{j}: {types[k][0]}" for j, k in enumerate(args, 1))
    graph = instructions(body)
    if sig != f"fn {name}({params}) -> Operand {{" or len(graph) not in (2, 3):
        raise ValueError(sig)
    start, end, *rest = graph
    n, reg = args.index("n")+1, len(args)+1
    mask = None
    if len(start) == 3:
        mask = re.fullmatch(rf"_{reg+2} = BitAnd\(copy _{n}, const (\d+)_u32\);", start[0])
        if not mask:
            raise ValueError(sig)
        src = f"move _{reg+2}"
    elif len(start) == 2:
        src = f"copy _{n}"
    else:
        raise ValueError(sig)
    if start[-2] != f"_{reg+1} = {src} as u8 (IntToInt);":
        raise ValueError(sig)
    binders = " ".join(f"({k} : {types[k][1]})" for k in args)
    index = f"(n &&& {mask[1]})" if mask else "n"
    rules = "cast5, mask5" if mask else "cast5"
    if name in vectors:
        call = re.fullmatch(rf"_{reg} = (sve_register|v_numbered)\(move _{reg+1}\) -> "
                            r"\[return: bb1, unwind unreachable\];", start[-1])
        if not call or rest:
            raise ValueError(sig)
        _, bank, shape = vectors[name]
        actual = fields.result(end, [types[k][0] for k in args], reg, reg+2+bool(mask), False)
        goal = fields.spec[shape] if shape != "idx" else "Output.reg $ (some a) (some (l % 256)) none"
        goal = goal.replace("$", f'("{bank}", n % 32)')
        return f"""theorem {theorem} {binders} :
    ({call[1]} (BitVec.ofNat 8 {index}).toNat).map (fun r => {actual.replace("$","r")}) =
      some ({goal}) := by
  rw [select_{call[1]}, {rules}]; rfl
"""
    _, sp, x, mode = contracts[name]
    call = re.fullmatch(rf"_{reg} = gp_register\(([^,]+), ([^,]+), move _{reg+1}\) -> "
                        r"\[return: bb1, unwind unreachable\];", start[-1])
    if not call:
        raise ValueError(sig)
    flags = {"const false": "false", "const true": "true"}
    widths = {"const RegWidth::W32": "false", "const RegWidth::X64": "true"}
    for j, key in enumerate(args, 1):
        if key in "sx":
            (flags if key == "s" else widths)[f"move _{j}"] = key
    if call[1] not in flags or call[2] not in widths:
        raise ValueError(start[-1])
    actual_sp, actual_x = flags[call[1]], widths[call[2]]
    want = f'(Output.mem $ {"i" if "i" in args else "0"} "{mode}")' if mode else "(Output.reg $ none none none)"
    if rest:
        target = name.split("::")[0] + "::plain"
        forward = f"_0 = {target}(move _{reg}) -> [return: bb2, unwind unreachable];"
        if target not in plain or end != [forward] or rest != [["return;"]]:
            raise ValueError(sig)
        output = target.replace("::", "_") + " $"
    elif mode:
        expr, ret = end
        mem = re.fullmatch(rf"_0 = Operand::MemImm \{{ base: move _{reg}, imm: ([^,]+), mode: const MemIndexMode::(\w+) }};", expr)
        if not mem or ret != "return;":
            raise ValueError(sig)
        imm = {"const 0_i64": "0"}
        if "i" in args:
            imm["copy _2"] = "i"
        output = f'Output.mem $ {imm[mem[1]]} "{mem[2]}"'
    else:
        output = fields.result(end, [], reg, 0, False)
    want = want.replace("$", f"(gpr {sp} {x} n)")
    return f"""theorem {theorem} {binders} :
    (selectGP {actual_sp} {actual_x} (BitVec.ofNat 8 {index}).toNat).map (fun r => {output.replace("$","r")}) =
      some {want} := by
  rw [arm_gp_register]; simp only [gpr, {rules}]; rfl
"""


def validate(arch, files, out):
    (path,) = [p for p in files if p.name.startswith("fARM64-")]
    text = path.read_text()
    source = fields.lean + lean + tables(text) + "".join(fields.table(text, b, 32) for b in "QSZV")
    hits, proofs, users = {}, [], []
    for pos, sig, body in bodies(text):
        name = sig[3:].split("(")[0]
        if name in callees:
            if not text.endswith("// MIR FOR CTFE\n", 0, pos):
                source += vector_helper(name, sig, body)
            continue
        if name not in targets:
            continue
        ctfe = text.endswith("// MIR FOR CTFE\n", 0, pos)
        label = name.replace("::", "_")
        theorem = "arm_" + label + ("_ctfe" if ctfe else "")
        if name == "gp_register":
            value = selector(sig, body, ctfe)
            fn = "selectGP_ctfe" if ctfe else "selectGP"
            source += f"""def {fn} (sp x : Bool) (n : Nat) := {value}
theorem {theorem} (sp x : Bool) (n : Nat) :
    {fn} sp x n = some (gpr sp x n) := by
  cases sp <;> cases x <;> unfold {fn} <;> apply dispatch <;> decide
"""
            if not ctfe:
                bad = selector(sig, body.replace("GP_X_SP", "GP_X_ZR"), ctfe)
                source += f"""def swapped (sp x : Bool) (n : Nat) := {bad}
theorem arm_zero_for_stack : swapped true true 31 ≠ some (gpr true true 31) := by decide
"""
                proofs.append("arm_zero_for_stack")
        elif ctfe:
            raise ValueError(sig)
        elif name in scalar:
            users.append(fp_reg(name, sig, body, theorem))
        elif name in plain:
            if sig != f"fn {name}(_1: Register) -> Operand {{":
                raise ValueError(sig)
            (block,) = instructions(body)
            value = fields.result(block, [], None, 0, False).replace("$", "r")
            source += f"""def {label} (r : Reg) := {value}
theorem {theorem} (r : Reg) : bare ({label} r) = some r := by rfl
"""
        else:
            users.append(wrapper(name, sig, body, theorem))
        hits[path.name, text.count("\n", 0, pos)+1, sig] = "arm_field", theorem
        proofs.append(theorem)
    # gp_register has two bodies. Its runtime selector also has a mutation witness.
    if len(hits) != len(targets) + 1 or len(set(proofs)) != len(hits) + 1:
        raise ValueError(("missing GP decisions", proofs))
    dest = out / (arch + "-arm-gp.lean")
    dest.write_text(source + "".join(users) + "".join(f"#print axioms {n}\n" for n in proofs) + "end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "fARM64 GP and operand decisions and stack/zero witness")
    return hits
