"""Release and CTFE scalar fields in AArch64 and packed codec words.

Match whole MIR graphs. Nat models unsigned shifts only with valid positions
and the proved mask range. Signed shifts use BitVec. Trust rustc value types
and storage lifetime markers as in words.py. No caller range proofs implied.
"""
import json
import re
from values import bodies, check_lean, here, instructions

# Residues in increasing order, including the default on reserved encodings.
arrangement = {
    "size_to_va sve_fp::arr sve_int::arr esz sve_perm::arr": "Sb Sh Ss Sd",
    "arr_hsd": "Sd Sh Ss Sd", "wide_arr": "V8H V4S V2D V2D",
    "sve_fp::va_neon": "V2D V8H V4S V2D", "arr_fp16": "V4H V8H", "int_holder_prec": "S D",
}
tables = {n: v.split() for names, v in arrangement.items() for n in names.split()}
both = {"bit", "bits", "bits64", "sign_extend"}
destinations = {"sve_fp::zd_of", "sve_int::zd_of"}


def selector(name, body, theorem):
    enum = "Prec" if name == "int_holder_prec" else "VectorArrangement"
    graph = instructions(body)
    first, switch = graph[0]
    mask = re.fullmatch(r"_2 = BitAnd\(copy _1, const (\d+)_u32\);", first)
    arms = re.fullmatch(r"switchInt\(copy _2\) -> \[((?:\d+: bb\d+, )+)otherwise: bb(\d+)\];", switch)
    if not mask or not arms or graph[-1] != ["return;"]:
        raise ValueError(name)
    cases = re.findall(r"(\d+): bb(\d+)", arms[1])
    route = {int(x): int(dst) for x, dst in cases}
    default = int(arms[2])
    if len(route) != len(cases) or set(route.values()) | {default} != set(range(1, len(graph)-1)):
        raise ValueError(switch)
    labels = {}
    for i, (op, tail) in enumerate(graph[1:-1], 1):
        hit = re.fullmatch(rf"_0 = const {enum}::(\w+);", op)
        if not hit or tail != f"goto -> bb{len(graph)-1};":
            raise ValueError(op)
        labels[i] = hit[1]
    spec = tables[name]
    bits = len(spec).bit_length()-1
    actual = [labels[route.get(i, default)] for i in range(len(spec))]
    return enum, f"""theorem {theorem} (x : Nat) :
    ({json.dumps(actual)} : List String)[x &&& {mask[1]}]? =
      some (({json.dumps(spec)} : List String)[x % {len(spec)}]'(Nat.mod_lt _ (by decide : 0 < {len(spec)}))) :=
  select_ok _ _ {bits} x (by decide) (by decide)
"""


def clean(body):
    """Inline local copy temporaries consumed once in their defining block."""
    graph = instructions(body)
    uses = re.findall(r"(?<!\w)_\d+\b", str(graph))
    for block in graph:
        pending, ops = {}, []
        for line in block:
            m = re.fullmatch(r"(_\d+) = copy (_\d+);", line)
            if m:
                if uses.count(m[1]) != 2 or m[1] == "_0" or m[1] in pending or m[2] in pending:
                    raise ValueError(line)
                pending[m[1]] = m[2]
                continue
            if line.split(" = ")[0] in (*pending, *pending.values()):
                raise ValueError(line)
            line = re.sub(r"move (_\d+)", lambda m: "copy " + pending.pop(m[1]) if m[1] in pending else m[0], line)
            ops.append(line)
        if pending:
            raise ValueError(pending)
        block[:] = ops
    return graph


def unsigned(name, body, ctfe, theorem):
    w = 32 if name == "bits" else 64
    flag, tmp, out = (9, 11, 8) if ctfe else (5, 6, 4)
    start = (["_5 = Eq(copy _3, const 0_u32);", "switchInt(move _5) -> [0: bb2, otherwise: bb1];"]
             if ctfe else ["switchInt(copy _3) -> [0: bb1, otherwise: bb2];"])
    top = f"core::num::<impl u{w}>::MAX" if ctfe else f"u{w}::MAX"
    shift = 13 if ctfe else 7
    use = [f"_{shift} = Shr(copy _1, copy _2);",
           f"_0 = BitAnd(move _{shift}, {'copy' if ctfe else 'move'} _{out});"]
    if clean(body) != [
        start, [f"_0 = const 0_u{w};", "goto -> bb6;"],
        (["_4 = const ();"] if ctfe else []) +
        [f"_{flag} = Ge(copy _3, const {w}_u32);", f"switchInt(move _{flag}) -> [0: bb4, otherwise: bb3];"],
        [f"_{out} = const {top};", "goto -> bb5;"],
        [f"_{tmp} = Shl(const 1_u{w}, copy _3);", f"_{out} = Sub(move _{tmp}, const 1_u{w});", "goto -> bb5;"],
        [*use, "goto -> bb6;"], ["return;"]
    ]:
        raise ValueError((name, clean(body)))
    return f"""theorem {theorem} (x : BitVec {w}) (s n : Nat) (h : n = 0 ∨ s < {w}) :
    unsigned {w} x.toNat s n = x.toNat / 2^s % 2^(min n {w}) ∧
    (n ≠ 0 → s < {w}) ∧ (n < {w} → 0 < 1 <<< n ∧ 1 <<< n < 2^{w}) :=
  ⟨extract_ok _ _ _ _, by omega, mask_range _ _⟩
"""


def signed(body, ctfe, theorem):
    start = [
        ["_4 = Eq(copy _2, const 0_u32);", "switchInt(move _4) -> [0: bb2, otherwise: bb1];"],
        ["goto -> bb4;"], ["_6 = Ge(copy _2, const 64_u32);", "switchInt(move _6) -> [0: bb5, otherwise: bb3];"],
        ["goto -> bb4;"]
    ] if ctfe else [
        ["switchInt(copy _2) -> [0: bb2, otherwise: bb1];"],
        ["_3 = Ge(copy _2, const 64_u32);", "switchInt(move _3) -> [0: bb3, otherwise: bb2];"]
    ]
    distance, left, cast, join = (10, 13, 12, 6) if ctfe else (4, 6, 5, 4)
    if clean(body) != [
        *start, ["_0 = copy _1 as i64 (IntToInt);", f"goto -> bb{join};"],
        (["_3 = const ();"] if ctfe else []) + [
            f"_{distance} = Sub(const 64_u32, copy _2);", f"_{left} = Shl(copy _1, copy _{distance});",
            f"_{cast} = move _{left} as i64 (IntToInt);", f"_0 = Shr(move _{cast}, copy _{distance});", f"goto -> bb{join};"],
        ["return;"]
    ]:
        raise ValueError(theorem)
    return f"""theorem {theorem} (x : BitVec 64) (n : Nat) :
    signed x n = (if 0 < n ∧ n < 64 then (x.setWidth n).signExtend 64 else x) ∧
    (0 < n → n < 64 → 64-n < 64) := signed_field _ _
"""


def translate(name, body, ctfe, theorem):
    if name == "logical_mask":
        if instructions(body) != [
            ["_8 = BitAnd(copy _1, const 1_u32);", "_7 = Shl(move _8, const 6_i32);", "_10 = Not(copy _2);",
             "_9 = BitAnd(move _10, const 63_u32);", "_6 = BitOr(move _7, move _9);", "_5 = move _6 as u64 (IntToInt);",
             "_4 = highest_set_bit(move _5) -> [return: bb1, unwind unreachable];"],
            ["_11 = Lt(copy _4, const 1_i32);", "switchInt(move _11) -> [0: bb3, otherwise: bb2];"],
            ["_0 = const Option::<u64>::None;", "goto -> bb10;"],
            ["_12 = Shl(const 1_u32, copy _4);", "_16 = copy _12;", "_15 = Sub(move _16, const 1_u32);",
             "_14 = BitAnd(copy _2, move _15);", "_13 = Add(move _14, const 1_u32);", "_18 = copy _12;",
             "_17 = Eq(copy _13, move _18);", "switchInt(move _17) -> [0: bb5, otherwise: bb4];"],
            ["_0 = const Option::<u64>::None;", "goto -> bb10;"],
            ["_20 = Shl(const 1_u64, copy _13);", "_19 = Sub(move _20, const 1_u64);", "goto -> bb6;"],
            ["_22 = copy _12;", "_21 = Lt(move _22, const 64_u32);", "switchInt(move _21) -> [0: bb8, otherwise: bb7];"],
            ["_24 = copy _19;", "_25 = copy _12;", "_23 = Shl(move _24, move _25);", "_19 = BitOr(copy _19, move _23);",
             "_12 = Mul(copy _12, const 2_u32);", "goto -> bb6;"],
            ["_26 = core::num::<impl u64>::rotate_right(move _19, move _3) -> [return: bb9, unwind unreachable];"],
            ["_0 = Option::<u64>::Some(move _26);", "goto -> bb11;"], ["goto -> bb11;"], ["return;"]
        ]:
            raise ValueError(name)
        return "_1: u32, _2: u32, _3: u32) -> Option<u64>", ""
    if name in tables:
        enum, cert = selector(name, body, theorem)
        return f"_1: u32) -> {enum}", cert
    if name in {"bits", "bits64"}:
        ty = "u32" if name == "bits" else "u64"
        args = f"_1: {ty}, _2: u32, _3: u32"
        return f"{args}) -> {ty}", unsigned(name, body, ctfe, theorem)
    if name == "sign_extend":
        return "_1: u64, _2: u32) -> i64", signed(body, ctfe, theorem)
    if name == "sign_extend4" and instructions(body) == [
        ["_3 = copy _1 as i32 (IntToInt);", "_2 = Shl(move _3, const 28_i32);",
         "_0 = Shr(move _2, const 28_i32);", "return;"]
    ]:
        return "_1: u32) -> i32", f"""theorem {theorem} (x : BitVec 32) :
    (x <<< 28).sshiftRight 28 = (x.setWidth 4).signExtend 32 :=
  signed_ok (n := 4) x (by decide) (by decide)
"""
    if name == "bit":
        (block,) = clean(body)
        op, last, ret = block
        m = re.fullmatch(r"_0 = BitAnd\(move _3, const (\d+)_u32\);", last)
        if m and op == "_3 = Shr(copy _1, copy _2);" and ret == "return;":
            return "_1: u32, _2: u32) -> u32", f"""theorem {theorem} (x : BitVec 32) (s : Fin 32) :
    ((x.toNat >>> s.val) &&& {m[1]}) = x.toNat / 2^s.val % 2 := by
  rw [Nat.and_one_is_mod, Nat.shiftRight_eq_div_pow]
"""
    if name in destinations:
        (call,), (ret,) = instructions(body)
        m = re.fullmatch(r"_0 = bits\(move _1, const (\d+)_u32, const (\d+)_u32\) -> "
                         r"\[return: bb1, unwind unreachable\];", call)
        if m and ret == "return;":
            return "_1: u32) -> u32", f"""theorem {theorem} (x : BitVec 32) :
    unsigned 32 x.toNat {m[1]} {m[2]} = x.toNat % 32 := by
  rw [(field_bits x {m[1]} {m[2]} (by decide)).1, Nat.pow_zero, Nat.div_one]; rfl
"""
    raise ValueError(name)


# (MIR arguments, result, declared field widths, independent high-to-low layout).
# The packed Huffman row requires symbols and lengths that fit their fields.
packed = {
    ("zrip_core", "pair_row"): ("u32 u32 u32", "u32", [16, 8, 8], "x3 ++ x2 ++ x1"),
    ("zrip_core", "decode_row"): ("u8 u8", "u16", [8, 8], "x1 ++ x2"),
    ("zrip_encode", "second4"): ("u64", "u32", [64], "x1.extractLsb' 8 32"),
    ("fARM64", "pack_shift"): ("u32 u32 u8", "u8", [32, 32, 8], "x2.extractLsb' 0 1 ++ x3.extractLsb' 0 7"),
}


def layouts(files, hits, proofs):
    # Reuse the existing word translator and bit-by-bit kernel proof tactic.
    import words
    src = (here / "Words.lean.in").read_text().split("abbrev B :=", 1)[0]
    for path in files:
        crate = path.name.split("-")[0]
        if crate not in ("fARM64", "zrip_core", "zrip_encode", "compcol"):
            continue
        text = path.read_text()
        for pos, sig, body in bodies(text):
            ctfe = text.endswith("// MIR FOR CTFE\n", 0, pos)
            name = sig[3:].split("(")[0]
            if (crate, name) in packed:
                args, ret, widths, expected = packed[crate, name]
                args = args.split()
                params = ", ".join(f"_{i}: {t}" for i, t in enumerate(args, 1))
                if sig != f"fn {name}({params}) -> {ret} {{" or ctfe and crate != "zrip_core":
                    raise ValueError(sig)
                code = words.translate(body, args, ret, ctfe)
                for i, (ty, size) in enumerate(zip(args, widths), 1):
                    if int(ty[1:]) != size:
                        code = code.replace(f"x{i}", f"(x{i}.setWidth {ty[1:]})")
            elif crate == "compcol" and re.fullmatch(
                r"fn checksum::<impl at engines/compcol/src/checksum.rs:[\d: ]+>::finalize\(_1: &(Adler32|checksum::Crc32)\) -> u32 \{", sig
            ):
                ret = "u32"
                if "Adler32" in sig:
                    name, widths, expected = "adler", [16, 16], "x2 ++ x1"
                    if instructions(body) != [["_3 = copy ((*_1).1: u32);", "_2 = Shl(move _3, const 16_i32);",
                                              "_4 = copy ((*_1).0: u32);", "_0 = BitOr(move _2, move _4);", "return;"]]:
                        raise ValueError(sig)
                    code = "(x2.setWidth 32 <<< 16) ||| x1.setWidth 32"
                else:
                    name, widths, expected = "crc", [32], "~~~x1"
                    if instructions(body) != [["_2 = copy ((*_1).0: u32);", "_0 = BitXor(move _2, const u32::MAX);", "return;"]]:
                        raise ValueError(sig)
                    code = "x1 ^^^ (4294967295 : BitVec 32)"
            else:
                continue
            theorem = "field_" + name + ("_ctfe" if ctfe else "")
            xs = " ".join(f"({'_' if name == 'pack_shift' and i == 1 else ''}x{i} : BitVec {w})"
                          for i, w in enumerate(widths, 1))
            tactic = "rfl" if name == "second4" else "layout " + ret[1:]
            src += f"theorem {theorem} {xs} : ({code}) = ({expected}) := by {tactic}\n"
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "bit_field", theorem
            proofs.append(theorem)
    return src


def validate(arch, files, out):
    files = list(files)
    (path,) = [p for p in files if p.name.startswith("fARM64-")]
    text = path.read_text()
    source = (here / "bit_fields.lean.in").read_text()
    hits, proofs = {}, []
    targets = both | tables.keys() | destinations | {"sign_extend4", "logical_mask"}
    for pos, sig, body in bodies(text):
        name = sig[3:].split("(")[0]
        if name not in targets:
            continue
        ctfe = text.endswith("// MIR FOR CTFE\n", 0, pos)
        theorem = "field_" + name.replace("::", "_") + ("_ctfe" if ctfe else "")
        suffix, cert = translate(name, body, ctfe, theorem)
        if sig != f"fn {name}({suffix} {{" or ctfe and name not in both:
            raise ValueError(sig)
        source += cert
        if name == "logical_mask":
            proofs.append("low_fields")
        if name == "bit" and not ctfe:
            bad = clean(body.replace("const 1_u32", "const 3_u32"))
            wrong = re.fullmatch(r"_0 = BitAnd\(move _3, const (\d+)_u32\);", bad[0][1])
            source += f"theorem field_leak : ((2 : Nat) >>> 0) &&& {wrong[1]} ≠ 2 / 2^0 % 2 := by decide\n"
            proofs.append("field_leak")
        hits[path.name, text.count("\n", 0, pos)+1, sig] = "bit_field", theorem
        proofs.append(theorem)
    source += layouts(files, hits, proofs)
    if len(hits) != len(targets)+len(both)+10 or len(set(proofs)) != len(hits)+2:
        raise ValueError(("incomplete bit-field proof", proofs))
    dest = out / (arch + "-bit-fields.lean")
    dest.write_text(source + "".join(f"#print axioms {n}\n" for n in proofs) + "end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "scalar bit-field contracts")
    return hits
