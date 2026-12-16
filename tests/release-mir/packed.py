"""Release packed fields, bit counts and Huffman reversal.

Check complete MIR graphs and bind projections to expanded field declarations.
Trust rustc scalar types, core leading_zeros, and erasure of lifetime markers.
Nat represents unsigned values, including words interpreted as bit patterns.
"""
import re
from abi import graph
from values import bodies, check_lean, here, instructions


def require(ok, ctx):
    if not ok:
        raise ValueError(("packed MIR", ctx))


def slots(path, name, *fields):
    """Read declaration indices from this build, including architecture-specific stat."""
    src = path.parent.parent / "declarations" / (path.stem + ".rs")
    (body,) = re.findall(rf"\bstruct {name}(?:<'\w+>)? \{{([^}}]*)\}}", src.read_text())
    members = re.findall(r"^\s*(?:pub(?:\([^)]+\))? )?(\w+): ", body, re.M)
    return [members.index(f) for f in fields]


def ranges(arch, paths):
    """Input projection, returned type, bit offset, width, comparison kind and tag."""
    info, other = slots(paths["elf"], "Symbol", "st_info", "st_other")
    flags, = slots(paths["rustbox_init_core"], "Options", "flags")
    acl, = slots(paths["rustbox_primitive_core"], "PosixAclEntry", "perm")
    mode, = slots(paths["libc"], "stat", "st_mode")
    result = {}
    for k, field, n in [("symtype", info, 4), ("vis", other, 2)]:
        result["elf", "symbol::st_"+k] = ("&Symbol", field, 8, "u8", 0, n, "", 0)
    for k, lo in [("readonly", 0), ("bind", 12)]:
        result["rustbox_init_core", "fstab::"+k] = ("&Options", flags, 64, "bool", lo, 1, "Ne", 1)
    for k in (1, 4, 6):
        result["rustbox_primitive_core", f"mode_with_acl#{k}"] = ("C, _2: &PosixAclEntry", acl, 8, "u32", 0, 3, "", 0)
    for k, tag in [("absolute#2", 10), ("rsync::run#2", 4), ("same_file_ok#0", 10),
                   ("apply_chmod_recursive#2", 0), ("install::run#6", 0)]:
        ref = "&" if k == "same_file_ok#0" else ""
        arg = f"{ref}C, _2: {ref}libc::{arch}::stat"
        spec = ("bool", 12, 4, "Eq", tag) if tag else ("u32", 0, 12, "", 0)
        result["rustbox_primitives", k] = (arg, mode, 32, *spec)
    return result


def field(rule, graph, suffix):
    args, slot, bits, ret, lo, length, op, tag = rule
    require(suffix == f"_1: {args}) -> {ret} {{", suffix)
    obj = "_2" if "_2:" in args else "_1"
    if args.split(": ")[-1].startswith("&"):
        obj = f"(*{obj})"
    base = 3 if "_2:" in args else 2
    widen = ret == "u32" and bits == 8
    reg = base if op or widen else 0
    tmp = base + bool(reg)
    x = f"_{tmp} = copy ({obj}.{slot}: u{bits});"
    (block,) = graph
    m = re.fullmatch(rf"_{reg} = BitAnd\(move _{tmp}, const (\d+)_u{bits}\);", block[1])
    tail = ["_0 = move _3 as u32 (IntToInt);"] if widen else []
    if op:
        k = re.fullmatch(rf"_0 = {op}\(move _{reg}, const (\d+)_u{bits}\);", block[2])
        require(k, block)
        tail = [block[2]]
    require(m and block == [x, block[1], *tail, "return;"], graph)
    actual = f"x &&& {m[1]}"
    target = f"x / {2**lo} % {2**length}"
    relation = f"{actual} = {target}"
    if op:
        cmp = "=" if op == "Eq" else "≠"
        relation = f"{actual} {cmp} {k[1]} ↔ {target} = {tag}"
    return (f"(x : Nat) : {relation} := by\n"
            f"  have h : {actual} = {2**lo} * ({target}) := rangeMask x {lo} {length}\n  omega\n")


def reverse(g, ctfe):
    acc, i, test, tmp = (3, 4, 7, 10) if ctfe else (0, 3, 4, 6)
    prefix = [f"_{test+1} = copy _{i};"] + (["_9 = copy _2;"] if ctfe else [])
    require(g == [
        [f"_{acc} = const 0_u32;", f"_{i} = const 0_u32;", "goto -> bb1;"],
        [*prefix, f"_{test} = Lt(move _{test+1}, {'move _9' if ctfe else 'copy _2'});",
         f"switchInt(move _{test}) -> [0: bb3, otherwise: bb2];"],
        (["_11 = copy _3;"] if ctfe else []) + [
            f"_{tmp} = Shl(move _{11 if ctfe else 0}, const 1_i32);",
            f"_{tmp+3 if ctfe else tmp+2} = copy _1;",
            f"_{12 if ctfe else 7} = BitAnd(move _{13 if ctfe else 8}, const 1_u32);",
            f"_{acc} = BitOr(move _{tmp}, move _{12 if ctfe else 7});",
            "_1 = Shr(copy _1, const 1_i32);", f"_{i} = Add(copy _{i}, const 1_u32);",
            *(["_6 = const ();", "ConstEvalCounter;"] if ctfe else []), "goto -> bb1;"],
        (["_5 = const ();", "_0 = copy _3;"] if ctfe else []) + ["return;"]
    ], g)
    return """(x n : BitVec 32) (i : Nat) (hi : i < 32) :
    (rev n.toNat x 0).getLsbD i = (decide (i < n.toNat) && x.getLsbD (n.toNat-1-i)) ∧
    ∀ j < n.toNat, j+1 < 2^32 ∧ n.toNat-(j+1) < n.toNat-j := reversed x n i hi
"""


def highest(g, ctfe):
    first = ["_3 = copy _1;", "_2 = Eq(move _3, const 0_u64);",
             "switchInt(move _2) -> [0: bb2, otherwise: bb1];"] if ctfe else [
             "switchInt(copy _1) -> [0: bb1, otherwise: bb2];"]
    tmp = 5 if ctfe else 3
    require(g == [first, ["_0 = const -1_i32;", "goto -> bb4;"],
                  (["_6 = copy _1;", "ConstEvalCounter;"] if ctfe else []) + [
                      f"_{tmp} = core::num::<impl u64>::leading_zeros(move _{6 if ctfe else 1}) -> [return: bb3, unwind unreachable];"],
                  [f"_{tmp-1} = move _{tmp} as i32 (IntToInt);",
                   f"_0 = Sub(const 63_i32, move _{tmp-1});", "goto -> bb4;"], ["return;"]], g)
    return """(x : BitVec 64) :
    (if x = 0 then -1 else (63 : Int) - x.clz.toNat) =
    (if x = 0 then -1 else (x.toNat.log2 : Int)) ∧ x.clz.toNat ≤ 64 := by
  by_cases h : x = 0
  · simp [h]
  have := leading x h
  simp only [h, ite_false]
  omega
"""


def high32(g, narrow):
    tmp = 3 if narrow else 2
    tail = ["_0 = move _2 as u8 (IntToInt);"] if narrow else []
    require(g == [[f"_{tmp} = core::num::<impl u32>::leading_zeros(move _1) -> [return: bb1, unwind unreachable];"],
                  [f"_{2 if narrow else 0} = Sub(const 31_u32, move _{tmp});", *tail, "return;"]], g)
    return """(x : BitVec 32) (nz : x ≠ 0) :
    let k := 31-x.clz.toNat
    x.clz.toNat ≤ 31 ∧ k < 32 ∧ 2^k ≤ x.toNat ∧ x.toNat < 2^(k+1) := by
  have h := leading x nz
  dsimp
  rw [h.2.1]
  exact ⟨h.1, h.2.2⟩
"""


def magic(g):
    (block,) = g
    mask = re.fullmatch(r"_2 = BitAnd\(copy _1, const (\d+)_u32\);", block[0])
    tag = re.fullmatch(r"_0 = Eq\(move _2, const (\d+)_u32\);", block[1])
    require(mask and tag and block[2:] == ["return;"], g)
    return mask[1], tag[1]


def acl_role(name, g, path):
    # POSIX ACL owner, group owner, mask and other are tag bits 0, 2, 4, 5.
    rank = {"0": 0, "2": 4, "3#0": 2, "5": 5}[name.partition("#")[2]]
    field, = slots(path, "PosixAclEntry", "tag")
    (block,) = g
    tag = re.fullmatch(r"_0 = Eq\(move _3, const (\d+)_u16\);", block[2])
    require(tag and block == ["_4 = no_retag copy (*_2);", f"_3 = copy ((*_4).{field}: u16);",
                              block[2], "return;"], g)
    return f"(x : Nat) : x = {tag[1]} ↔ x = 2^{rank} := by rfl\n"


def codec(name, g, path):
    block, = g
    if name in ("weight_of", "depth_of"):
        hit = re.fullmatch(r"_0 = BitAnd\(copy _1, const (-?\d+)_i64\);", block[0])
        require(hit and block[1:] == ["return;"], g)
        lo, width = (8, 56) if name == "weight_of" else (0, 8)
        actual = f"x.toNat &&& {int(hit[1]) % 2**64}"
        goal = "x.toNat - x.toNat % 256" if lo else "x.toNat % 256"
        return f"""(x : BitVec 64) : {actual} = {goal} := by
  have h : {actual} = {2**lo} * (x.toNat / {2**lo} % {2**width}) := rangeMask _ {lo} {width}
  have := x.isLt
  omega
"""
    if name in ("biased", "unbiased"):
        direction = name == "biased"
        expect = ["_2 = BitXor(copy _1, const 128_u8);", "_0 = move _2 as i8 (IntToInt);"] if direction else [
                  "_2 = copy _1 as u8 (IntToInt);", "_0 = BitXor(move _2, const 128_u8);"]
        require(block == expect + ["return;"], g)
        return (" : ∀ x : BitVec 8, " + ("(x ^^^ 128).toInt = (x.toNat : Int) - 128" if direction else
                 "((x ^^^ 128).toNat : Int) = x.toInt + 128") + " := by decide +kernel\n")
    if name == "block_encoder::covers":
        index, = slots(path, "FseEncodeTable", "present")
        require(block == [f"_5 = copy ((*_1).{index}: u64);", "_4 = Not(move _5);",
                          "_3 = BitAnd(copy _2, move _4);", "_0 = Eq(move _3, const 0_u64);", "return;"], g)
        return """(seen present : BitVec 64) :
    seen &&& ~~~present = 0 ↔ ∀ i : Fin 64, seen[i.val] = true → present[i.val] = true :=
  covers seen present
"""
    if name == "of_extra":
        require(block == ["_2 = Shl(const 1_u32, copy _1);", "_0 = (copy _1, move _2);", "return;"], g)
        return """(k : Fin 32) :
    (k.val, 1 <<< k.val) = (k.val, 2^k.val) ∧ 1 <<< k.val < 2^32 := by
  simp only [Nat.shiftLeft_eq, Nat.one_mul]
  exact ⟨trivial, Nat.pow_lt_pow_right (by decide) k.isLt⟩
"""
    if name == "min_gain":
        require(block == ["_2 = Shr(copy _1, const 6_i32);", "_0 = Add(move _2, const 2_usize);", "return;"], g)
        return """(x : BitVec 64) :
    let gain := (x.toNat >>> 6) + 2
    gain < 2^64 ∧ (gain-2)*64 ≤ x.toNat ∧ x.toNat < (gain-1)*64 := by
  have := x.isLt
  simp only [Nat.shiftRight_eq_div_pow]
  omega
"""
    if name == "is_skippable_magic":
        mask, tag = magic(g)
        return f"""(x : BitVec 32) :
    x.toNat &&& {mask} = {tag} ↔ 0x184d2a50 ≤ x.toNat ∧ x.toNat ≤ 0x184d2a5f := by
  have h : x.toNat &&& {mask} = 16 * (x.toNat / 16 % 268435456) := rangeMask _ 4 28
  have := x.isLt
  omega
"""
    if name == "symbol::st_bind":
        i, = slots(path, "Symbol", "st_info")
        require(block == [f"_2 = copy ((*_1).{i}: u8);", "_0 = Shr(move _2, const 4_i32);", "return;"], g)
        return "(x : Nat) : x >>> 4 = x / 16 := Nat.shiftRight_eq_div_pow _ _\n"
    reader = name == "reader::bits_consumed"
    pos, used = slots(path, "BitReader" if reader else "BitWriter", "pos", "bit_pos" if reader else "bits_used")
    require(block == [f"_3 = copy ((*_1).{pos}: usize);", "_2 = Mul(move _3, const 8_usize);",
                      f"_5 = copy ((*_1).{used}: u8);", "_4 = move _5 as usize (IntToInt);",
                      "_0 = Add(move _2, move _4);", "return;"], g)
    return """(pos pending : Nat) (h : pos * 8 + pending < 2^64) :
    let count := pos * 8 + pending
    count / 8 = pos + pending / 8 ∧ count % 8 = pending % 8 ∧ pos * 8 < 2^64 := by
  dsimp
  omega
"""


def file_fields(files, hits, proofs):
    # GNU dd 9.12 conv=ibm on bytes 0..255, including duplicate outputs.
    ibm = bytes.fromhex(
        "00010203372d2e2f1605250b0c0d0e0f101112133c3d322618193f271c1d1e1f405a7f7b5b6c507d4d5d5c4e6b604b61"
        "f0f1f2f3f4f5f6f7f8f97a5e4c7e6e6f7cc1c2c3c4c5c6c7c8c9d1d2d3d4d5d6d7d8d9e2e3e4e5e6e7e8e9ade0bd5f6d"
        "79818283848586878889919293949596979899a2a3a4a5a6a7a8a9c04fd0a107202122232415061728292a2b2c090a1b"
        "30311a333435360838393a3b04143ee14142434445464748495152535455565758596263646566676869707172737475"
        "767778808a8b8c8d8e8f909a9b9c9d9e9fa0aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfcacbcccdcecfdadb"
        "dcdddedfeaebecedeeeffafbfcfdfeff"
    )
    pending, codes = {}, []
    for item in (here/"FileFields.mir.in").read_text().strip().split("\n\n"):
        crate, name, raw = item.split(" ", 2)
        sig, pattern = raw.split("\n", 1)
        pending[crate, sig] = name, pattern
    for path in files:
        crate = path.name.partition("-")[0]
        if not any(c == crate for c, _ in pending):
            continue
        text = path.read_text()
        for pos, sig, body in bodies(text):
            if (crate, sig) not in pending:
                continue
            name, pattern = pending.pop((crate, sig))
            actual = graph(body)
            if name == "ibmByte":
                actual = re.sub(r"DefId\(0:\d+ ~ rustbox_primitives\[[0-9a-f]+\]::ports::dd::ASCII_TO_EBCDIC\)",
                                "ports::dd::ASCII_TO_EBCDIC", actual)
                init, = re.findall(r"^static ASCII_TO_EBCDIC: \[u8; 256\] = \{\n(.*?)^}", text, re.S | re.M)
                init = init.replace("const u8::MAX", "const 255_u8")
                codes = list(map(int, re.findall(r"const (\d+)_u8", init)))
                seq = ", ".join(f"const {b}_u8" for b in codes)
                require(len(codes) == 256 and graph(init) == f"_0 = [{seq}]; return;", name)
            require(actual == pattern, sig)
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "packed", name
    require(not pending and codes, pending)
    proofs.extend(("ibmByte", "factorClamp", "sectionNumber", "sectionOverlap",
                   "addressCHS", "zipMode", "dotPart", "squeezeSlash"))
    return (here/"FileFields.lean.in").read_text().replace("@codes@", str(codes)).replace("@ibm@", str(list(ibm)))


def validate(arch, files, out):
    files = sorted(files)
    paths = {p.name.split("-")[0]: p for p in files}
    masks = ranges(arch, paths)
    targets = {
        "compcol": {"weight_of depth_of": "_1: i64) -> i64", "biased": "_1: u8) -> i8",
                    "unbiased": "_1: i8) -> u8", "bits::reverse_bits reverse_bits_lo": "_1: u32, _2: u32) -> u32"},
        "elf": {"symbol::st_bind": "_1: &Symbol) -> u8"},
        "zrip_core": {"reader::bits_consumed": "_1: &BitReader<'_>) -> usize",
                      "writer::bits_written": "_1: &BitWriter) -> usize",
                      "fse::encode::high_bit table_builder::high_bit weights::high_bit": "_1: u32) -> u32"},
        "zrip_encode": {"of_code": "_1: u32) -> u8", "min_gain": "_1: usize) -> usize",
                        "block_encoder::covers": "_1: &block_encoder::FseEncodeTable, _2: u64) -> bool"},
        "zrip_decode": {"is_skippable_magic": "_1: u32) -> bool", "of_extra": "_1: u8) -> (u8, u32)"},
        "rustbox_primitive_core": {"mode_with_acl#0 mode_with_acl#2 mode_with_acl#3#0 mode_with_acl#5":
                                   "_1: &mut C, _2: &&PosixAclEntry) -> bool"},
        "fARM64": {"highest_set_bit": "_1: u64) -> i32"},
    }
    signatures = {(crate, n): ty+" {" for crate, names in targets.items() for ns, ty in names.items() for n in ns.split()}
    ctfe_names = {"bits::reverse_bits", "reverse_bits_lo", "highest_set_bit"}
    source = (here / "packed.lean.in").read_text()
    hits, proofs = {}, []
    crates = targets.keys() | {c for c, _ in masks}
    for path in files:
        crate = path.name.split("-")[0]
        if crate not in crates:
            continue
        text = path.read_text()
        for pos, sig, body in bodies(text):
            raw, suffix = sig[3:].split("(", 1)
            name = re.sub(r"<impl at [^>]+>::", "", raw)
            name = re.sub(r"::\{closure#(\d+)\}", r"#\1", name)
            key = crate, name
            if key not in signatures and key not in masks:
                continue
            g = instructions(body)
            ctfe = text.endswith("// MIR FOR CTFE\n", 0, pos)
            theorem = "packed_" + re.sub("::|#", "_", name) + ("_ctfe" if ctfe else "")
            require(not ctfe or name in ctfe_names, sig)
            suffix = re.sub(r"\{closure@[^}]+\}", "C", suffix)
            if key in masks:
                cert = field(masks[key], g, suffix)
            else:
                require(suffix == signatures[key], sig)
                if name.startswith("mode_with_acl#"):
                    cert = acl_role(name, g, path)
                elif name == "highest_set_bit":
                    cert = highest(g, ctfe)
                elif name in ctfe_names:
                    cert = reverse(g, ctfe)
                elif name.endswith("::high_bit") or name == "of_code":
                    cert = high32(g, name == "of_code")
                else:
                    cert = codec(name, g, path)
            if name == "is_skippable_magic":
                bad = instructions(body.replace("4294967280_u32", "4294967288_u32"))
                mask, tag = magic(bad)
                source += f"""
theorem packed_narrow_magic :
    0x184d2a50 ≤ 0x184d2a58 ∧ 0x184d2a58 ≤ 0x184d2a5f ∧
    (0x184d2a58 : Nat) &&& {mask} ≠ {tag} := by decide
"""
                proofs.append("packed_narrow_magic")
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "packed", theorem
            proofs.append(theorem)
            source += f"\ntheorem {theorem} {cert}"
    require(len(hits) == len(signatures)+len(masks)+len(ctfe_names) == len(set(proofs))-1, proofs)
    source += file_fields(files, hits, proofs)
    dest = out / (arch + "-packed.lean")
    dest.write_text(source + "".join(f"#print axioms {p}\n" for p in proofs) + "end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "packed word and bit-count contracts")
    return hits
