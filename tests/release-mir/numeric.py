"""CRC register transitions, POSIX length encoding and streaming state contracts.

Recognize whole block graphs. Trust Rust's slice iterator/list correspondence,
integer casts, shifts, and little-endian static layout on these two targets.
Both slicing tables are checked in full against the bitwise specification.
"""
import re

import crc_graph

from values import bodies, check_lean, here, instructions


def table_words(text, name, size, stride, allocation=None):
    header = re.escape(allocation)+r" \(" if allocation else rf"alloc\d+ \(static: {name}, "
    records = set(re.findall(
        rf"^({header})size: {size}, align: {stride}\) \{{\n(.*?)^}}",
        text, re.M | re.S))
    (label, rows), = records
    alloc = label.split()[0]
    data = bytearray()
    for row in rows.splitlines():
        offset, raw, _ = row.split("│", 2)
        if int(offset, 16) != len(data):
            raise ValueError(name)
        data.extend(bytes.fromhex(raw))
    if len(data) != size:
        raise ValueError(name)
    return alloc, [int.from_bytes(data[i:i+stride], "little") for i in range(0, size, stride)]


def crc32_msb_byte(alloc):
    return [
        ['_3 = Shl(copy _1, const 8_i32);',
         f'_5 = const {{{alloc}: &[[u32; 256]; 8]}};',
         '_9 = Shr(copy _1, const 24_i32);',
         '_8 = move _9 as u8 (IntToInt);',
         '_7 = BitXor(move _8, copy _2);',
         '_6 = move _7 as usize (IntToInt);',
         '_10 = Lt(copy _6, const 256_usize);',
         'assert(move _10, "index out of bounds: the length is {} but the index is {}", const 256_usize, copy _6) -> [success: bb1, unwind unreachable];'],
        ['_4 = copy (*_5)[0 of 1][_6];',
         '_0 = BitXor(move _3, move _4);',
         'return;'],
    ]


def finalize_posix():
    return [
        ['goto -> bb1;'],
        ['_3 = copy _2;',
         'switchInt(copy _3) -> [0: bb4, otherwise: bb2];'],
        ['_5 = copy (_1.0: u32);',
         '_7 = copy _2;',
         '_6 = move _7 as u8 (IntToInt);',
         '_4 = crc32_msb_byte(move _5, move _6) -> [return: bb3, unwind unreachable];'],
        ['(_1.0: u32) = move _4;',
         '_2 = Shr(copy _2, const 8_i32);',
         'goto -> bb1;'],
        ['_8 = copy (_1.0: u32);',
         '_0 = Not(move _8);',
         'return;'],
    ]


def crc32c_raw(alloc, width):
    typ, row = ("[u32; 256]; 1", "[0 of 1]") if width == 32 else ("u64; 256", "")
    return [
        ['_3 = <&[u8] as IntoIterator>::into_iter(move _2) -> [return: bb1, unwind unreachable];'],
        ['_4 = move _3;',
         'goto -> bb2;'],
        ['_6 = &mut _4;',
         "_5 = <core::slice::Iter<'_, u8> as Iterator>::next(move _6) -> [return: bb3, unwind unreachable];"],
        ['_7 = discriminant(_5);',
         'switchInt(move _7) -> [0: bb6, 1: bb5, otherwise: bb4];'],
        ['unreachable;'],
        ['_18 = no_retag copy ((_5 as Some).0: &u8);',
         '_8 = copy (*_18);',
         '_10 = copy _1;',
         '_9 = Shr(move _10, const 8_i32);',
         f'_12 = const {{{alloc}: &[{typ}]}};',
         f'_16 = <u{width} as From<u8>>::from(move _8) -> [return: bb7, unwind unreachable];'],
        ['_0 = copy _1;',
         'return;'],
        ['_15 = BitXor(move _1, move _16);',
         f'_14 = BitAnd(move _15, const 255_u{width});',
         '_13 = move _14 as usize (IntToInt);',
         '_17 = Lt(copy _13, const 256_usize);',
         'assert(move _17, "index out of bounds: the length is {} but the index is {}", const 256_usize, copy _13) -> [success: bb8, unwind unreachable];'],
        [f'_11 = copy (*_12){row}[_13];',
         '_1 = BitXor(move _9, move _11);',
         'goto -> bb2;'],
    ]


# name, register width, static identifier, number of rows, generator
POLYS = {
    "crc32_msb_byte": (32, "MSB_TABLES", 8, 0x04C11DB7),
    "crc32c_raw": (32, "CRC32C_TABLE", 1, 0x82F63B78),
    "crc64_xz_raw": (64, "CRC64_XZ_TABLE", 1, 0xC96C5795D7870F42),
}


def transition(text, name, g):
    width, static, rows, poly = POLYS[name]
    alloc, words = table_words(text, static, rows * 256 * (width // 8), width // 8)
    msb = rows == 8
    if g != (crc32_msb_byte(alloc) if msb else crc32c_raw(alloc, width)):
        raise ValueError(name)
    div = f"divide true 32 {poly} 8 (x * 2^24)" if msb else f"divide false {width} {poly} 8 x"
    shift, idx = ("(s*256 % 2^32)", "(s / 2^24 % 256)") if msb else ("(s/256)", "s")
    index = f"({idx} ^^^ b.toNat)" if msb else "((s ^^^ b.toNat) &&& 255)"
    impl = f"{shift} ^^^ readTable {name}Table {index}"
    bound = ("Nat.xor_lt_two_pow (n := 8) (Nat.mod_lt _ (by decide)) b.isLt" if msb else
             "by rw [mask_byte]; exact Nat.mod_lt _ (by decide)")
    normalize = "rw [Nat.mod_eq_of_lt lt]" if msb else "rw [mask_byte] at h ⊢"
    spec = f"{shift} ^^^ {name}Rem (({idx} ^^^ b.toNat) % 256)"
    return f"""
def {name}Table : List Nat := {words[:256]}
def {name}Rem (x : Nat) := {div}
set_option maxHeartbeats 4000000 in
set_option maxRecDepth 5000 in
theorem {name}Entries : {name}Table = (List.range 256).map {name}Rem := by decide +kernel
def {name}Impl (s : Nat) (b : Byte) := {impl}
def {name}Spec (s : Nat) (b : Byte) := {spec}
theorem {name}Step (s : Nat) (b : Byte) :
    {name}Impl s b = {name}Spec s b ∧ {index} < {name}Table.length := by
  have lt : {index} < 256 := {bound}
  have h := read_correct _ _ {name}Entries {index} lt
  refine ⟨?_, h.2⟩
  unfold {name}Impl {name}Spec
  {normalize}
  exact congrArg (fun x => {shift} ^^^ x) h.1
""" + ("" if msb else f"""
theorem {name} (s : Nat) (bs : List Byte) :
    loop {name}Impl s bs = bs.foldl {name}Spec s :=
  iterate_correct _ _ (fun s b => ({name}Step s b).1) s bs
""")


WIDE = {"crc32_ieee_raw": ("IEEE_TABLES", "false", "ieeeStep", "crc32IeeeByteStep"),
        "crc32_msb_raw": ("MSB_TABLES", "true", "posixStep", "crc32PosixByteStep")}


def wide(text, name, graph):
    static, f, link, step = WIDE[name]
    alloc, data = table_words(text, static, 8192, 4)
    crc_graph.verify(name, graph, alloc)
    rows = "".join(f"  | {i} => {data[i*256:(i+1)*256]}\n" for i in range(8))
    return f"""
def {name}Rows : Rows
{rows}  | _ => []

set_option maxRecDepth 8192 in
set_option maxHeartbeats 5000000 in
theorem {name}TableOK : valid {f} {name}Rows := by
  intro i hi
  have lanes : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 := by omega
  rcases lanes with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide +kernel

theorem {name} (s : W) (xs : List Byte) :
    grouped {f} {name}Rows xs s = xs.foldl {step} s ∧
    ∀ i, i < 8 → ∀ b : Byte, b.toNat < ({name}Rows i).length := by
  refine ⟨?_, fun i hi b => (table_ok {name}TableOK i hi b).2⟩
  rw [grouped_ok {name}TableOK, {link}]
"""


CALL = " -> [return: bb1, unwind unreachable];"
RAWS = {"Crc32Ieee": "crc32_ieee_raw", "Crc32Cksum": "crc32_msb_raw",
        "Crc32Bzip2": "crc32_msb_raw", "Crc64Xz": "crc64_xz_raw"}


def wrapper(sig, g, ctfe):
    hit = re.fullmatch(r"fn crc::<impl at engines/primitive-core/src/crc\.rs:[\d: ]+>::(\w+)\((.*)\) -> (\S+) \{", sig)
    if not hit:
        return
    op, params, result = hit.groups()
    typ = result if op == "new" else params.split(",")[0].split()[-1] if params else ""
    if typ not in RAWS:
        return
    n = typ + "_" + op + ("_ctfe" if ctfe else "")
    width = int(typ[3:5])
    word = f"u{width}"
    seed = "0_u32" if typ == "Crc32Cksum" else word + "::MAX"
    reg = f"((*_1).0: {word})"
    if op in ("new", "reset"):
        if op == "new":
            lhs = f"{typ}(const {seed})" if ctfe else f"const {typ}({seed})"
            expected = ("", typ, [[f"_0 = {lhs};", "return;"]])
        else:
            expected = (f"_1: &mut {typ}", "()", [[f"{reg} = const {seed};", "return;"]])
        raw = 0 if seed == "0_u32" else 2**width - 1
        empty = 4294967295 if typ == "Crc32Cksum" else 0
        contract = f": (~~~(BitVec.ofNat {width} {raw})).toNat = {empty} := by decide"
    elif op in ("finalize", "finalize_raw"):
        expected = (f"_1: {typ}", word,
                    [[f"_2 = copy (_1.0: {word});", "_0 = Not(move _2);", "return;"]])
        contract = f"(x : BitVec {width}) : (~~~x).toNat + x.toNat = 2^{width} - 1 := invert _ x"
    elif op == "finalize_posix" and typ == "Crc32Cksum":
        expected = ("_1: Crc32Cksum, _2: u64", word, finalize_posix())
        contract = """(s n : Nat) :
    lengthValue (digits n) = n ∧
    posix crc32_msb_byteImpl s n = finish ((digits n).foldl crc32_msb_byteSpec s) :=
  ⟨digits_value n, posix_correct _ _ (fun s b => (crc32_msb_byteStep s b).1) s n⟩"""
    elif op in ("update", "update_byte"):
        byte = op == "update_byte"
        callee = "crc32_msb_byte" if byte else RAWS[typ]
        args = "u8" if byte else "&[u8]"
        expected = (f"_1: &mut {typ}, _2: {args}", "()",
                    [[f"_4 = copy {reg};", f"_3 = {callee}(move _4, move _2){CALL}"],
                     [f"{reg} = move _3;", "return;"]])
        if byte:
            contract = """(s : Nat) (xs : List Byte) (b : Byte) :
    crc32_msb_byteImpl (xs.foldl crc32_msb_byteSpec s) b =
      (xs ++ [b]).foldl crc32_msb_byteSpec s := by
  rw [List.foldl_append, (crc32_msb_byteStep _ _).1]; rfl"""
        elif typ == "Crc64Xz":
            contract = """(s : Nat) (xs ys : List Byte) :
    loop crc64_xz_rawImpl (xs.foldl crc64_xz_rawSpec s) ys =
      (xs ++ ys).foldl crc64_xz_rawSpec s := by rw [List.foldl_append, crc64_xz_raw]"""
        else:
            _, f, _, step = WIDE[callee]
            contract = f"""(s : W) (xs ys : List Byte) :
    grouped {f} {callee}Rows ys (xs.foldl {step} s) =
      (xs ++ ys).foldl {step} s := by rw [List.foldl_append, ({callee} _ _).1]"""
    else:
        return
    if (params, result, g) != expected:
        raise ValueError(sig)
    return n, f"\ntheorem {n} {contract}\n"


def validate(arch, files, out):
    hits, defs, proofs = {}, [], []
    for path in files:
        if not path.name.startswith("rustbox_primitive_core-"):
            continue
        text = path.read_text()
        for pos, sig, body in bodies(text):
            if not sig.startswith(("fn crc", "fn build_reflected_u", "fn build_forward_u")):
                continue
            name = sig[3:].split("(")[0]
            graph = instructions(body)
            if name.startswith("build_"):
                word = name[-3:]
                result = "[u64; 256]" if word == "u64" else "[[u32; 256]; SLICES]"
                if sig != f"fn {name}(_1: {word}) -> {result} {{":
                    raise ValueError(sig)
                ctfe = text.endswith("// MIR FOR CTFE\n", 0, pos)
                crc_graph.verify_builder(name, graph, ctfe)
                if ctfe:
                    name += "_ctfe"
            elif name in WIDE:
                if sig != f"fn {name}(_1: u32, _2: &[u8]) -> u32 {{":
                    raise ValueError(sig)
                defs.append(wide(text, name, graph))
            elif name == "crc32_ieee":
                if sig != "fn crc32_ieee(_1: &[u8]) -> u32 {":
                    raise ValueError(sig)
                crc_graph.verify(name, graph)
                proofs.append("""
theorem crc32_ieee (xs : List Byte) :
    ~~~(grouped false crc32_ieee_rawRows xs 0xffffffff) =
      crc32Finalize (xs.foldl crc32IeeeByteStep (crc32Finalize 0)) := by
  rw [(crc32_ieee_raw _ _).1]
  rfl
""")
            elif name in POLYS:
                width = POLYS[name][0]
                args = "u8" if name == "crc32_msb_byte" else "&[u8]"
                if sig != f"fn {name}(_1: u{width}, _2: {args}) -> u{width} {{":
                    raise ValueError(sig)
                defs.append(transition(text, name, graph))
                if args == "u8":
                    name += "Step"
            else:
                match = wrapper(sig, graph, text.endswith("// MIR FOR CTFE\n", 0, pos))
                if not match:
                    continue
                name, lemma = match
                proofs.append(lemma)
            hits[path.name, text.count("\n", 0, pos)+1, sig] = ("numeric", name)
    # Compose the actual slicing-by-eight kernel with the exact range
    # passed to the bzip2 wrapper by raw_encode.
    proofs.append("""
theorem bzipConsumed (xs : List Byte) (i n : Nat) :
    ~~~(grouped true crc32_msb_rawRows ((xs.drop i).take n)
        ((xs.take i).foldl crc32PosixByteStep 0xffffffff)) =
      ~~~((xs.take (i+n)).foldl crc32PosixByteStep 0xffffffff) := by
  have h := List.take_append_drop i (xs.take (i+n))
  rw [List.take_take, Nat.min_eq_left (by omega),List.drop_take] at h
  rw [Crc32Bzip2_update, show xs.take i ++ (xs.drop i).take n = xs.take (i+n) by simpa using h]
""")
    names = [n for kind, n in hits.values()] + ["bzipConsumed"]
    lean = out / (arch + "-numeric.lean")
    # Use polynomial definitions only. No native solver in this check.
    core = (here.parents[1] / "proofs/Cksum.lean").read_text().split("theorem crc32Finalize_involutive")[0]
    core += "end RustboxCore.Cksum\n"
    lean.write_text(core + (here / "numeric.lean.in").read_text().removeprefix("import Std\n")
                    + (here / "crc_slice.lean.in").read_text() + "".join(defs + proofs)
                    + "".join(f"#print axioms {name}\n" for name in names) + "end Checked\n")
    if len(names) != 37 or len(set(names)) != len(names):
        raise ValueError(names)
    check_lean(lean, names)
    print(arch, len(hits), "CRC bodies with checked table indices")
    return hits
