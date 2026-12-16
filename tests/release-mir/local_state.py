"""Small release state transitions, with independent postconditions."""
import json
from abi import capture, graph
from values import bodies, check_lean, declarations

budget = '_2 = no_retag copy (_1.0: &mut usize); (*_2) = const @n@_usize; _0 = const "@msg@"; return;'
length = '_3 = copy ((*_2).@i@: u32); _0 = move _3 as usize (IntToInt); return;'
patterns = {
    "rustbox_pkgconf": [
        ("expand::{closure#0}::{closure#0}(", "expandBudget", budget),
        ("parse::{closure#4}(", "parseBudget", budget)],
    "rustbox_sys": [("metadata::<impl", "graphBudget", budget)],
    "rustbox_bison": [("emit::{closure#7}(", "reductionCode",
        "_4 = copy _2 as i64 (IntToInt); _3 = Neg(move _4); _0 = Sub(move _3, const @n@_i64); return;")],
    "rustbox_archive": [("fn ident(_1: &stat)", "inodePair",
        "_2 = copy ((*_1).@i@: u64); _3 = copy ((*_1).@j@: u64); _0 = (move _2, move _3); return;")],
    "zrip_core": [("::seek(_1: &mut BitReader", "bitCursor",
        "((*_1).@i@: usize) = Div(copy _2, const @d@_usize); _3 = Rem(copy _2, const @m@_usize); "
        "((*_1).@j@: u8) = move _3 as u8 (IntToInt); return;")],
    "zrip_encode": [
        ("encode_compressed_block_impl::{closure#0}(", "blockLength", length),
        ("encode_compressed_block_raw_impl::{closure#0}(", "rawLength", length),
        ("::content_checksum(_1: Options,", "checksumFlag",
         "(_1.@i@: bool) = Not(copy _2); _0 = move _1; return;"),
        ("::default() -> SeqFreqs", "emptyHistogram",
         "_1 = [const @n@_u32; @size@]; _0 = SeqFreqs { ll: copy _1, ml: copy _1, of: copy _1, extra_bits: const @bits@_u64 }; return;"),
        ("::default() -> block_encoder::FseEncodeTable", "emptyFse",
         "_1 = [const SymbolTT {{ delta_nb_bits: @nb@_u32, delta_find_state: @find@_i32 }}; @symbols@]; "
         "_2 = [const @state@_u16; @states@]; _0 = block_encoder::FseEncodeTable { symbol_tt: move _1, state_table: move _2, "
         "table_size: const @size@_u32, table_log: const @log@_u8, present: const @present@_u64 }; return;")],
    "compcol": [
        ("::reset(_1: &mut LenPriceCache)", "invalidatePrices",
         " ".join(f"((*_1).@{k}@: [bool; 16]) = [const false; 16];" for k in "ab")+" "+
         " ".join(f"((*_1).@{k}@: bool) = const false;" for k in "cde")+" return;"),
        ("::thin_skips(_1: BinTree,", "thinSkips",
         "(_1.@i@: core::option::Option<u64>) = copy _2; _0 = move _1; return;")],
    "rustbox_sedes": [
        ("::next::{closure#0}(", "suffixPosition",
         "_4 = no_retag copy (_1.0: &usize); _3 = copy (*_4); _0 = Add(copy _2, move _3); return;"),
        ("bt_loops::{closure#0}(", "emptyLoop",
         "_3 = [const @byte@_u8; 3]; _4 = [const @word@_u64; 4]; _0 = BtLoop { kind: const @kind@_u8, b: copy _3, set: copy _4, "
         "rkind: const @rev@_u8, rb: copy _3, rset: copy _4, head: const false, nk: const @nk@_u8, nb: const @nb@_u8 }; return;")],
    "rustbox_primitives": [("::new() -> LineCounter", "initialLine",
        "_1 = [const @pad@_u8; 20]; _1[17 of 18] = const @digit@_u8; _1[18 of 19] = const @tab@_u8; _1[19 of 20] = const @end@_u8; "
        "_0 = LineCounter { buf: move _1, print_start: const @start@_usize, digit_start: const @lo@_usize, digit_end: const @hi@_usize }; return;")],
}


def claim(name, p, tables, arch):
    def names(crate, ty):
        table, = [v for k, v in tables.items() if k.split("-")[0] == crate]
        (fields,), = table[ty]
        return fields.split()[1:]

    def field(crate, ty, key="i"):
        return names(crate, ty)[int(p[key])]

    def require(a, b):
        if a != b:
            raise ValueError((name, a, b))

    if name.endswith("Budget"):
        reason = "package graph byte" if name == "graphBudget" else "metadata expansion"
        return f'({p["n"]}, "{p["msg"]}") = (0, "{reason} limit exceeded") := by decide'
    if name == "reductionCode":
        return """∀ r : Int, 0 ≤ r → r < 2^32 →
  let code := -r - %(n)s;
  -(2^63) ≤ code ∧ code < 0 ∧ -(code+1) = r := by intros; omega""" % p
    if name == "suffixPosition":
        return """∀ fromPos n i : Nat, i < n - fromPos → n < 2^64 →
  let pos := (i + fromPos) % 2^64
  fromPos ≤ pos ∧ pos < n ∧ pos - fromPos = i := by
    intro x n i h hlim
    dsimp
    rw [Nat.mod_eq_of_lt (show i + x < 2^64 by omega)]
    omega"""
    if name == "bitCursor":
        require([field("zrip_core", "bitstream::reader::BitReader", k) for k in "ij"], ["pos", "bit_pos"])
        if not int(p["d"]) or not int(p["m"]):
            raise ValueError(p)
        return """∀ bit : Nat, bit < 2^64 →
  let pos := bit / %(d)s
  let offset := bit %% %(m)s %% 256
  offset < 8 ∧ pos * 8 + offset = bit := by intros; omega""" % p
    if name.endswith("Length"):
        require(field("zrip_core", "sequence::Sequence"), "match_length")
        return "∀ n : Nat, n < 2^32 → n % 2^64 = n := by intros; exact Nat.mod_eq_of_lt (by omega)"
    if name == "inodePair":
        pair = [field("libc", arch+"::stat", k) for k in "ij"]
        return f"""∀ f g : String → Nat,
  (f "{pair[0]}", f "{pair[1]}") = (g "st_dev", g "st_ino") ↔
    f "st_dev" = g "st_dev" ∧ f "st_ino" = g "st_ino" := by intros; simp"""
    if name == "checksumFlag":
        require(field("zrip_encode", "strategy::Options"), "no_content_checksum")
        return "∀ b : Bool, (!(!b)) = b := by decide"
    if name == "thinSkips":
        field_name = field("compcol", "lzma::match_finder::BinTree")
        return f"""∀ (prior : String → Option Nat) (v : Option Nat) (k : String),
  (if "{field_name}" = k then v else prior k) = (if k = "skip_keep" then v else prior k) := by
    intros; simp [eq_comm]"""
    if name == "invalidatePrices":
        ty = "lzma::engine::LenPriceCache"
        fields = names("compcol", ty)
        cleared = [field("compcol", ty, k) for k in "abcde"]
        require(set(cleared[:2]), {"match_valid", "rep_valid"})
        return f"""∀ k ∈ ({json.dumps(fields)} : List String),
  {json.dumps(cleared)}.contains k = k.endsWith "_valid" := by decide +kernel"""
    if name == "emptyHistogram":
        return """let counts := List.replicate %(size)s %(n)s
  counts.length = 256 ∧ counts.sum + %(bits)s = 0 := by decide +kernel""" % p
    if name == "emptyFse":
        return """(%(symbols)s, %(states)s, %(nb)s, %(find)s, %(state)s, %(size)s, %(log)s, %(present)s) =
  (64, 512, 0, 0, 0, 0, 0, 0) := by rfl""" % p
    if name == "emptyLoop":
        return "%(byte)s + %(word)s + %(kind)s + %(rev)s + %(nk)s + %(nb)s = 0 := by decide" % p
    if name == "initialLine":
        return """let buf := (((List.replicate 20 %(pad)s).set 17 %(digit)s).set 18 %(tab)s).set 19 %(end)s
  (buf, buf.drop %(start)s, %(lo)s, %(hi)s) =
  (List.replicate 17 32 ++ [48,9,0], [32,32,32,32,32,48,9,0], 17, 17) := by decide +kernel""" % p
    raise ValueError(name)


def selected(sig, key, name):
    if name == "graphBudget" and "::read::{closure#0}(" not in sig:
        return False
    if key not in sig:
        return False
    suffix = {
        "reductionCode": ", _2: u32) -> i64 {",
        "bitCursor": ", _2: usize) -> () {",
        "suffixPosition": ", _2: usize) -> usize {",
        "blockLength": ", _2: &Sequence) -> usize {",
        "rawLength": ", _2: &Sequence) -> usize {",
        "checksumFlag": ", _2: bool) -> Options {",
        "thinSkips": ", _2: core::option::Option<u64>) -> BinTree {",
        "inodePair": " -> (u64, u64) {",
    }.get(name, "}) -> &str {" if name.endswith("Budget") else " {")
    if not sig.endswith(suffix):
        raise ValueError(sig)
    return True


def validate(arch, files, out):
    tables = declarations(out/(arch+".types"))
    hits, proofs = {}, []
    lean = "import Std\nnamespace Checked\n"
    for path in files:
        crate = path.name.split("-")[0]
        if crate not in patterns:
            continue
        text = path.read_text()
        for pos, sig, body in bodies(text):
            for key, name, pattern in patterns[crate]:
                if not selected(sig, key, name):
                    continue
                p = capture(pattern, graph(body))
                if p is None:
                    raise ValueError(sig)
                lean += f"theorem {name} : {claim(name, p, tables, arch)}\n#print axioms {name}\n"
                hits[path.name, text.count("\n", 0, pos)+1, sig] = "local_state", name
                proofs.append(name)
    if len(set(proofs)) != sum(map(len, patterns.values())) or len(hits) != len(proofs):
        raise ValueError(proofs)
    dest = out/(arch+"-local-state.lean")
    dest.write_text(lean+"end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "local state checks")
    return hits
