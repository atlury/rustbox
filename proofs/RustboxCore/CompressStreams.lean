import Std.Tactic.BVDecide

namespace RustboxCore.CompressStreams

def lz4PackToken (litLen matchBase : Nat) : Nat :=
  (min litLen 15) * 16 + min matchBase 15

def lz4VarintBytes (rem : Nat) : Nat :=
  if rem < 15 then 0 else (rem - 15) / 255 + 1

def gzipIsize (n : Nat) : Nat :=
  n % 4294967296

def zstdHuffmanKey (count : BitVec 32) (symbol : BitVec 8) : BitVec 64 :=
  ((~~~count).zeroExtend 64 <<< 8) ||| symbol.zeroExtend 64

theorem zstdHuffmanKey_order (a b : BitVec 32) (x y : BitVec 8) :
    zstdHuffmanKey a x < zstdHuffmanKey b y ↔ b < a ∨ (a = b ∧ x < y) := by
  unfold zstdHuffmanKey
  bv_decide

theorem zstdHuffmanKey_symbol (count : BitVec 32) (symbol : BitVec 8) :
    (zstdHuffmanKey count symbol).truncate 8 = symbol := by
  unfold zstdHuffmanKey
  bv_decide

def zstdWindowSize (desc : Nat) : Nat :=
  let d := desc % 256
  let exp := d / 8
  let mant := d % 8
  let winBase := 2 ^ (10 + exp)
  winBase + mant * (winBase / 8)

def xzPadLen (n : Nat) : Nat :=
  (4 - n % 4) % 4

theorem lz4_token_roundtrip (l m : Nat) :
    lz4PackToken l m < 256 ∧ lz4PackToken l m / 16 = min l 15 ∧ lz4PackToken l m % 16 = min m 15 := by
  unfold lz4PackToken
  omega

theorem lz4_varint_pos (rem : Nat) (h : 15 ≤ rem) :
    1 ≤ lz4VarintBytes rem ∧ rem - 15 < lz4VarintBytes rem * 255 := by
  unfold lz4VarintBytes
  have hnot : ¬ rem < 15 := by omega
  simp only [hnot, ↓reduceIte]
  have hmod := Nat.div_add_mod (rem - 15) 255
  have hlt : (rem - 15) % 255 < 255 := Nat.mod_lt _ (by omega)
  omega

theorem gzip_isize_idempotent (n : Nat) :
    gzipIsize n < 4294967296 ∧ gzipIsize (gzipIsize n) = gzipIsize n := by
  unfold gzipIsize
  refine ⟨Nat.mod_lt n (by omega), Nat.mod_eq_of_lt (Nat.mod_lt n (by omega))⟩

theorem zstd_window_bounds (desc : Nat) :
    1024 ≤ zstdWindowSize desc ∧ zstdWindowSize desc ≤ 15 * 2 ^ 38 := by
  unfold zstdWindowSize
  dsimp only
  have hd : desc % 256 < 256 := Nat.mod_lt desc (by omega)
  have hexp : desc % 256 / 8 ≤ 31 := by omega
  have hmant : desc % 256 % 8 ≤ 7 := by omega
  have hge : 1024 ≤ 2 ^ (10 + desc % 256 / 8) := by
    have hp := Nat.pow_le_pow_right (by omega : 1 ≤ 2) (by omega : 10 ≤ 10 + desc % 256 / 8)
    have hpow10 : (2 ^ 10 : Nat) = 1024 := by decide
    omega
  have hbase_le : 2 ^ (10 + desc % 256 / 8) ≤ 2 ^ 41 :=
    Nat.pow_le_pow_right (by omega) (by omega)
  have hdiv : 2 ^ (10 + desc % 256 / 8) / 8 ≤ 2 ^ 38 := by
    have hpow41 : (2 ^ 41 : Nat) = 8 * 2 ^ 38 := by decide
    omega
  have hmul : desc % 256 % 8 * (2 ^ (10 + desc % 256 / 8) / 8) ≤ 7 * (2 ^ 38) :=
    Nat.mul_le_mul hmant hdiv
  have hpow41 : (2 ^ 41 : Nat) = 8 * 2 ^ 38 := by decide
  omega

theorem xz_pad_aligned (n : Nat) :
    xzPadLen n < 4 ∧ (n + xzPadLen n) % 4 = 0 := by
  unfold xzPadLen
  refine ⟨Nat.mod_lt _ (by omega), ?_⟩
  omega

end RustboxCore.CompressStreams
