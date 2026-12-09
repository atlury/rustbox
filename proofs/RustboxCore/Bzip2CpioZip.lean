import Std.Tactic.BVDecide

namespace RustboxCore.Bzip2CpioZip

def cpioPad4 (n : Nat) : Nat :=
  (4 - (n % 4)) % 4

def bzip2ClampLevel (level : Nat) : Nat :=
  if level < 1 then 1 else if level > 9 then 9 else level

def bzip2BlockLimit (level : Nat) : Nat :=
  bzip2ClampLevel level * 100000

def runFits (limit written count : Nat) : Bool := decide (count ≤ limit - written)

/-- Checking the remaining space before a literal or repeat is exact, including
    a zero-length repeat at the limit. The output length starts at zero. -/
theorem runFits_iff (limit written count : Nat) (h : written ≤ limit) :
    runFits limit written count = true ↔ written + count ≤ limit := by
  simp [runFits]
  omega

/-- Bits already consumed above the requested field do not affect its value. -/
theorem readBits_ignores_consumed (buf remaining width : Nat) :
    buf % 2 ^ (remaining + width) / 2 ^ remaining = buf / 2 ^ remaining % 2 ^ width := by
  rw [Nat.pow_add, Nat.mod_mul_right_div_self]

/-- The inverse BWT link and its emitted byte fit together for every valid block row. -/
theorem bwt_entry_roundtrip (row : BitVec 32) (byte : BitVec 8) (h : row < 900000#32) :
    let entry := (row <<< 8) ||| byte.zeroExtend 32
    entry >>> 8 = row ∧ entry.setWidth 8 = byte := by
  bv_decide

theorem bzip2_clamp_bounds (level : Nat) :
    1 ≤ bzip2ClampLevel level ∧ bzip2ClampLevel level ≤ 9 := by
  unfold bzip2ClampLevel
  by_cases h1 : level < 1
  · simp [h1]
  · by_cases h9 : level > 9
    · simp [h1, h9]
    · simp [h1, h9]; omega

theorem bzip2_block_limit_bounds (level : Nat) :
    100000 ≤ bzip2BlockLimit level ∧ bzip2BlockLimit level ≤ 900000 := by
  unfold bzip2BlockLimit
  have hb := bzip2_clamp_bounds level
  omega

theorem bzip2_clamp_mono (l1 l2 : Nat) (h : l1 ≤ l2) :
    bzip2ClampLevel l1 ≤ bzip2ClampLevel l2 := by
  unfold bzip2ClampLevel
  by_cases h1a : l1 < 1 <;> by_cases h9a : l1 > 9 <;>
    by_cases h1b : l2 < 1 <;> by_cases h9b : l2 > 9 <;>
    simp [h1a, h9a, h1b, h9b] <;> omega

theorem bzip2_block_limit_mono (l1 l2 : Nat) (h : l1 ≤ l2) :
    bzip2BlockLimit l1 ≤ bzip2BlockLimit l2 := by
  unfold bzip2BlockLimit
  have hm := bzip2_clamp_mono l1 l2 h
  exact Nat.mul_le_mul_right 100000 hm

def dosPackTime (hr mn s2 : Nat) : Nat :=
  hr * 2048 + mn * 32 + s2

def dosPackDate (yr mo dy : Nat) : Nat :=
  yr * 512 + mo * 32 + dy

theorem cpio_pad4_lt4 (n : Nat) : cpioPad4 n < 4 := by
  unfold cpioPad4
  exact Nat.mod_lt _ (by omega)

theorem cpio_pad4_aligned (n : Nat) : (n + cpioPad4 n) % 4 = 0 := by
  unfold cpioPad4
  have h : n % 4 = 0 ∨ n % 4 = 1 ∨ n % 4 = 2 ∨ n % 4 = 3 := by omega
  rcases h with h0 | h1 | h2 | h3 <;> omega

theorem cpio_pad4_zero_when_aligned (n : Nat) (h : n % 4 = 0) :
    cpioPad4 n = 0 := by
  unfold cpioPad4
  omega

theorem dos_pack_time_extract (hr mn s2 : Nat)
    (_hhr : hr < 24) (hmn : mn < 60) (hs2 : s2 < 32) :
    dosPackTime hr mn s2 / 2048 = hr ∧
    (dosPackTime hr mn s2 / 32) % 64 = mn ∧
    dosPackTime hr mn s2 % 32 = s2 := by
  unfold dosPackTime
  omega

theorem dos_pack_date_extract (yr mo dy : Nat)
    (_hyr : yr < 128) (hmo : mo < 16) (hdy : dy < 32) :
    dosPackDate yr mo dy / 512 = yr ∧
    (dosPackDate yr mo dy / 32) % 16 = mo ∧
    dosPackDate yr mo dy % 32 = dy := by
  unfold dosPackDate
  omega

end RustboxCore.Bzip2CpioZip
