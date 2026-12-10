namespace RustboxCore.LzwRegexBounds

def lzwMaxCode (bits : Nat) : Nat :=
  let b := if bits < 9 then 9 else if bits > 16 then 16 else bits
  (2 ^ b) - 1

def lzwStepBits (curBits nextCode maxBits : Nat) : Nat :=
  let maxB := if maxBits < 9 then 9 else if maxBits > 16 then 16 else maxBits
  let cur := if curBits < 9 then 9 else if curBits > maxB then maxB else curBits
  let limit := (2 ^ cur) - 1
  if nextCode > limit && cur < maxB then cur + 1 else cur

def breIntervalValid (minRep : Nat) (maxRep : Option Nat) : Bool :=
  match maxRep with
  | none => decide (minRep ≤ 255)
  | some m => decide (minRep ≤ m ∧ m ≤ 255)

private theorem pow2_monotone_aux {a b : Nat} (h : a ≤ b) : 2 ^ a ≤ 2 ^ b :=
  Nat.pow_le_pow_right (by omega) h

theorem lzw_max_code_range (bits : Nat) :
    511 ≤ lzwMaxCode bits ∧ lzwMaxCode bits ≤ 65535 := by
  unfold lzwMaxCode
  dsimp only
  split
  · have : 2 ^ 9 = 512 := by decide
    omega
  · split
    · have : 2 ^ 16 = 65536 := by decide
      omega
    · have hge : 2 ^ 9 ≤ 2 ^ bits := pow2_monotone_aux (by omega)
      have hle : 2 ^ bits ≤ 2 ^ 16 := pow2_monotone_aux (by omega)
      have h9 : 2 ^ 9 = 512 := by decide
      have h16 : 2 ^ 16 = 65536 := by decide
      omega

theorem lzw_step_bits_monotone_bounded (cur nextCode maxBits : Nat)
    (hmaxlo : 9 ≤ maxBits) (hmaxhi : maxBits ≤ 16)
    (hcurlo : 9 ≤ cur) (hcurhi : cur ≤ maxBits) :
    cur ≤ lzwStepBits cur nextCode maxBits ∧ lzwStepBits cur nextCode maxBits ≤ maxBits := by
  unfold lzwStepBits
  dsimp only
  have hm1 : ¬(maxBits < 9) := by omega
  have hm2 : ¬(maxBits > 16) := by omega
  have hc1 : ¬(cur < 9) := by omega
  simp only [hm1, hm2, hc1, ↓reduceIte]
  have hc2 : ¬(cur > maxBits) := by omega
  simp only [hc2, ↓reduceIte]
  split
  · rename_i hstep
    have hlt : cur < maxBits := by
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hstep
      exact hstep.2
    omega
  · omega

theorem bre_interval_valid_bound (lo hi : Nat)
    (h : breIntervalValid lo (some hi) = true) :
    lo ≤ hi ∧ hi ≤ 255 := by
  unfold breIntervalValid at h
  simp only [decide_eq_true_eq] at h
  exact h

end RustboxCore.LzwRegexBounds
