namespace RustboxCore.ScolsFilter

def scolsSizeSuffixShift (suffix : Nat) : Option Nat :=
  match suffix with
  | 75 => some 10  -- 'K'
  | 77 => some 20  -- 'M'
  | 71 => some 30  -- 'G'
  | 84 => some 40  -- 'T'
  | 80 => some 50  -- 'P'
  | 69 => some 60  -- 'E'
  | _  => none

def scolsScaleBinary (val shift : Nat) : Option Nat :=
  if shift > 60 then none
  else
    let prod := val * (2 ^ shift)
    if prod < 18446744073709551616 then some prod else none

def scolsCellTruthy (isEmpty isZeroNum isFalseLit : Bool) : Bool :=
  !isEmpty && !isZeroNum && !isFalseLit

theorem scols_shift_bounded (suffix s : Nat)
    (h : scolsSizeSuffixShift suffix = some s) :
    10 ≤ s ∧ s ≤ 60 := by
  unfold scolsSizeSuffixShift at h
  split at h <;> cases h <;> omega

theorem scols_scale_exact (val shift out : Nat)
    (h : scolsScaleBinary val shift = some out) :
    out = val * 2 ^ shift ∧ out < 2 ^ 64 := by
  unfold scolsScaleBinary at h
  split at h
  · cases h
  · dsimp only at h
    split at h
    · cases h
      have h64 : (18446744073709551616 : Nat) = 2 ^ 64 := by decide
      omega
    · cases h

theorem scols_demorgan_and (a b : Bool) :
    (!(a && b)) = (!a || !b) := by
  cases a <;> cases b <;> rfl

theorem scols_demorgan_or (a b : Bool) :
    (!(a || b)) = (!a && !b) := by
  cases a <;> cases b <;> rfl

theorem scols_cell_empty_falsy (z f : Bool) :
    scolsCellTruthy true z f = false := by
  simp [scolsCellTruthy]

end RustboxCore.ScolsFilter
