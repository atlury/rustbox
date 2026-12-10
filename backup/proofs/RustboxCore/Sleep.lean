namespace RustboxCore.Sleep

def suffixMultiplier : Option UInt8 → Option Nat
  | none => some 1
  | some 115 => some 1      -- 's'
  | some 109 => some 60     -- 'm'
  | some 104 => some 3600   -- 'h'
  | some 100 => some 86400  -- 'd'
  | some _ => none

theorem suffixMultiplier_pos (s : Option UInt8) (m : Nat) :
    suffixMultiplier s = some m → m > 0 := by
  cases s with
  | none => intro h; cases h; decide
  | some b =>
    unfold suffixMultiplier
    split <;> intro h <;> cases h <;> decide

end RustboxCore.Sleep
