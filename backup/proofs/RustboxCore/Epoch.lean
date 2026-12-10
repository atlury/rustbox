namespace RustboxCore.Epoch

/-- Whole seconds have magnitude only. The fractional part supplies its first
    nine digits (right-padded with zeros) and whether more nonzero digits follow. -/
def normalize (negative : Bool) (whole ns : Nat) (remainder : Bool) : Int × Int :=
  if negative then
    if ns = 0 ∧ remainder = false then (-(whole : Int), 0)
    else (-(whole : Int) - 1, 1000000000 - (ns : Int) - (if remainder then 1 else 0))
  else ((whole : Int), (ns : Int))

theorem normalize_exact (negative : Bool) (whole ns : Nat) (remainder : Bool)
    (h : ns < 1000000000) :
    let result := normalize negative whole ns remainder
    0 ≤ result.2 ∧ result.2 < 1000000000 ∧
      result.1 * 1000000000 + result.2 =
        (if negative then -((whole : Int) * 1000000000 + ns) - (if remainder then 1 else 0)
         else (whole : Int) * 1000000000 + ns) := by
  cases negative <;> cases remainder <;> by_cases hz : ns = 0 <;>
    simp [normalize, hz] <;> omega

end RustboxCore.Epoch
