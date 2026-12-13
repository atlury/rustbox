import Std

-- Small integer operands are strictly inside ±2^53. All three results fit
-- the signed 128-bit intermediate before choosing the result representation.
theorem within128 (a b : Int) (ha : a.natAbs < 2^53) (hb : b.natAbs < 2^53) :
    (a+b).natAbs < 2^127 ∧ (a-b).natAbs < 2^127 ∧ (a*b).natAbs < 2^127 := by
  rw [Int.natAbs_mul]
  have prod := Nat.mul_le_mul (Nat.le_of_lt ha) (Nat.le_of_lt hb)
  omega

def main (paths : List String) : IO Unit := do
  if paths.isEmpty then throw <| IO.userError "missing integer trace"
  let xs : Array Int := #[2^53-1,2^53,2^53+1,2^64-1,-(2^63)-1,2^100]
  for path in paths do
    let rows ← IO.FS.lines path
    unless rows.size == xs.size do throw <| IO.userError "missing row"
    for row in rows, x in xs do
      let some actual := (row.splitOn " ").mapM String.toInt?
        | throw <| IO.userError "expected exact decimal integers"
      unless actual == [x,x+2,x-3,x*4,Int.tmod x 7] do throw <| IO.userError s!"wrong results {row}"
    IO.println s!"{path} passed 24 exact integer results"
