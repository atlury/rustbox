import Std

-- Half-open interval of the only bytes a successful erase may zero.
def after (before : Nat → UInt8) (lo hi i : Nat) : UInt8 :=
  if lo ≤ i ∧ i < hi then 0 else before i

theorem preserve (before : Nat → UInt8) (lo hi i size : Nat)
    (fits : hi ≤ size) (outside : i < lo ∨ hi ≤ i ∨ size ≤ i) :
    after before lo hi i = before i := by
  unfold after
  split <;> first | rfl | omega

theorem erased (before : Nat → UInt8) (lo hi i : Nat)
    (inside : lo ≤ i ∧ i < hi) : after before lo hi i = 0 := by
  simp [after, inside]

-- Compare measured intervals, independently of reported offsets.
def main (paths : List String) : IO Unit := do
  if paths.isEmpty then throw <| IO.userError "missing trace"
  for path in paths do
    let mut kinds := #[]
    for line in (← IO.FS.readFile path).trimAscii.toString.splitOn "\n" do
      let kind :: nums := line.splitOn " " | throw <| IO.userError "empty trace"
      let some [size,lo,hi] := nums.mapM String.toNat? | throw <| IO.userError "bad row"
      let valid := if kind == "swap" then hi == 4096 && lo + 10 == hi
                   else lo == 1080 && hi == 1082
      unless valid && hi ≤ size do throw <| IO.userError s!"bad interval {line}"
      kinds := kinds.push kind
    unless kinds == #["ext2","ext2","ext3","ext3","ext4","ext4","swap","swap"] do
      throw <| IO.userError "missing fixture"
    IO.println s!"{path} passed"
