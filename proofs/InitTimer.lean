import Std

/- Timer deadlines are monotonic elapsed nanoseconds. A nonzero remaining
   interval needs at least one millisecond. The poll loop may wake again
   before extremely distant deadlines, but cannot fire them early. -/
namespace InitTimer

def limit : Nat := 18446744073709551615
def delay (deadline elapsed : Nat) : Nat :=
  min limit ((deadline - elapsed + 999999) / 1000000)

theorem due_iff (deadline elapsed : Nat) :
    delay deadline elapsed = 0 ↔ deadline ≤ elapsed := by
  unfold delay limit
  omega

theorem bounded (deadline elapsed : Nat) : delay deadline elapsed ≤ limit :=
  Nat.min_le_left _ _

theorem ceiling (deadline elapsed : Nat)
    (h : deadline - elapsed ≤ limit * 1000000) :
    deadline ≤ elapsed + delay deadline elapsed * 1000000 ∧
    delay deadline elapsed * 1000000 < deadline - elapsed + 1000000 := by
  unfold delay
  unfold limit at *
  omega

theorem monotone_elapsed (deadline a b : Nat) (h : a ≤ b) :
    delay deadline b ≤ delay deadline a := by
  unfold delay limit
  omega

end InitTimer

def main (files : List String) : IO Unit := do
  if files.isEmpty then throw (IO.userError "expected a timer trace")
  for file in files do
    let rows ← IO.FS.lines file
    unless rows.size == 100 do throw (IO.userError "incomplete timer observations")
    let mut seen : Std.HashSet (Nat × Nat) := {}
    for row in rows do
      let [some d, some e, some m] := (row.splitOn " ").map String.toNat?
        | throw (IO.userError "invalid timer trace")
      unless m == InitTimer.delay d e do throw (IO.userError s!"incorrect delay {row}")
      seen := seen.insert (d,e)
    unless seen.size == 100 do throw (IO.userError "repeated timer observations")
    IO.println s!"{file} passed 100 timer observations"
