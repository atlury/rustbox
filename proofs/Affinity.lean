import Std

namespace Affinity

theorem setBit (word bit i : Nat) :
    (word ||| 2^bit).testBit i = (word.testBit i || decide (bit = i)) := by
  simp [Nat.testBit_or, Nat.testBit_two_pow]

theorem index (cpu capacity : Nat) (h : cpu < 64 * capacity) :
    cpu/64 < capacity ∧ cpu%64 < 64 ∧ 64*(cpu/64)+cpu%64 = cpu := by omega

end Affinity

-- Check actual affinity after command replacement, measured with sched_getaffinity.
def main (paths : List String) : IO Unit := do
  if paths.isEmpty then throw <| IO.userError "missing trace"
  for path in paths do
    let lines := (← IO.FS.readFile path).trimAscii.toString.splitOn "\n"
    unless lines.length == 30 do throw <| IO.userError "incomplete trace"
    for (line,j) in lines.zipIdx do
      let some cpus := (line.splitOn " ").mapM String.toNat?
        | throw <| IO.userError "invalid CPU"
      let expected := (List.range 4).filter fun i => (j/2+1).testBit i
      unless cpus == expected do throw <| IO.userError s!"affinity mismatch at {j}"
    IO.println s!"{path} passed"
