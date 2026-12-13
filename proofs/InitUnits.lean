import Std

namespace InitUnits

-- The initial inline entry does not require a marker. Sort names by their
-- first eligible occurrence and take the last eligible command for each.
def candidates (code mask : Nat) : List (Nat × Nat) :=
  (List.range 4).filterMap fun pos =>
    let name := code / 3^pos % 3
    if name != 0 && (pos == 0 || mask.testBit (name - 1)) then some (name, pos)
    else none

def winner (entries : List (Nat × Nat)) (name : Nat) :=
  entries.reverse.find? fun item => item.1 == name

theorem laterWins (entries : List (Nat × Nat)) (name pos : Nat) :
    winner (entries ++ [(name, pos)]) name = some (name, pos) := by
  simp [winner]

theorem unrelated (entries : List (Nat × Nat)) (name other pos : Nat) (h : other ≠ name) :
    winner (entries ++ [(other, pos)]) name = winner entries name := by
  simp [winner, h]

def expected (code mask : Nat) :=
  let entries := candidates code mask
  let names := (entries.map Prod.fst).eraseDups
  String.join <| names.filterMap fun name => (winner entries name).map fun item =>
    (if name == 1 then "a" else "b") ++ toString item.2

end InitUnits

def main (files : List String) : IO Unit := do
  if files.isEmpty then throw <| IO.userError "missing unit trace"
  for file in files do
    let rows ← IO.FS.lines file
    unless rows.size == 324 do throw <| IO.userError s!"{file} incomplete unit trace"
    for i in [:rows.size] do
      unless rows[i]! == InitUnits.expected (i / 4) (i % 4) do
        throw <| IO.userError s!"{file} wrong units at case {i}"
    IO.println s!"{file} matched 324 unit selections"
