import Std

namespace PartitionBounds

-- Closed sector intervals, with sector 0 reserved for the table.
def valid (capacity start count : Nat) :=
  start > 0 ∧ count > 0 ∧ start + count - 1 < capacity

theorem remaining (n start count : Nat) :
    valid n start count ↔ 0 < start ∧ 0 < count ∧ start < n ∧ count ≤ n - start := by
  unfold valid
  omega

theorem lastSector (n start count : Nat) (h : valid n start count) :
    start ≤ start + count - 1 ∧ start + count - 1 < n ∧
      start + count - 1 - start + 1 = count := by
  unfold valid at h
  omega

theorem noSharedSector (a b m n : Nat) (ha : 0 < m) (hb : 0 < n) :
    (¬ ∃ x : Nat, a ≤ x ∧ x < a + m ∧ b ≤ x ∧ x < b + n) ↔
    a + m ≤ b ∨ b + n ≤ a := by
  constructor
  · intro h
    apply Classical.byContradiction
    intro h'
    exact h ⟨max a b, by omega⟩
  · rintro h ⟨x, hx⟩
    omega

def expected (start count : Nat) : String :=
  if start > 0 ∧ count > 0 ∧ start + count ≤ 32 ∧ (start + count ≤ 4 ∨ 8 ≤ start) then
    s!"{start} {start + count - 1} {count}"
  else "reject"

end PartitionBounds

def main (paths : List String) : IO Unit := do
  if paths.isEmpty then throw <| IO.userError "missing partition trace"
  let mut lines := #[]
  for s in [0, 1, 3, 4, 7, 8, 31, 32, 4294967295] do
    for n in [0, 1, 3, 4, 24, 25, 4294967295] do
      lines := lines.push s!"{s} {n} {PartitionBounds.expected s n}"
  for path in paths do
    unless (← IO.FS.lines path) == lines do throw <| IO.userError s!"mismatch in {path}"
    IO.println s!"{path} matched {lines.size} observations"
