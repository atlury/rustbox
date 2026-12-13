import Std

namespace PartitionEdits

def flag (mask i : Nat) : Nat := if mask.testBit i then 128 else 0
def byte (id i : Nat) : Nat := id / 256 ^ i % 256

-- Only the four status offsets of used primary entries may change.
def activate (old : Nat → Nat) (used : Nat → Bool) (mask pos : Nat) :=
  let i := (pos - 446) / 16
  if i < 4 ∧ pos = 446 + 16 * i ∧ used i then flag mask i else old pos

theorem preserved (old used mask pos)
    (h : ∀ i : Nat, i < 4 → used i = true → pos ≠ 446 + 16 * i) :
    activate old used mask pos = old pos := by
  simp only [activate]
  split
  · rename_i a
    exact False.elim (h _ a.1 a.2.2 a.2.1)
  · rfl

theorem selected (old used mask i) (h : i < 4) (u : used i = true) :
    activate old used mask (446 + 16 * i) = flag mask i := by
  simp [activate, h, u]

theorem roundTrip (n : Nat) (h : n < 2^32) :
    byte n 0 + 256 * byte n 1 + 65536 * byte n 2 + 16777216 * byte n 3 = n := by
  simp [byte]
  omega

def row (kind : String) (f : Nat → Nat → Nat) (n : Nat) :=
  s!"{kind} {n} {f n 0} {f n 1} {f n 2} {f n 3}"

def expected := (List.range 16).map (row "active" flag) ++
  [1, 0xabcdef, 0x80000000, 0xffffffff].map (row "id" byte)

end PartitionEdits

def main (paths : List String) : IO Unit := do
  if paths.isEmpty then throw (IO.userError "expected raw partition observations")
  for path in paths do
    unless (← IO.FS.lines path).toList == PartitionEdits.expected do
      throw (IO.userError s!"{path} unexpected partition bytes")
    IO.println s!"{path} matched {PartitionEdits.expected.length} primary metadata updates"
