import Lean.Data.Json

namespace ScannerEquivalence

-- The test driver decodes the numeric initializers in the emitted C tables.
-- State zero is the dead state. Input symbols are all 256 byte values.
structure Machine where
  transitions : Array (Array Nat)
  labels : Array Nat
  starts : Array Nat
  deriving Lean.FromJson

def Machine.wellFormed (m : Machine) : Bool :=
  m.transitions.size == m.labels.size &&
    m.starts.all (· < m.labels.size) &&
    m.transitions.all (fun row => row.size == 256 && row.all (· < m.labels.size))

def Machine.step (m : Machine) (s : Nat) (b : Fin 256) : Nat :=
  (m.transitions[s]?.getD #[])[b.val]?.getD 0

def Machine.output (m : Machine) (s : Nat) : Nat := m.labels[s]?.getD 0

def Machine.run (m : Machine) (s : Nat) : List (Fin 256) → Nat
  | [] => m.output s
  | b :: bs => m.run (m.step s b) bs

structure PairRow where
  left : Nat
  right : Nat
  next : Array Nat
  deriving Lean.FromJson

structure Certificate where
  left : Machine
  right : Machine
  rows : Array PairRow
  roots : Array Nat
  deriving Lean.FromJson

-- For each related pair, its two labels agree, and every byte leads to
-- another listed pair. The producer supplies the row number for each edge.
def Certificate.valid (c : Certificate) : Prop :=
  ∀ i : Fin c.rows.size,
    let row := c.rows[i]
    c.left.output row.left = c.right.output row.right ∧
    ∀ b : Fin 256,
      let j := row.next[b.val]?.getD c.rows.size
      ∃ h : j < c.rows.size,
        c.left.step row.left b = c.rows[j].left ∧
        c.right.step row.right b = c.rows[j].right

instance (c : Certificate) : Decidable c.valid := by
  unfold Certificate.valid
  infer_instance

theorem allInputs (c : Certificate) (valid : c.valid)
    (w : List (Fin 256)) (i : Fin c.rows.size) :
    c.left.run c.rows[i].left w = c.right.run c.rows[i].right w := by
  induction w generalizing i with
  | nil => exact (valid i).1
  | cons b rest ih =>
    obtain ⟨h, left, right⟩ := (valid i).2 b
    simp only [Machine.run, left, right]
    exact ih ⟨_, h⟩

-- Demand a certified initial pair for every mode and beginning-of-line flag.
def Certificate.coversStarts (c : Certificate) : Bool := Id.run do
  if c.roots.isEmpty || c.roots.size != c.left.starts.size ||
      c.roots.size != c.right.starts.size then return false
  for h : i in [:c.roots.size] do
    let some row := c.rows[c.roots[i]]? | return false
    if c.left.starts[i]? != some row.left || c.right.starts[i]? != some row.right then
      return false
  return true

end ScannerEquivalence

def main (args : List String) : IO UInt32 := do
  let [path] := args | return 2
  let json ← IO.ofExcept (Lean.Json.parse (← IO.FS.readFile path))
  let c : ScannerEquivalence.Certificate ← IO.ofExcept (Lean.fromJson? json)
  if c.left.wellFormed && c.right.wellFormed && c.coversStarts && decide c.valid then
    IO.println s!"Checked {c.rows.size} state pairs over all 256 bytes."
    return 0
  IO.eprintln "Invalid scanner equivalence certificate."
  return 1
