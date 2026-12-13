-- Launch and manual restart need every blocking predicate. An automatic retry needs every predicate.
import Std

namespace InitGate

inductive Gate where
  | ready | optionalMissing | blocked
  deriving DecidableEq
open Gate

structure Sample where
  blocking : Bool
  met : Bool

def observe (g : Gate) (c : Sample) : Gate :=
  if c.met then g else if c.blocking then blocked
  else if g = ready then optionalMissing else g

theorem criteria (xs : List Sample) (g : Gate) :
    (xs.foldl observe g ≠ blocked ↔ g ≠ blocked ∧
      ∀ c ∈ xs, c.blocking = true → c.met = true) ∧
    (xs.foldl observe g = ready ↔ g = ready ∧ ∀ c ∈ xs, c.met = true) := by
  induction xs generalizing g with
  | nil => simp
  | cons c xs ih =>
    rw [List.foldl_cons, (ih _).1, (ih _).2]
    rcases c with ⟨b,m⟩
    cases g <;> cases b <;> cases m <;> simp [observe]

theorem cached (fixed live : List Sample) :
    live.foldl observe (fixed.foldl observe ready) =
    (fixed ++ live).foldl observe ready := by simp

-- Polling tracks launch eligibility, even when neither sample has every
-- optional condition. A transition to blocked requires a missing prerequisite.
def lost (before after : List Sample) : Prop :=
  before.foldl observe ready ≠ blocked ∧ after.foldl observe ready = blocked

theorem lost_iff (before after : List Sample) :
    lost before after ↔
      (∀ c ∈ before, c.blocking = true → c.met = true) ∧
      (∃ c ∈ after, c.blocking = true ∧ c.met = false) := by
  unfold lost
  have drop : after.foldl observe ready = blocked ↔
      ¬ after.foldl observe ready ≠ blocked := by simp
  rw [drop]
  rw [(criteria before ready).1, (criteria after ready).1]
  simp

def expected : List UInt8 := (List.range 16).flatMap fun mandatory =>
  (List.range 16).map fun seen =>
    if seen == 15 then 3 else if mandatory &&& seen == mandatory then 1 else 0

end InitGate

def main (paths : List String) : IO Unit := do
  if paths.isEmpty then throw <| IO.userError "expected service gate observations"
  for path in paths do
    let observed ← IO.FS.readBinFile path
    unless observed.data.toList == InitGate.expected do
      throw <| IO.userError s!"gate mismatch in {path}"
    IO.println s!"{path} matched {observed.size} service condition sets"
