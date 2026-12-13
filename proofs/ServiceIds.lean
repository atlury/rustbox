import Std

namespace ServiceIds

-- Automatic allocation of a new user and matching new group.
def first (used : Nat → Bool) (start : Nat) : Nat → Option Nat
  | 0 => none
  | fuel + 1 => if used start then first used (start + 1) fuel else some start

theorem smallest (used : Nat → Bool) (start fuel n : Nat)
    (h : first used start fuel = some n) :
    start ≤ n ∧ n < start + fuel ∧ used n = false ∧
    ∀ k, start ≤ k → k < n → used k = true := by
  induction fuel generalizing start with
  | zero => simp [first] at h
  | succ fuel ih =>
    rw [first] at h
    split at h
    · rename_i taken
      obtain ⟨lo, hi, free, prior⟩ := ih (start + 1) h
      refine ⟨by omega, by omega, free, ?_⟩
      intro k hk lt
      by_cases e : start = k
      · exact e ▸ taken
      · exact prior k (by omega) lt
    · rename_i free
      simp at h
      subst n
      exact ⟨by omega, by omega, by simpa using free, by intros; omega⟩

theorem exhausted (used : Nat → Bool) (start fuel : Nat) :
    first used start fuel = none ↔ ∀ k, start ≤ k → k < start + fuel → used k = true := by
  induction fuel generalizing start with
  | zero => simp [first]; omega
  | succ fuel ih =>
    rw [first]
    split
    · rename_i taken
      rw [ih]
      constructor
      · intro h k lo hi
        by_cases e : start = k
        · exact e ▸ taken
        · exact h k (by omega) (by omega)
      · exact fun h k lo hi => h k (by omega) (by omega)
    · rename_i free
      exact iff_of_false (by simp) (fun h => free (h start (by omega) (by omega)))

def expected : List String :=
  (List.range 256).map fun mask =>
    let used := fun n => mask.testBit (n - 100)
    s!"{mask} {(first used 100 900).getD 0}"

end ServiceIds

def main (paths : List String) : IO Unit := do
  if paths.isEmpty then throw (IO.userError "expected allocation traces")
  for path in paths do
    let rows := (← IO.FS.lines path).toList
    unless rows == ServiceIds.expected do
      throw (IO.userError s!"{path} unexpected allocation history")
    IO.println s!"{path} matched {rows.length} allocations"
