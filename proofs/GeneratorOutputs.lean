-- Natural ranks preserve the sorted order of the distinct (device, inode)
-- pairs involved in a run. An edge connects a held lock to a later request.
theorem increasingLockChain {edge : Nat → Nat → Prop}
    (ordered : ∀ {a b}, edge a b → a < b) {a b}
    (chain : Relation.TransGen edge a b) : a < b := by
  induction chain with
  | single h => exact ordered h
  | tail _ h ih => exact Nat.lt_trans ih (ordered h)

theorem noLockCycle {edge : Nat → Nat → Prop}
    (ordered : ∀ {a b}, edge a b → a < b) (a : Nat) :
    ¬ Relation.TransGen edge a a := by
  intro chain
  exact Nat.lt_irrefl a (increasingLockChain ordered chain)
