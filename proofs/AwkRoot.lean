-- Abstract object identities survive pathname replacement while a descriptor
-- is owned. The Linux premises are successful beneath-root resolution, fstat
-- on that descriptor, and reopening the same descriptor before it is dropped.
namespace AwkRoot

inductive Stage (α : Type) where
  | lookup
  | pinned (id : α)
  | regular (id : α)
  | reading (id : α)

inductive Step {α : Type} (inside regular : α → Prop) :
    (α × Stage α) → (α × Stage α) → Prop where
  | rename : Step inside regular (old, stage) (newName, stage)
  | pin (h : inside name) : Step inside regular (name, .lookup) (name, .pinned name)
  | inspect {id : α} (h : regular id) : Step inside regular (name, .pinned id) (name, .regular id)
  | reopen {id : α} : Step inside regular (name, .regular id) (name, .reading id)

def Valid {α : Type} (inside regular : α → Prop) : Stage α → Prop
  | .lookup => True
  | .pinned id => inside id
  | .regular id | .reading id => inside id ∧ regular id

theorem preserve {α : Type} {inside regular : α → Prop} {a b : α × Stage α}
    (step : Step inside regular a b) (ok : Valid inside regular a.2) :
    Valid inside regular b.2 := by
  cases step with
  | rename => exact ok
  | pin h => exact h
  | inspect h => exact ⟨ok, h⟩
  | reopen => exact ok

theorem reader_is_confined {α : Type} {inside regular : α → Prop} {start name id : α}
    (steps : Relation.TransGen (Step inside regular)
      (start, .lookup) (name, .reading id)) : inside id ∧ regular id := by
  have generalizeRun : ∀ {a b : α × Stage α},
      Relation.TransGen (Step inside regular) a b →
      Valid inside regular a.2 → Valid inside regular b.2 := by
    intro a b path valid
    induction path with
    | single step => exact preserve step valid
    | tail _ step ih => exact preserve step ih
  exact generalizeRun steps True.intro

end AwkRoot
