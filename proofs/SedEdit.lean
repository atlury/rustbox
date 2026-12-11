namespace SedEdit

/-- File versions are sequences of successful edits by cooperating writers
holding the same directory lock. Saving the old version precedes publication. -/
structure Files (α : Type) where
  primary : List α
  backup : Option (List α)

def save (s : Files α) : Files α := { s with backup := some s.primary }
def publish (s : Files α) (edit : α) : Files α := { s with primary := s.primary ++ [edit] }

theorem backup_before_publish (s : Files α) (edit : α) :
    (publish (save s) edit).backup = some s.primary ∧
    (publish (save s) edit).primary = s.primary ++ [edit] := ⟨rfl, rfl⟩

theorem failure_after_backup (s : Files α) : (save s).primary = s.primary := rfl

theorem serialized (s : Files α) (edits : List α) :
    (edits.foldl publish s).primary = s.primary ++ edits := by
  induction edits generalizing s with
  | nil => simp
  | cons e es ih => simp [List.foldl, ih, publish]

end SedEdit
