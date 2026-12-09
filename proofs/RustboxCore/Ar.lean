namespace RustboxCore.Ar

def nextHeader (offset payload : Nat) : Nat :=
  offset + 60 + payload + payload % 2

def checkedAdd (limit a b : Nat) : Option Nat :=
  if a + b ≤ limit then some (a + b) else none

/-- Model the three machine-word additions in the archive writer. -/
def nextMemberOffset (limit offset payload : Nat) : Option Nat := do
  let start ← checkedAdd limit offset 60
  let stop ← checkedAdd limit start payload
  checkedAdd limit stop (payload % 2)

theorem checked_layout (limit offset payload : Nat) :
    nextMemberOffset limit offset payload =
      (if nextHeader offset payload ≤ limit then some (nextHeader offset payload) else none) := by
  by_cases h : offset + 60 + payload + payload % 2 ≤ limit
  · have h₁ : offset + 60 ≤ limit := by omega
    have h₂ : offset + 60 + payload ≤ limit := by omega
    simp [nextMemberOffset, checkedAdd, nextHeader, h, h₁, h₂]
  · by_cases h₁ : offset + 60 ≤ limit <;> by_cases h₂ : offset + 60 + payload ≤ limit <;>
      simp [nextMemberOffset, checkedAdd, nextHeader, h, h₁, h₂]

/-- Adding the index and name-table prefix preserves every member header offset. -/
theorem rebase_members (base offset : Nat) (sizes : List Nat) :
    sizes.foldl nextHeader (base + offset) = base + sizes.foldl nextHeader offset := by
  induction sizes generalizing offset with
  | nil => rfl
  | cons size rest ih =>
    simp only [List.foldl_cons]
    rw [show nextHeader (base + offset) size = base + nextHeader offset size by
      simp [nextHeader, Nat.add_assoc]]
    exact ih _

theorem aligned_minimal (offset payload : Nat) (aligned : offset % 2 = 0) :
    (nextHeader offset payload) % 2 = 0 ∧
    offset + 60 + payload ≤ nextHeader offset payload ∧
    nextHeader offset payload ≤ offset + 60 + payload + 1 := by
  unfold nextHeader
  omega

end RustboxCore.Ar
