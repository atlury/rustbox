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

/-- A thin member's header declares its external object's size. Its bytes
and padding do not participate in the layout of the containing archive. -/
theorem thin_member_layout (limit offset declared : Nat) (external : Bool) :
    nextMemberOffset limit offset (if external then 0 else declared) =
      if external then checkedAdd limit offset 60
      else if nextHeader offset declared ≤ limit then some (nextHeader offset declared)
      else none := by
  cases external with
  | false => exact checked_layout limit offset declared
  | true =>
    by_cases h : offset + 60 ≤ limit <;> simp [checked_layout, nextHeader, checkedAdd, h]

/-- The thin writer stores every external header directly after its predecessor. -/
theorem external_headers (base : Nat) (sizes : List Nat) :
    sizes.foldl (fun p _ => nextHeader p 0) base = base + 60 * sizes.length := by
  induction sizes generalizing base with
  | nil => simp
  | cons _ rest ih =>
    rw [List.foldl_cons, ih]
    simp only [List.length_cons, Nat.mul_succ, nextHeader]
    omega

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

/-- Rotating the appended batch ahead of the suffix preserves both orders. -/
theorem place_batch {α : Type} (tail batch : List α) :
    (tail ++ batch).rotateLeft tail.length = batch ++ tail := by
  cases tail with
  | nil => simp
  | cons x xs =>
    cases batch with
    | nil => simp [List.rotateLeft]
    | cons y ys =>
      have room : (x :: xs).length < ((x :: xs) ++ y :: ys).length := by simp
      have two : ¬ ((x :: xs) ++ y :: ys).length ≤ 1 := by simp
      simp only [List.rotateLeft, ite_eq_right two, Nat.mod_eq_of_lt room]
      simp

theorem aligned_minimal (offset payload : Nat) (aligned : offset % 2 = 0) :
    (nextHeader offset payload) % 2 = 0 ∧
    offset + 60 + payload ≤ nextHeader offset payload ∧
    nextHeader offset payload ≤ offset + 60 + payload + 1 := by
  unfold nextHeader
  omega

end RustboxCore.Ar
