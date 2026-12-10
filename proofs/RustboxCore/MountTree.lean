import Init.Data.List.Lemmas

namespace RustboxCore.MountTree

abbrev Item := Nat × Nat -- row, visible depth
abbrev Frame := List Nat × Nat -- siblings, shared visible depth

def items (frame : Frame) : List Item := frame.1.map (fun row => (row, frame.2))

def next : List Frame → Option (Item × List Frame)
  | [] => none
  | ([], _) :: rest => next rest
  | (row :: siblings, depth) :: rest =>
    some ((row, depth), if siblings.isEmpty then rest else (siblings, depth) :: rest)

theorem next_flatten (frames : List Frame) :
    frames.flatMap items = match next frames with
      | none => []
      | some (item, rest) => item :: rest.flatMap items := by
  induction frames with
  | nil => rfl
  | cons frame rest ih =>
    obtain ⟨rows, depth⟩ := frame
    cases rows with
    | nil => simpa [items, next] using ih
    | cons row siblings => cases siblings <;> simp [items, next]

/-- Reference preorder prepends children to the remaining individual rows. -/
def preorder (advance : σ → Item → σ × Frame) : Nat → σ → List Item → σ
  | 0, state, _ => state
  | _ + 1, state, [] => state
  | n + 1, state, item :: rest =>
    let (updated, children) := advance state item
    preorder advance n updated (items children ++ rest)

/-- The iterative traversal keeps one frame per suspended sibling range. -/
def walk (advance : σ → Item → σ × Frame) : Nat → σ → List Frame → σ
  | 0, state, _ => state
  | n + 1, state, frames =>
    match next frames with
    | none => state
    | some (item, rest) =>
      let (updated, children) := advance state item
      walk advance n updated (children :: rest)

/-- Every finite prefix has the same state, including its visited rows and output,
    for any child selection and visible-depth update performed by the caller. -/
theorem walk_preorder (advance : σ → Item → σ × Frame) (fuel : Nat) (state : σ) (frames : List Frame) :
    walk advance fuel state frames = preorder advance fuel state (frames.flatMap items) := by
  induction fuel generalizing state frames with
  | zero => rfl
  | succ n ih =>
    have flat := next_flatten frames
    cases h : next frames with
    | none =>
      rw [h] at flat
      rw [walk, h, flat]
      rfl
    | some pair =>
      obtain ⟨item, rest⟩ := pair
      simp [h] at flat
      simp [walk, h, flat, preorder, ih]

/-- First-only selection retains exactly the first matching seed. Descendant
    expansion subsequently runs the same preorder walk from that seed. -/
theorem first_seed (rows : List Nat) (keep : Nat → Bool) :
    (rows.find? keep).toList = (rows.filter keep).take 1 := by
  induction rows with
  | nil => rfl
  | cons row rest ih => cases h : keep row <;> simp [List.find?, h, ih]

/-- Reading successive mount tables against the remaining byte allowance accepts
    exactly the inputs whose combined length fits the original allowance. -/
theorem table_bytes_fit (limit used first second : Nat) (within : used ≤ limit) :
    (first ≤ limit - used ∧ second ≤ limit - (used + first)) ↔
      used + first + second ≤ limit := by
  omega

end RustboxCore.MountTree
