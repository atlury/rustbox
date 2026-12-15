-- Complete input units are bytes or decoded scalars. Their widths are one
-- for -c and the number of original bytes for -b -n.
namespace CutPositions

variable {α : Type} (width : α → Nat) (keep : Nat → Bool)

def select (offset : Nat) : List α → List α
  | [] => []
  | x :: xs =>
    let last := offset + width x
    let rest := select last xs
    if keep last then x :: rest else rest

-- Once incomplete UTF-8 tails have been retained by the reader, cutting
-- two consecutive chunks is equivalent to cutting their concatenation.
theorem split (a b : List α) (offset : Nat) :
    select width keep offset (a ++ b) =
    select width keep offset a ++ select width keep (offset + (a.map width).sum) b := by
  induction a generalizing offset with
  | nil => simp [select]
  | cons x xs ih =>
    simp only [List.cons_append, select, List.map_cons, List.sum_cons, ih, Nat.add_assoc]
    split <;> rfl

-- A range starting inside a multibyte scalar expands left to its beginning.
-- A range ending inside it stops before that scalar.
theorem noPartial (first last lo hi : Nat) (ordered : first ≤ last) :
    (max first lo ≤ last ∧ last ≤ hi) ↔ lo ≤ last ∧ last ≤ hi := by
  omega

end CutPositions
