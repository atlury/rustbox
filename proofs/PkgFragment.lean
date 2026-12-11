import Std

namespace PkgFragment

/-- A field is parsed independently, so the final option cannot take an
argument from the next package or from Libs.private. -/
def group (paired : String → Bool) : List String → List (String × Option String)
  | [] => []
  | [w] => [(w, none)]
  | w :: a :: rest =>
    if paired w then (w, some a) :: group paired rest
    else (w, none) :: group paired (a :: rest)

def words (f : String × Option String) := f.1 :: f.2.toList

/-- Grouping preserves every token exactly once and in its original order,
including a trailing option with no argument. -/
theorem group_preserves (paired : String → Bool) (xs : List String) :
    (group paired xs).flatMap words = xs := by
  induction xs using group.induct paired with
  | case1 => rfl
  | case2 w => rfl
  | case3 w a rest h ih => simp [group, h, words, ih]
  | case4 w a rest h ih => simp [group, h, words, ih]

end PkgFragment
