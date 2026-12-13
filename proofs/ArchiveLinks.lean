import Std

/- An archive has two segments, each with two names for one inode.
   Both segments deliberately use the same inode number. The observation
   contract depends only on the selected names and the segment payload. -/
namespace ArchiveLinks

def resolve {α : Type} (left right : Option α) : Option α := left.or right

theorem order_independent {α : Type} (payload : α) :
    resolve (some payload) none = some payload ∧
    resolve none (some payload) = some payload := by
  constructor <;> rfl

def key (segment major minor ino : Nat) := (segment, major, minor, ino)

theorem independent (s t major minor ino : Nat) (h : s ≠ t) :
    key s major minor ino ≠ key t major minor ino := by
  intro eq
  exact h (congrArg Prod.fst eq)

def expected (mask index : Nat) : String :=
  if !mask.testBit index then "-" else if index < 2 then "one" else "two"

def observations : List String :=
  [1, 0].flatMap fun order =>
    (List.range' 1 15).map fun mask =>
      s!"{order} {mask} " ++ String.intercalate " " ((List.range 4).map (expected mask))

end ArchiveLinks

def main (files : List String) : IO Unit := do
  if files.isEmpty then throw (IO.userError "pass repair-contracts.py traces")
  for file in files do
    let rows ← IO.FS.lines file
    unless rows.toList == ArchiveLinks.observations do
      throw (IO.userError s!"{file} selective extraction mismatch")
    IO.println s!"{file} passed {rows.size} payload and selection combinations"
