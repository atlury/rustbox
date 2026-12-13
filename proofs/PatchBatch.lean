import Std

namespace PatchBatch

-- Effects on the known initial files in the installed fixture. A mask
-- records a replacement, creation and deletion in bits 0, 1 and 2.
def publish (requested : Nat) (valid dry : Bool) : Nat :=
  if valid && !dry then requested else 0

theorem unchanged (m : Nat) (valid dry : Bool) (h : valid = false ∨ dry = true) :
    publish m valid dry = 0 := by
  rcases h with h | h <;> simp [publish, h]

theorem exact (m : Nat) : publish m true false = m := by simp [publish]

-- Staging a further edit cannot turn a failed batch into a valid one.
theorem failed_prefix (m : Nat) (tail dry : Bool) :
    publish m (false && tail) dry = 0 := by simp [publish]

end PatchBatch

def main (files : List String) : IO Unit := do
  if files.isEmpty then throw <| IO.userError "missing patch trace"
  let mut expected := #[]
  for mask in [1:8] do
    for (label, valid, dry) in [("apply",true,false),("dry",true,true),("bad",false,false)] do
      expected := expected.push s!"{mask} {label} {PatchBatch.publish mask valid dry}"
  for file in files do
    unless (← IO.FS.lines file) == expected do throw <| IO.userError s!"patch mismatch in {file}"
    IO.println s!"{file} matched all {expected.size} observed trees"
