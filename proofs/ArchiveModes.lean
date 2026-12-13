-- tar -p preserves explicit modes. A missing directory has no archived mode.
import Std.Tactic.BVDecide

namespace ArchiveModes

abbrev Mode := BitVec 12

def parent (mask : Mode) := 0o777 &&& ~~~mask

theorem parent_permissions (mask : Mode) :
    parent mask &&& mask = 0 ∧
    parent mask ||| (mask &&& 0o777) = 0o777 ∧
    parent mask = 0o777 - (mask &&& 0o777) := by
  unfold parent
  bv_decide

-- State for a directory absent at the start of extraction.
def visit (mask : Mode) (prior record : Option Mode) : Option Mode :=
  record.or (prior.or (some (parent mask)))

theorem record_wins (mask record : Mode) (prior : Option Mode) :
    visit mask (visit mask prior (some record)) none = some record ∧
    visit mask (visit mask prior none) (some record) = some record := by
  exact ⟨rfl, rfl⟩

theorem repeated_parent (mask : Mode) (prior : Option Mode) :
    visit mask (visit mask prior none) none = visit mask prior none := by
  cases prior <;> rfl

-- Both implicit ancestors, a file, explicit parents before and after
-- their first child, then the two children. Only group and other bits vary.
def observations := (List.range 64).map fun mask =>
  let d := 0o777 - mask
  s!"{mask} {d} {d} {0o666} {0o757} {0o757} {0o666} {0o666}"

end ArchiveModes

def main (files : List String) : IO Unit := do
  if files.isEmpty then throw <| IO.userError "expected tar mode observations"
  for file in files do
    unless (← IO.FS.lines file).toList == ArchiveModes.observations do
      throw <| IO.userError s!"tar mode mismatch in {file}"
    IO.println s!"{file} passed 64 masks and 448 mode checks"
