import Std

namespace MountOptions

-- Scan newest to oldest, independently for each property. An unmentioned
-- property keeps its prior value, including the defaults implied by user.
def latest (yes no : List String) : List String → Bool
  | [] => false
  | x :: xs => if yes.contains x then true else
               if no.contains x then false else latest yes no xs

theorem lastSet (yes no xs : List String) (x : String) (h : x ∈ yes) :
    latest yes no (x :: xs) = true := by simp [latest, h]

theorem lastClear (yes no xs : List String) (x : String)
    (h : x ∉ yes) (n : x ∈ no) :
    latest yes no (x :: xs) = false := by simp [latest, h, n]

theorem preserve (yes no xs : List String) (x : String)
    (h : x ∉ yes) (n : x ∉ no) :
    latest yes no (x :: xs) = latest yes no xs := by simp [latest, h, n]

theorem implicitRestrictions (xs : List String) :
    latest ["nosuid", "user"] ["suid"] ("nouser" :: "user" :: xs) ∧
    latest ["noexec", "user"] ["exec"] ("nouser" :: "user" :: xs) ∧
    latest ["nodev", "user"] ["dev"] ("nouser" :: "user" :: xs) := by
  simp [latest]

def mask (xs : List String) : Nat :=
  let bit := fun n on off => if latest on [off] xs then n else 0
  bit 1 ["ro"] "rw" + bit 2 ["nosuid", "user"] "suid" +
  bit 4 ["nodev", "user"] "dev" + bit 8 ["noexec", "user"] "exec" +
  bit 16 ["user"] "nouser" + bit 32 ["noauto"] "auto" + bit 64 ["nofail"] "fail"

end MountOptions

def main (paths : List String) : IO Unit := do
  if paths.isEmpty then throw <| IO.userError "missing fstab trace"
  let words := ["ro", "rw", "suid", "nosuid", "dev", "nodev", "exec", "noexec",
                "user", "nouser", "auto", "noauto", "nofail", "fail", "defaults"]
  let mut rows := #[]
  for a in words do
    for b in words do
      for c in words do
        rows := rows.push s!"{a} {b} {c} {MountOptions.mask [c, b, a]}"
  for path in paths do
    unless (← IO.FS.lines path) == rows do throw <| IO.userError s!"mismatch in {path}"
    IO.println s!"{path} matched {rows.size} observations"
