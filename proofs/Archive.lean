-- The next header starts on the least aligned boundary after the data.
import Std

namespace Archive

def pad (n a : Nat) := (a - n % a) % a

theorem tar_layout (n : Nat) :
    n + pad n 512 = ((n+511)/512)*512 ∧
    pad n 512 < 512 ∧ (n + pad n 512) % 512 = 0 ∧
    ∀ k < pad n 512, (n + k) % 512 ≠ 0 := by
  unfold pad
  refine ⟨?_, ?_, ?_, ?_⟩ <;> omega

theorem newc_layout (n : Nat) :
    n + pad n 4 = ((n+3)/4)*4 ∧
    pad n 4 < 4 ∧ (n + pad n 4) % 4 = 0 ∧
    ∀ k < pad n 4, (n + k) % 4 ≠ 0 := by
  unfold pad
  refine ⟨?_, ?_, ?_, ?_⟩ <;> omega

-- Six magic bytes, thirteen eight-digit fields, name and terminating NUL.
def newcStart (name : Nat) := 6 + 13*8 + name + 1

theorem newc_data (name : Nat) :
    newcStart name + pad (newcStart name) 4 = ((name+114)/4)*4 := by
  rw [(newc_layout _).1]
  unfold newcStart
  omega

-- The fixture has a one-byte first name and a second name "after".
-- Offsets use the independent ceiling formula, without the writers' pad function.
def observations := [0,1,3,4,511,512,513,8191].map fun n =>
  s!"{n} {512 + ((n+511)/512)*512} {112 + ((n+3)/4)*4 + 110}"

end Archive

def main (files : List String) : IO Unit := do
  if files.isEmpty then throw <| IO.userError "pass at least one installed observation file"
  for file in files do
    let lines ← IO.FS.lines file
    unless lines.toList == Archive.observations do
      throw <| IO.userError s!"archive layout mismatch in {file}"
    IO.println s!"{file} passed {lines.size * 2} archive offsets"
