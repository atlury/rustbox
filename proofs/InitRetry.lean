import Std

namespace InitRetry

-- A zero setting still requires a one-second minimum between attempts.
def delay (prior cap : Nat) : Nat := min (max 1 cap) (2 * max 1 prior)

theorem bounds (prior cap : Nat) : 0 < delay prior cap ∧ delay prior cap ≤ max 1 cap := by
  unfold delay
  omega

theorem monotone (a b cap : Nat) (h : a ≤ b) : delay a cap ≤ delay b cap := by
  unfold delay
  omega

-- The engine saturates the product before applying the configured limit.
theorem saturated (prior cap : Nat) (h : cap ≤ 18446744073709551615) :
    min (min (max prior 1 * 2) 18446744073709551615) (max cap 1) = delay prior cap := by
  unfold delay
  omega

end InitRetry

def main (files : List String) : IO Unit := do
  let cases : List Nat := [0, 1, 2, 3, 60, 2^63-1, 2^63, 2^64-2, 2^64-1]
  if files.isEmpty then throw (IO.userError "missing retry trace")
  for file in files do
    let rows ← IO.FS.lines file
    let mut expected := #[]
    for prior in cases do
      for cap in cases do
        expected := expected.push s!"{prior} {cap} {InitRetry.delay prior cap}"
    unless rows == expected do throw (IO.userError s!"incorrect retry trace {file}")
    IO.println s!"{file} passed {rows.size} retry observations"
