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

-- A recovery probe reports its original and replacement PIDs independently
-- from the supervisor. Check both against the ordered lifecycle log.
def checkBoot (file : String) : IO Unit := do
  let lines := (← IO.FS.lines file).toList.map (·.trimAscii.toString)
  let [report] := lines.filter (·.startsWith "RBRECOVER ")
    | throw (IO.userError s!"{file} expected one recovery report")
  let ["RBRECOVER", old, current, "411", "410"] := report.splitOn " "
    | throw (IO.userError s!"{file} unexpected service identity")
  let some first := old.toNat? | throw (IO.userError "missing first PID")
  let some second := current.toNat? | throw (IO.userError "missing replacement PID")
  -- A single write keeps the logger prefix on the same line as the event.
  let rows := (lines.filter fun s => s.contains "'recovery'" || s.startsWith "RBRECOVER ").map
    fun s => (s.dropPrefix "rust-init: ").trimAscii.toString
  unless first > 1 && second > 1 && first != second && rows == [
      s!"Started 'recovery' (PID {first})",
      s!"Service 'recovery' exited (status 17), restarting in {delay 1 1}s (attempt 1)",
      s!"Started 'recovery' (PID {second})", report,
      s!"Stopping 'recovery' (PID {second})..."] do
    throw (IO.userError s!"{file} unexpected recovery sequence {rows}")
  IO.println s!"{file} matched service failure, retry, account and shutdown"

end InitRetry

def main (files : List String) : IO Unit := do
  if let "--boots" :: logs := files then
    if logs.isEmpty then throw (IO.userError "missing boot logs")
    return ← logs.forM InitRetry.checkBoot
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
