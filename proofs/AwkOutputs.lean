import Std

namespace AwkOutputs

-- A missing write preserves the entry. An empty write creates an empty file.
def state (code : Nat) (before write : Option String) : Option String :=
  if code = 0 then write.or before else before

theorem failed (code : Nat) (h : code ≠ 0) (before write : Option String) :
    state code before write = before := by simp [state, h]
theorem untouched (code : Nat) (before : Option String) :
    state code before none = before := by simp [state]
theorem written (before : Option String) (content : String) :
    state 0 before (some content) = some content := by simp [state]
theorem idempotent (code : Nat) (before write : Option String) :
    state code (state code before write) write = state code before write := by
  cases write <;> by_cases h : code = 0 <;> simp [state, h]

def entry (code : Nat) (before write : Option String) : String :=
  let after := state code before write
  after.getD "-" ++ (if before == after then "=" else "+")

def expected : List String := Id.run do
  let mut rows := #[]
  for a in [none, some "old", some "new"] do
    for b in [none, some "old", some "new"] do
      for x in [none, some "", some "new"] do
        for y in [none, some "", some "new"] do
          for code in [0, 7] do
            rows := rows.push s!"{code} {entry code a x} {entry code b y}"
  return rows.toList
end AwkOutputs

def main (paths : List String) : IO Unit := do
  if paths.isEmpty then throw <| IO.userError "missing publication trace"
  for path in paths do
    unless (← IO.FS.lines path).toList == AwkOutputs.expected do
      throw <| IO.userError s!"{path} failed two-output publication checks"
    IO.println s!"{path} matched {AwkOutputs.expected.length} exit, content and identity observations"
