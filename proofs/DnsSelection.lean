import Std

-- Observed +short records, in answer-section order. An alias supplied for
-- the question has its own display line, even without a matching address.
def visible (negative unrelated alias ipv6 want6 : Bool) : List String :=
  if negative then [] else
    (if alias then ["alias.test."] else []) ++
      (if unrelated || ipv6 != want6 then [] else
        [if want6 then "2001:db8::19" else "192.0.2.19"])

theorem onlyRequested (negative unrelated alias ipv6 want6 : Bool) :
    (if want6 then "2001:db8::19" else "192.0.2.19") ∈
       visible negative unrelated alias ipv6 want6 ↔
    negative = false ∧ unrelated = false ∧ ipv6 = want6 := by
  cases negative <;> cases unrelated <;> cases alias <;> cases ipv6 <;> cases want6 <;> decide

def main (paths : List String) : IO Unit := do
  if paths.isEmpty then throw <| IO.userError "missing DNS trace"
  let mut expected := #[]
  for n in [0:16] do
    for kind in ["A","AAAA"] do
      let answers := visible (n.testBit 0) (n.testBit 1) (n.testBit 2) (n.testBit 3) (kind=="AAAA")
      expected := expected.push (String.intercalate " " (toString n :: kind :: answers))
  for path in paths do
    unless (← IO.FS.lines path) == expected do throw <| IO.userError s!"DNS mismatch in {path}"
    IO.println s!"{path} matched {expected.size} DNS observations"
