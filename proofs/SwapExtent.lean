import Std

-- Page zero holds the header. The last usable index must name a complete
-- page, even if the device has a final partial page.
theorem extent (bytes page : Nat) (positive : page > 0)
    (lower : 10 ≤ bytes / page) (upper : bytes / page ≤ 4294967295) :
    let last := bytes / page - 1
    9 ≤ last ∧ last < 4294967295 ∧
    page * (last+1) ≤ bytes ∧ bytes < page * (last+2) := by
  intro last
  have a : last + 1 = bytes / page := by unfold last; omega
  have b : last + 2 = bytes / page + 1 := by omega
  rw [a,b,Nat.mul_add,Nat.mul_one]
  have := Nat.div_add_mod bytes page
  have := Nat.mod_lt bytes positive
  omega

def main (paths : List String) : IO Unit := do
  if paths.isEmpty then throw <| IO.userError "missing trace"
  for path in paths do
    let lines := (← IO.FS.readFile path).trimAscii.toString.splitOn "\n"
    let mut pages := #[]
    for line in lines do
      let some [bytes,page,version,last] := (line.splitOn " ").mapM String.toNat?
         | throw <| IO.userError "expected size, signature position plus 10, version and last page"
      unless version == 1 && last ≥ 9 && last < 4294967295 &&
          page*(last+1) ≤ bytes && bytes < page*(last+2) do
        throw <| IO.userError s!"bad header in {path}"
      pages := pages.push page
    unless pages == #[4096,8192,16384,32768,65536] do throw <| IO.userError "missing page sizes"
    IO.println s!"{path} passed"
