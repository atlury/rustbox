import Std

namespace ArchiveRecovery

-- At any one sector only one disjoint request can supply new data.
-- Reordering a persisted subset therefore leaves its image unchanged.
structure Request where
  start : Nat
  count : Nat
  data : Nat → UInt8

def separate (a b : Request) :=
  a.start + a.count ≤ b.start ∨ b.start + b.count ≤ a.start

def applyWrite (disk : Nat → UInt8) (w : Request) (i : Nat) :=
  if w.start ≤ i ∧ i < w.start + w.count then w.data (i-w.start) else disk i

theorem reorder {xs ys : List Request} (order : xs.Perm ys)
    (disjoint : xs.Pairwise separate) (disk : Nat → UInt8) :
    xs.foldl applyWrite disk = ys.foldl applyWrite disk := by
  induction order generalizing disk with
  | nil => rfl
  | cons _ _ ih => exact ih (List.pairwise_cons.mp disjoint).2 _
  | swap a b rest =>
    have h := (List.pairwise_cons.mp disjoint).1 a (by simp)
    unfold separate at h
    have eq : applyWrite (applyWrite disk b) a = applyWrite (applyWrite disk a) b := by
      funext i
      unfold applyWrite
      split <;> split <;> first | rfl | omega
    simp only [List.foldl_cons,eq]
  | trans first _ ih jh =>
    exact (ih disjoint disk).trans (jh (first.pairwise disjoint fun h => Or.symm h) disk)

-- Independently enumerate cuts and all subsets other than the ordered
-- prefixes 2^k-1, which are already checked in the main trace.
abbrev Rows := List (List String)
def check (unit : Nat) (trace trials : Rows) : Option Unit := do
  let ["initial","-","-","-","original"] :: events := trace | none
  let mut expected := #[]
  let mut pending : List (Nat × Nat) := []
  let mut state := "original"
  let mut number := 0
  for row in events do
    let [entry,sector,size,flush,result] := row | none
    guard (entry == toString number)
    let start ← sector.toNat?
    let n ← size.toNat?
    if n > 0 then
      guard (flush == "0" && start%unit == 0 && n%unit == 0)
      for (lo,hi) in pending do guard (start+n ≤ lo ∨ hi ≤ start)
      pending := (start,start+n)::pending
      for j in [1:n/unit] do
        let cut := j*unit
        let alt := if start+cut == 3 then "alternate-" ++ state else ""
        expected := expected.push (entry,toString cut,"-",alt)
    else guard (flush == "1" && state == result)
    number := number+1
    if n == 0 || number == events.length then
      let prefixes := (List.range (pending.length+1)).map fun k => 2^k-1
      for mask in [:2^pending.length] do
        if !prefixes.contains mask then
          expected := expected.push (toString (number - if n == 0 then 2 else 1),"-",toString mask,"")
      pending := []
    guard (result == state || (state == "original" && result == "both") ||
           (state == "both" && result == "published"))
    state := result
  guard (state == "published" && trials.length == expected.size)
  for row in trials, (i,len,mask,alt) in expected do
    let [entry,size,subset,result] := row | none
    guard (entry == i && size == len && subset == mask)
    if alt.isEmpty then guard (["original","both","published"].contains result)
    else guard (result == alt)

def rows (path : System.FilePath) : IO Rows := do
  return (← IO.FS.lines path).toList.tail.map (·.splitOn "\t")

end ArchiveRecovery

open ArchiveRecovery in
def main (args : List String) : IO Unit := do
  let u::files := args | throw (IO.userError "expected sectors per unit and trace paths")
  let some unit := u.toNat? | throw (IO.userError "bad unit")
  unless (unit == 1 || unit == 8) && !files.isEmpty do throw (IO.userError "invalid arguments")
  for name in files do
    let path := System.FilePath.mk name
    let events ← rows path
    let trials ← rows (path.withExtension "cuts")
    if (check unit events trials).isNone then throw (IO.userError s!"invalid recovery trace {path}")
    IO.println s!"{name} checked {events.length} prefixes and {trials.length} cuts and subsets"
