import Std

-- Keep the first input record for each numeric key.
def key (i : Nat) := (i*37+5)%23
def cmp (a b : Nat) := decide (key a ≤ key b)
theorem transitive (a b c : Nat) : cmp a b → cmp b c → cmp a c := by
  simp [cmp]
  omega
theorem total (a b : Nat) : cmp a b || cmp b a := by
  simp [cmp]
  omega
theorem sameRows (xs : List Nat) : (xs.mergeSort cmp).Perm xs := List.mergeSort_perm _ _
theorem stable {xs ys : List Nat} (sub : ys.Sublist xs)
    (ties : ys.Pairwise (fun a b => key a = key b)) :
    ys.Sublist (xs.mergeSort cmp) :=
  List.sublist_mergeSort transitive total
    (ties.imp (fun eq => by simpa [cmp] using Nat.le_of_eq eq)) sub

-- Successful stdout events. Each close supplies the completed sort output.
inductive Output where
  | write (bytes : List UInt8)
  | close (rows : List UInt8)

def buffered (pending : List UInt8) : List Output → List UInt8
  | [] => pending
  | .write bytes :: rest => buffered (pending ++ bytes) rest
  | .close rows :: rest => pending ++ rows ++ buffered [] rest

def direct : List Output → List UInt8
  | [] => []
  | .write bytes :: rest | .close bytes :: rest => bytes ++ direct rest

theorem stdoutOrder (events : List Output) (pending : List UInt8) :
    buffered pending events = pending ++ direct events := by
  induction events generalizing pending with
  | nil => simp [buffered, direct]
  | cons event rest ih => cases event <;> simp [buffered, direct, ih, List.append_assoc]

def main (paths : List String) : IO Unit := do
  if paths.isEmpty then throw <| IO.userError "missing trace"
  let ids := List.range 257
  let sorted := ids.mergeSort cmp
  let first := (List.range 23).filterMap (fun k => ids.find? (fun i => key i == k))
  let group := fun (ids : List Nat) =>
    ["rows {"] ++ ids.map (fun i => s!"{i}.{key i}") ++ ["}"]
  let expected := group sorted ++ group first
  for path in paths do
    unless (← IO.FS.lines path).toList == expected do
      throw <| IO.userError "wrong numeric key order or representative"
    IO.println s!"{path} passed {sorted.length} stable records and {first.length} first occurrences"
