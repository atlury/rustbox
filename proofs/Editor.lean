import Std

-- Closed one-based addresses. Only wq publishes, Q and undo leave the file intact.
def splice (xs : List α) (a b : Nat) (ys : List α) :=
  xs.take (a-1) ++ ys ++ xs.drop b

theorem prefixPreserved (xs ys : List α) (a b : Nat) (ok : a-1 ≤ xs.length) :
    (splice xs a b ys).take (a-1) = xs.take (a-1) := by
  have h : (xs.take (a-1)).length = a-1 := by simp [Nat.min_eq_left ok]
  unfold splice
  rw [List.append_assoc]
  have t : ((xs.take (a-1)) ++ (ys ++ xs.drop b)).take (xs.take (a-1)).length = xs.take (a-1) := List.take_left
  rw [h] at t
  exact t

theorem suffixPreserved (xs ys : List α) (a b : Nat) (ok : a-1 ≤ xs.length) :
    (splice xs a b ys).drop (a-1+ys.length) = xs.drop b := by
  have h : (xs.take (a-1) ++ ys).length = a-1 + ys.length := by
    simp [Nat.min_eq_left ok]
  rw [splice, ← h, List.drop_left]

def main (paths : List String) : IO Unit := do
  if paths.isEmpty then throw <| IO.userError "missing trace"
  for path in paths do
    let mut expected := #[]
    let xs := ["610a","620a","630a","640a"]
    for a in [1:5] do
      for b in [a:5] do
        for op in ["c","d"] do
          for last in ["w","Q","u"] do
            let ys := if op == "c" then ["780a","790a"] else []
            let out := if last == "w" then splice xs a b ys else xs
            expected := expected.push s!"{a} {b} {op} {last} {String.join out}"
    unless (← IO.FS.lines path) == expected do throw <| IO.userError "unexpected file contents"
    IO.println s!"{path} passed {expected.size} editing sessions"
