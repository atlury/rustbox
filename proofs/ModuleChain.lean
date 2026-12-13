import Std

namespace ModuleChain

-- Depth counts the loaded prefix of llc → stp → bridge.
-- A successful load needs every preceding provider. Only the last can leave.
inductive Request where
  | probe (depth : Nat)
  | remove (depth : Nat)

open Request

def step (n : Nat) : Request → Bool × Nat
  | probe d => (true, max n d)
  | remove d => if d == n && d > 0 then (true, n - 1) else (false, n)

theorem preserves (n d : Nat) (hn : n ≤ 3) (hd : d ≤ 3) :
    (step n (probe d)).2 ≤ 3 ∧ (step n (remove d)).2 ≤ 3 := by
  simp only [step]
  split <;> simp <;> omega

theorem held (n d : Nat) (h : d < n) :
    step n (remove d) = (false, n) := by
  simp [step, Nat.ne_of_lt h]

theorem retry (n d : Nat) :
    step (step n (probe d)).2 (probe d) = step n (probe d) := by
  simp [step, Nat.max_assoc]

def names := ["", "llc", "stp", "bridge"]

def history (n : Nat) : List Request → List String
  | [] => []
  | a :: rest =>
    let (ok, after) := step n a
    let cmd := match a with
      | probe d => "modprobe " ++ names[d]!
      | remove d => "rmmod " ++ names[d]!
    let loaded := (List.range 3).map fun i => if i < after then "1" else "0"
    s!"RBCHAIN {cmd} {ok.toNat} {String.join loaded}" :: history after rest

def expected := history 0 [probe 3, remove 1, remove 2, probe 3, remove 3,
  remove 1, probe 2, remove 2, remove 1, remove 1]

end ModuleChain

def main (paths : List String) : IO Unit := do
  if paths.isEmpty then throw (IO.userError "expected guest logs")
  for path in paths do
    let rows := (← IO.FS.lines path).toList.map (·.trimAscii.toString)
    let observed := rows.filter (·.startsWith "RBCHAIN ")
    unless observed == ModuleChain.expected do
      throw (IO.userError s!"{path} unexpected dependency history {observed}")
    IO.println s!"{path} matched {observed.length} dependency states and command results"
