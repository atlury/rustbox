import Std

namespace Helpers

-- Each bit records that the corresponding PATH entry resolves to an
-- executable regular file. Lookup must preserve search order.
def selected (all silent : Bool) (matchesFound : List String) : List String :=
  if silent then [] else if all then matchesFound else matchesFound.take 1

theorem first (x : String) (xs : List String) :
    selected false false (x :: xs) = [x] := by simp [selected]

theorem subset (all silent : Bool) (xs : List String) :
    (selected all silent xs).Sublist xs := by
  cases silent <;> cases all <;> simp [selected, List.take_sublist]

inductive Held where
  | none | shared | exclusive
  deriving DecidableEq

def allows (prior : Held) (shared : Bool) : Bool :=
  prior == .none || (prior == .shared && shared)

theorem exclusive_excludes (shared : Bool) :
    allows .exclusive shared = false := by simp [allows]

theorem readers (shared : Bool) :
    allows .shared shared = shared := by simp [allows]

def waitSlice (elapsed limit requested : Nat) := min requested (limit - elapsed)
theorem bounded (e l r : Nat) (h : e < l) (p : 0 < r) :
    0 < waitSlice e l r ∧ e + waitSlice e l r ≤ l := by unfold waitSlice; omega
theorem expires (e l r : Nat) (h : l ≤ e) : waitSlice e l r = 0 := by
  unfold waitSlice
  omega
end Helpers

open Helpers

def main (paths : List String) : IO Unit := do
  if paths.isEmpty then throw <| IO.userError "missing installed trace"
  let mut rows := #[]
  for i in [:8] do
    let hits := [("a", 1), ("b", 2), ("c", 4)].filterMap fun (s, m) =>
      if i &&& m != 0 then some s else none
    for (flag, all, quiet) in [("first", false, false), ("-a", true, false),
        ("-s", false, true), ("-as", true, true)] do
      let output := String.join (selected all quiet hits)
      rows := rows.push s!"which {i} {flag} {if hits.isEmpty then 1 else 0} {if output.isEmpty then "-" else output}"
  for (label, held) in [("none", Held.none), ("shared", Held.shared), ("exclusive", Held.exclusive)] do
    for want in ["-s", "-x"] do
      for wait in ["-n", "-w0"] do
        let outcome := if allows held (want == "-s") then "0 ran" else "43 -"
        rows := rows.push s!"lock {label} {want} {wait} {outcome}"
  for path in paths do
    unless (← IO.FS.lines path) == rows do throw <| IO.userError s!"mismatch in {path}"
    IO.println s!"{path} matched {rows.size} observations"
