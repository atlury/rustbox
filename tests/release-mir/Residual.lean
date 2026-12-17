import Std

/- Each graph starts after a FromResidual call assigned the return place.
   A cleanup action either leaves that place alone or is conservatively
   considered a write of an arbitrary replacement value. -/
namespace Residual
set_option autoImplicit false

structure Node where
  rank : Nat
  touches : Bool
  targets : List Nat
  deriving Inhabited

abbrev Graph := Array Node

def valid (g : Graph) : Bool :=
  0 < g.size && (List.range g.size).all fun i =>
    !g[i]!.touches && g[i]!.rank < g.size && g[i]!.targets.all fun j =>
      j < g.size && g[j]!.rank < g[i]!.rank

inductive Run {α : Type} (g : Graph) : Nat → α → Nat → α → Nat → Prop where
  | start (i x) : Run g i x i x 0
  | step {i j k x y n} (z : α) : Run g i x j y n → k ∈ g[j]!.targets →
      Run g i x k (if g[j]!.touches then z else y) (n+1)

theorem preserved {α : Type} {g : Graph} (ok : valid g = true)
    {i j n : Nat} {x y : α} (start : i < g.size) (r : Run g i x j y n) :
    j < g.size ∧ (if g[j]!.touches then none else some y) = some x ∧
      n + g[j]!.rank ≤ g[i]!.rank := by
  simp only [valid, Bool.and_eq_true, List.all_eq_true, List.mem_range, decide_eq_true_eq] at ok
  have clean (j) (hj : j < g.size) : g[j]!.touches = false := by
    simpa using (ok.2 j hj).1.1
  induction r with
  | start => exact ⟨start, by rw [clean _ start]; rfl, by simp⟩
  | @step j k x y n z _ edge ih =>
    obtain ⟨hj, value, bound⟩ := ih
    obtain ⟨hk, lt⟩ := (ok.2 j hj).2 k edge
    simp [clean _ hj] at value
    refine ⟨hk, ?_, by omega⟩
    simp [clean _ hj, clean _ hk, value]

-- Branching cleanup is fine. A second write, back edge, or dangling successor is not.
example : valid #[⟨2,false,[1,2]⟩,⟨1,false,[2]⟩,⟨0,false,[]⟩] = true := by decide +kernel
example : valid #[⟨1,false,[1]⟩,⟨0,true,[]⟩] = false := by decide +kernel
example : valid #[⟨1,false,[1]⟩,⟨0,false,[0]⟩] = false := by decide +kernel
example : valid #[⟨0,false,[1]⟩] = false := by decide +kernel
#print axioms preserved

-- Rust ControlFlow uses tag 0 for Continue and 1 for Break.
structure Site where
  dest : Nat
  tested : Nat
  success : Nat  -- zero for an elided unit-like output
  payload : Nat  -- zero denotes a checked constant residual
  zero : Nat
  one : Nat
  conversion : Nat
  entry : Nat

def Site.valid (s : Site) (g : Graph) : Bool :=
  s.dest != 0 && s.tested == s.dest && (s.success == 0 || s.success == s.dest) &&
  (s.payload == 0 || s.payload == s.dest) &&
  s.zero != s.conversion && s.one == s.conversion && s.entry < g.size

def Site.dispatch (s : Site) (failed : Bool) : Nat :=
  if failed then s.one else s.zero

theorem propagate {α β : Type} {g : Graph} (ok : valid g = true)
    {s : Site} (checked : s.valid g = true) {j n : Nat} (convert : α → β) (err : α)
    {y : β} (run : Run g s.entry (convert err) j y n) :
    s.tested = s.dest ∧ (s.success = 0 ∨ s.success = s.dest) ∧
    (s.payload = 0 ∨ s.payload = s.dest) ∧
    s.dispatch false ≠ s.conversion ∧ s.dispatch true = s.conversion ∧
    (if g[j]!.touches then none else some y) = some (convert err) ∧ n < g.size := by
  simp [Site.valid] at checked
  obtain ⟨⟨⟨⟨⟨⟨_,dest⟩,success⟩,payload⟩,good⟩,bad⟩,entry⟩ := checked
  obtain ⟨_,value,bound⟩ := preserved ok entry run
  simp only [valid, Bool.and_eq_true, List.all_eq_true, List.mem_range, decide_eq_true_eq] at ok
  have rank := (ok.2 s.entry entry).1.2
  exact ⟨dest,success,payload,good,bad,value,by omega⟩

#print axioms propagate

def route (s : String) : Option Site := do
  let [d,t,a,p,z,o,c,e] ← (s.splitOn " ").mapM String.toNat? | none
  return ⟨d,t,a,p,z,o,c,e⟩

def parse (s : String) : Option Node := do
  let rank :: dirty :: js ← (s.splitOn " ").mapM String.toNat? | none
  guard (dirty ≤ 1)
  return ⟨rank, dirty == 1, js⟩
end Residual

def main (args : List String) : IO Unit := do
  let [path] := args | throw (IO.userError "expected cleanup graphs")
  let file ← IO.FS.Handle.mk path .read
  let mut count := 0
  repeat
    let line ← file.getLine
    if line.isEmpty then break
    let [data,sites] := line.trimAsciiEnd.toString.splitOn "|" | throw (IO.userError "missing sites")
    let some rows := (data.splitOn ";").mapM Residual.parse
      | throw (IO.userError s!"bad cleanup graph {count}")
    unless Residual.valid rows.toArray do throw (IO.userError s!"unsafe cleanup {count}")
    let some routes := (sites.splitOn ";").mapM Residual.route | throw (IO.userError "bad site")
    let g := rows.toArray
    unless routes.all (·.valid g) do throw (IO.userError s!"bad routing {count}")
    count := count + 1
  IO.println s!"{count} cleanup graphs"
