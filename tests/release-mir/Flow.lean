import Std

/- A step is a normal intraprocedural edge. Calls may stop, or take their
   return edge. A header is a target of a DFS back edge. -/
namespace Flow
set_option autoImplicit false

structure Block where
  rank : Nat
  header : Bool
  targets : List Nat
  pending : Bool
  writes : Bool
  returns : Bool
  deriving Inhabited

abbrev Graph := Array Block

def valid (g : Graph) : Bool :=
  0 < g.size && (List.range g.size).all fun i =>
    g[i]!.rank < g.size && g[i]!.targets.all fun j =>
      j < g.size && (g[j]!.header || g[j]!.rank < g[i]!.rank)

inductive Trace (g : Graph) : Nat → Nat → Nat → Nat → Prop where
  | start (i) : Trace g i i 0 0
  | step {i j k n h} : Trace g i j n h → k ∈ g[j]!.targets →
      Trace g i k (n+1) (h + g[k]!.header.toNat)

-- With no header visits this bounds the entire path by the initial rank.
-- A visit can replenish at most the number of blocks.
theorem bound {g : Graph} (ok : valid g = true) {i j n h : Nat}
    (start : i < g.size) (t : Trace g i j n h) :
    j < g.size ∧ n + g[j]!.rank ≤ g[i]!.rank + h * g.size := by
  simp only [valid, Bool.and_eq_true, List.all_eq_true, List.mem_range,
    decide_eq_true_eq, Bool.or_eq_true] at ok
  induction t with
  | start => exact ⟨start, by simp⟩
  | @step j k n h _ edge ih =>
    obtain ⟨hj, cost⟩ := ih
    obtain ⟨hk, order⟩ := (ok.2 j hj).2 k edge
    refine ⟨hk, ?_⟩
    have limit := (ok.2 k hk).1
    cases header : g[k]!.header <;> simp [header, Nat.add_mul] at order ⊢ <;> omega

theorem entry {g : Graph} (ok : valid g = true) {j n h : Nat}
    (t : Trace g 0 j n h) : j < g.size ∧ n < (h+1) * g.size := by
  have all := ok
  simp only [valid, Bool.and_eq_true, List.all_eq_true, List.mem_range, decide_eq_true_eq] at all
  obtain ⟨hj, cost⟩ := bound ok all.1 t
  have limit := (all.2 0 all.1).1
  rw [Nat.add_mul, Nat.one_mul]
  exact ⟨hj, by omega⟩

-- Bad target, unmarked cycle and legal loop, respectively.
example : valid #[⟨0, false, [1], false,false,false⟩] = false := by decide +kernel
example : valid #[⟨1, false, [1], false,false,false⟩, ⟨0, false, [0], false,false,false⟩] = false := by decide +kernel
example : valid #[⟨1, true, [1], false,false,false⟩, ⟨0, false, [0], false,false,false⟩] = true := by decide +kernel

-- Every entry reachable before a result write must be pending.
def assigned (g : Graph) : Bool :=
  0 < g.size && g[0]!.pending && (List.range g.size).all fun i =>
    !g[i]!.pending || g[i]!.writes ||
      (!g[i]!.returns && g[i]!.targets.all fun j => j < g.size && g[j]!.pending)

inductive Unwritten (g : Graph) : Nat → Prop where
  | start : Unwritten g 0
  | step {i j} : Unwritten g i → g[i]!.writes = false → j ∈ g[i]!.targets → Unwritten g j

theorem result {g : Graph} (ok : assigned g = true) {i}
    (path : Unwritten g i) (done : g[i]!.returns = true) : g[i]!.writes = true := by
  simp only [assigned, Bool.and_eq_true, List.all_eq_true, List.mem_range,
    decide_eq_true_eq, Bool.or_eq_true] at ok
  have reach : i < g.size ∧ g[i]!.pending = true := by
    clear done
    induction path with
    | start => exact ok.1
    | @step i j _ no edge ih =>
      have step := ok.2 i ih.1
      simp [ih.2,no] at step
      exact step.2 j edge
  have last := ok.2 i reach.1
  simpa [reach.2,done] using last

-- A bypassed assignment, a false annotation and a loop writing on exit.
example : assigned #[⟨0,false,[1,2],true,false,false⟩, ⟨0,false,[2],true,true,false⟩,
                    ⟨0,false,[],true,false,true⟩] = false := by decide +kernel
example : assigned #[⟨0,false,[1],true,false,false⟩, ⟨0,false,[],false,false,true⟩] = false := by decide +kernel
example : assigned #[⟨0,true,[0,1],true,false,false⟩, ⟨0,false,[],true,true,true⟩] = true := by decide +kernel

#print axioms result
#print axioms bound
#print axioms entry

def parseBlock (s : String) : Option Block := do
  let r :: h :: b :: w :: t :: js ← (s.splitOn " ").mapM String.toNat? | none
  guard (h ≤ 1 && b ≤ 1 && w ≤ 1 && t ≤ 1)
  return ⟨r, h == 1, js, b == 1, w == 1, t == 1⟩

end Flow

def main (args : List String) : IO Unit := do
  let [path] := args | throw (IO.userError "expected graph file")
  let file ← IO.FS.Handle.mk path .read
  let mut count := 0
  let mut blocks := 0
  repeat
    let line ← file.getLine
    if line.isEmpty then break
    let mode :: data := line.trimAsciiEnd.toString.splitOn ";" | throw (IO.userError "empty")
    let some rows := data.mapM Flow.parseBlock
      | throw (IO.userError s!"bad graph {count}")
    unless Flow.valid rows.toArray do throw (IO.userError s!"invalid graph {count}")
    unless mode == "unit" || (mode == "value" && Flow.assigned rows.toArray) do
      throw (IO.userError s!"missing result write in graph {count}")
    count := count + 1
    blocks := blocks + rows.length
  IO.println s!"{count} bodies, {blocks} blocks"
