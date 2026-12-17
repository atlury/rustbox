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
  actions : List Char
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
example : valid #[⟨0, false, [1], false,[],false⟩] = false := by decide +kernel
example : valid #[⟨1, false, [1], false,[],false⟩, ⟨0, false, [0], false,[],false⟩] = false := by decide +kernel
example : valid #[⟨1, true, [1], false,[],false⟩, ⟨0, false, [0], false,[],false⟩] = true := by decide +kernel

-- Each block records result-place operations in evaluation order.
def transfer : List Char → Bool → Option Bool
  | [], live => some live
  | 'w' :: rest, _ => transfer rest true
  | 'r' :: rest, true => transfer rest true
  | 'm' :: rest, true => transfer rest false
  | _, _ => none

def safe (g : Graph) (i : Nat) (live : Bool) : Bool :=
  match transfer g[i]!.actions live with
  | none => false
  | some out =>
      (!g[i]!.returns || out) &&
      g[i]!.targets.all fun j => j < g.size && (out || g[j]!.pending)

def assigned (g : Graph) : Bool :=
  0 < g.size && g[0]!.pending && (List.range g.size).all fun i =>
    safe g i true && (!g[i]!.pending || safe g i false)

inductive Reach (g : Graph) : Nat → Bool → Prop where
  | start : Reach g 0 false
  | step {i j live out} : Reach g i live → transfer g[i]!.actions live = some out →
      j ∈ g[i]!.targets → Reach g j out

theorem result {g : Graph} (ok : assigned g = true) {i live}
    (path : Reach g i live) :
    ∃ out, transfer g[i]!.actions live = some out ∧ (g[i]!.returns = true → out = true) := by
  simp only [assigned, Bool.and_eq_true, List.all_eq_true, List.mem_range,
    decide_eq_true_eq, Bool.or_eq_true, Bool.not_eq_true'] at ok
  have ready {k b} (hk : k < g.size) (hb : b = true ∨ g[k]!.pending = true) :
      safe g k b = true := by
    have both := ok.2 k hk
    cases b
    · simp at hb
      exact both.2.resolve_left (by simp [hb])
    · exact both.1
  have reach : safe g i live = true := by
    induction path with
    | start => exact ready ok.1.1 (.inr ok.1.2)
    | @step i j live out _ run edge ih =>
      simp only [safe, run, Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq, Bool.or_eq_true] at ih
      exact ready (ih.2 j edge).1 (ih.2 j edge).2
  unfold safe at reach
  split at reach
  · contradiction
  next out run =>
    refine ⟨out, run, fun ret => ?_⟩
    simpa [ret] using (Bool.and_eq_true_iff.mp reach).1

-- No bypass, stale move, or read before assignment, even through a loop.
example : assigned #[⟨0,false,[1,2],true,[],false⟩, ⟨0,false,[2],true,['w'],false⟩,
                    ⟨0,false,[],true,[],true⟩] = false := by decide +kernel
example : assigned #[⟨0,false,[1],true,[],false⟩, ⟨0,false,[],false,[],true⟩] = false := by decide +kernel
example : assigned #[⟨0,true,[0,1],true,[],false⟩, ⟨0,false,[],true,['w'],true⟩] = true := by decide +kernel
example : assigned #[⟨0,false,[],true,['w','m'],true⟩] = false := by decide +kernel
example : assigned #[⟨0,false,[],true,['r','w'],true⟩] = false := by decide +kernel
example : assigned #[⟨0,false,[],true,['w','m','w','r'],true⟩] = true := by decide +kernel

#print axioms result
#print axioms bound
#print axioms entry

def parseBlock (s : String) : Option Block := do
  let r :: h :: b :: ops :: t :: js := s.splitOn " " | none
  let [rank,header,pending,returns] ← [r,h,b,t].mapM String.toNat? | none
  guard (header ≤ 1 && pending ≤ 1 && returns ≤ 1 && !ops.isEmpty)
  let actions := if ops == "-" then [] else ops.toList
  return ⟨rank, header == 1, ← js.mapM String.toNat?, pending == 1, actions, returns == 1⟩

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
      throw (IO.userError s!"invalid result use in graph {count}")
    count := count + 1
    blocks := blocks + rows.length
  IO.println s!"{count} bodies, {blocks} blocks"
