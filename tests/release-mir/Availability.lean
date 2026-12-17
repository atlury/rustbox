import Std

/- Whole-local availability, including conditional destructor edges. The
   reader emits actions in evaluation order. The low part of each action
   is read, consume, invalidate storage, write, set false or set true. -/
namespace Availability
set_option autoImplicit false

structure State where
  flags : Nat
  live : Nat
  deriving Inhabited

def clear (m i : Nat) := m ^^^ (m &&& 2^i)

def permitted (s : State) (op : Nat) : Bool :=
  op % 6 ≥ 2 || s.live.testBit (op / 6)

def applyOp (s : State) (op : Nat) : State :=
  let i := op / 6
  let k := op % 6
  let live := if k == 0 then s.live else if k ≤ 2 then clear s.live i else s.live ||| 2^i
  let flags := if k == 4 then clear s.flags i else if k == 5 then s.flags ||| 2^i else s.flags
  ⟨flags,live⟩

def run : List Nat → State → Option State
  | [], s => some s
  | op :: ops, s => if permitted s op then run ops (applyOp s op) else none

-- A certificate may forget an available slot. It must keep the branch flags exact.
def covers (fact actual : State) : Bool :=
  fact.flags == actual.flags && (fact.live &&& actual.live) == fact.live

theorem bits {a b : State} : covers a b = true ↔
    a.flags = b.flags ∧ ∀ i, a.live.testBit i = true → b.live.testBit i = true := by
  simp only [covers, Bool.and_eq_true, beq_iff_eq]
  constructor
  · rintro ⟨flags, h⟩
    refine ⟨flags, fun i live => ?_⟩
    have eq := congrArg (fun v : Nat => v.testBit i) h
    simpa [Nat.testBit_and,live] using eq
  · rintro ⟨flags, h⟩
    refine ⟨flags,Nat.eq_of_testBit_eq fun i => ?_⟩
    rw [Nat.testBit_and]
    cases h1 : a.live.testBit i
    · rfl
    · simp [h i h1]

theorem simulate {a b u : State} {ops : List Nat} (h : covers a b = true)
    (pass : run ops a = some u) : ∃ v, run ops b = some v ∧ covers u v = true := by
  induction ops generalizing a b with
  | nil => simp [run] at pass; subst u; exact ⟨b,rfl,h⟩
  | cons op ops ih =>
    simp only [run] at pass ⊢
    split at pass
    · rename_i ok
      obtain ⟨flags,alive⟩ := bits.mp h
      have good : permitted b op = true := by
        simp only [permitted,Bool.or_eq_true] at ok ⊢
        exact ok.imp_right (alive _)
      simp only [good, ite_true]
      refine ih (bits.mpr ⟨by simp [applyOp,flags],fun i => ?_⟩) pass
      have := alive i
      simp only [applyOp]
      split
      · exact this
      · split <;> simp only [clear,Nat.testBit_or,Nat.testBit_and,Nat.testBit_xor] <;> grind
    · contradiction

structure Block where
  guardSlot : Nat
  targets : List Nat
  actions : List Nat
  facts : List State
  deriving Inhabited

def next (b : Block) (s : State) : List Nat :=
  match b.targets with
  | [f,t] => if b.guardSlot == 0 then [f,t] else [if s.flags.testBit b.guardSlot then t else f]
  | js => js

abbrev Graph := Array Block

def admits (g : Graph) (i : Nat) (s : State) : Bool :=
  i < g.size && g[i]!.facts.any (covers · s)

def checked (g : Graph) (i : Nat) (s : State) : Bool :=
  match run g[i]!.actions s with
  | none => false
  | some u => (next g[i]! u).all (fun j => admits g j u)

def valid (g : Graph) (init : State) : Bool :=
  admits g 0 init && (List.range g.size).all fun i => g[i]!.facts.all (checked g i)

theorem extend {g : Graph} {init s : State} {i : Nat} (ok : valid g init = true)
    (here : admits g i s = true) : checked g i s = true := by
  simp only [valid, Bool.and_eq_true, List.all_eq_true, List.mem_range] at ok
  simp only [admits, Bool.and_eq_true, decide_eq_true_eq, List.any_eq_true] at here
  obtain ⟨hi, a, mem, h⟩ := here
  have step := ok.2 i hi a mem
  unfold checked at step ⊢
  split at step
  · contradiction
  next u hu =>
    obtain ⟨v,hv,sub⟩ := simulate h hu
    have eq : next g[i]! v = next g[i]! u := by simp [next, (bits.mp sub).1]
    rw [hv]
    simp only [eq,List.all_eq_true,admits,Bool.and_eq_true,List.any_eq_true] at step ⊢
    intro j hj
    obtain ⟨bound, w, hw, fits⟩ := step j hj
    obtain ⟨e1,l1⟩ := bits.mp fits
    obtain ⟨e2,l2⟩ := bits.mp sub
    exact ⟨bound,w,hw,bits.mpr ⟨e1.trans e2,fun i p => l2 i (l1 i p)⟩⟩

inductive Reach (g : Graph) (init : State) : Nat → State → Prop where
  | start : Reach g init 0 init
  | step {i j s t} : Reach g init i s → run g[i]!.actions s = some t →
      j ∈ next g[i]! t → Reach g init j t

theorem available {g : Graph} {init s : State} {i : Nat} (ok : valid g init = true)
    (path : Reach g init i s) : i < g.size ∧ ∃ t, run g[i]!.actions s = some t := by
  have here : admits g i s = true := by
    induction path with
    | start => exact (Bool.and_eq_true_iff.mp ok).1
    | @step i j s t _ runStep edge ih =>
      have step := extend ok ih
      simp only [checked,runStep,List.all_eq_true] at step
      exact step j edge
  refine ⟨of_decide_eq_true (Bool.and_eq_true_iff.mp here).1, ?_⟩
  have step := extend ok here
  unfold checked at step
  split at step
  · contradiction
  next t ht => exact ⟨t,ht⟩

#print axioms available

def numbers (s : String) : Option (List Nat) :=
  if s.isEmpty then some [] else (s.splitOn " ").mapM String.toNat?

def states : List Nat → Option (List State)
  | [] => some []
  | f :: m :: xs => (states xs).map (⟨f,m⟩ :: ·)
  | _ => none

def parse (s : String) : Option Block := do
  let [edges,ops,certs] := s.splitOn "," | none
  let slot :: targets ← numbers edges | none
  guard (slot == 0 || targets.length == 2)
  return ⟨slot, targets, ← numbers ops, ← states (← numbers certs)⟩

def check (line : String) : Option Bool := do
  let args :: blocks := line.splitOn ";" | none
  let init ← args.toNat?
  return valid (← blocks.mapM parse).toArray ⟨0,init⟩

end Availability

def main (args : List String) : IO Unit := do
  let [path,mode] := args | throw (IO.userError "expected file and mode")
  unless mode == "pass" || mode == "reject" do throw (IO.userError "unknown mode")
  let file ← IO.FS.Handle.mk path .read
  let mut count := 0
  repeat
    let line ← file.getLine
    if line.isEmpty then break
    let some ok := Availability.check line.trimAsciiEnd.toString
      | throw (IO.userError s!"malformed graph {count}")
    unless ok == (mode == "pass") do throw (IO.userError s!"unexpected verdict {count}")
    count := count + 1
  IO.println s!"{count} graphs {mode}"
