import Std

namespace PkgOrder

/-- Logical contents of the two BTreeMaps in Flags::render. Position is the
enumeration index. The tag records whether this insertion bypassed the cache. -/
structure Cell (F : Type) where
  flag : F
  pinned : Bool

structure State (K F : Type) where
  ordered : Nat → Option (Cell F)
  last : K → Option Nat

def empty : State K F := ⟨fun _ => none, fun _ => none⟩

def put [DecidableEq I] (map : I → A) (i : I) (v : A) : I → A :=
  fun j => if j = i then v else map j

def pinned (s : State K F) (i : Nat) : Option F := do
  let c ← s.ordered i
  if c.pinned then some c.flag else none

/-- A missing key denotes a linker control or a non-search flag inside a group.
The predecessor predicate is quantified universally: the safety of erasing an
ordinary duplicate must hold for either outcome of the Rust predecessor check. -/
structure Input (K F : Type) where
  flag : F
  key : Option K
  privateFlag : Bool
  search : Bool

def expected (e : Input K F) := if e.key.isNone then some e.flag else none

def append [DecidableEq K] (s : State K F) (p : Nat) (k : K) (f : F)
    (old : Option Nat) : State K F :=
  let kept := old.elim s.ordered (fun i => put s.ordered i none)
  ⟨put kept p (some ⟨f,false⟩), put s.last k (some p)⟩

def step [DecidableEq K] (s : State K F) (p : Nat) (e : Input K F)
    (movable : Nat → Bool) : State K F :=
  match e.key with
  | none => { s with ordered := put s.ordered p (some ⟨e.flag,true⟩) }
  | some k =>
    match s.last k with
    | some old =>
      if e.privateFlag then append s p k e.flag none
      else if e.search then s
      else append s p k e.flag (if movable old then some old else none)
    | none => append s p k e.flag none

structure Valid (s : State K F) (p : Nat) : Prop where
  fresh : ∀ i, p ≤ i → s.ordered i = none
  cached : ∀ k i, s.last k = some i → i < p ∧ pinned s i = none

private def Next (s t : State K F) (p : Nat) (value : Option F) :=
  Valid t (p+1) ∧ ∀ i, pinned t i = put (pinned s) p value i

private theorem appended [DecidableEq K] (s : State K F) (p : Nat) (k : K) (f : F)
    (old : Option Nat) (h : Valid s p)
    (erase : ∀ i, old = some i → pinned s i = none) :
    Next s (append s p k f old) p none := by
  have projected (i : Nat) : pinned (append s p k f old) i = put (pinned s) p none i := by
    by_cases hi : i = p
    · subst i; simp [append,pinned,put]
    · cases old with
      | none => simp [append,pinned,put,hi]
      | some j =>
        by_cases hij : i = j
        · subst j; simpa [append,pinned,put,hi] using (erase i rfl).symm
        · simp [append,pinned,put,hi,hij]
  refine ⟨⟨?_,?_⟩, projected⟩
  · intro i hi
    have ne : i ≠ p := by omega
    cases old with
    | none => simp [append,put,ne,h.fresh i (by omega)]
    | some j => simp [append,put,ne,h.fresh i (by omega)]
  · intro q i hit
    by_cases same : q = k
    · subst q
      have eq : p = i := by simpa [append,put] using hit
      subst i; simp [projected,put]
    · have prior := h.cached q i (by simpa [append,put,same] using hit)
      exact ⟨by omega, by simp [projected,put,show i ≠ p by omega,prior.2]⟩

theorem step_preserves [DecidableEq K] (s : State K F) (p : Nat) (e : Input K F)
    (movable : Nat → Bool) (h : Valid s p) :
    Next s (step s p e movable) p (expected e) := by
  cases key : e.key with
  | none =>
    simp only [step,key,expected,Option.isNone,ite_true]
    refine ⟨⟨?_,?_⟩,?_⟩
    · intro i hi; simp [put,show i ≠ p by omega,h.fresh i (by omega)]
    · intro q i hit
      have prior := h.cached q i hit
      exact ⟨by omega, by simpa [pinned,put,show i ≠ p by omega] using prior.2⟩
    · intro i; by_cases eq : i = p <;> simp [pinned,put,eq]
  | some k =>
    simp only [step,key,expected,Option.isNone,Bool.false_eq_true,ite_false]
    cases hit : s.last k with
    | none => exact appended _ _ _ _ _ h (by simp)
    | some j =>
      by_cases priv : e.privateFlag
      · simpa [priv] using appended s p k e.flag none h (by simp)
      · simp only [priv, Bool.false_eq_true,ite_false]
        by_cases search : e.search
        · simp only [search,ite_true]
          refine ⟨⟨fun i hi => h.fresh i (by omega),?_⟩,?_⟩
          · intro q i hq
            have hz := h.cached q i hq
            exact ⟨by omega,hz.2⟩
          · intro i; by_cases eq : i = p
            · subst i; simp [pinned,h.fresh p (by omega),put]
            · simp [put,eq]
        · simp only [search,Bool.false_eq_true,ite_false]
          apply appended _ _ _ _ _ h
          intro i hi
          split at hi
          · cases hi; exact (h.cached k j hit).2
          · contradiction

def run [DecidableEq K] (move : State K F → Input K F → Nat → Bool) (s : State K F) (p : Nat) :
    List (Input K F) → State K F
  | [] => s
  | e :: es => run move (step s p e (move s e)) (p+1) es

private theorem slots [DecidableEq K] (move : State K F → Input K F → Nat → Bool) (es : List (Input K F))
    (s : State K F) (p : Nat) (h : Valid s p) (i : Nat) :
    pinned (run move s p es) i =
      if i < p then pinned s i else es[i-p]?.bind expected := by
  induction es generalizing s p with
  | nil =>
    by_cases lt : i < p <;> simp [run,lt,pinned]
    simp [h.fresh i (by omega)]
  | cons e es ih =>
    have nxt := step_preserves s p e (move s e) h
    simp only [run,ih _ _ nxt.1,nxt.2]
    by_cases lt : i < p
    · simp [lt,show i < p+1 by omega,put,show i ≠ p by omega]
    · by_cases eq : i = p
      · subst i; simp [put]
      · have hs : i-p = (i-(p+1))+1 := by omega
        simp [lt,show ¬ i < p+1 by omega,hs]

/-- At every input index the actual ordered-map operations retain exactly the
protected projection, independently of old duplicate flags and their neighbours.
BTreeMap::into_values enumerates these indices in ascending order. -/
theorem indexed_linker_order [DecidableEq K] (es : List (Input K F))
    (move : State K F → Input K F → Nat → Bool) (i : Nat) :
    pinned (run move empty 0 es) i = es[i]?.bind expected := by
  simpa using slots move es empty 0 ⟨by simp [empty],by simp [empty]⟩ i

end PkgOrder
