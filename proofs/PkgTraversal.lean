import Std

namespace PkgTraversal

/-- The caller supplies public edges followed by the enabled private edges in
declaration order. The active path is local to a route: diamonds are visited
on each route and a back edge terminates only its own route. -/
def walk (edges : Nat → List Nat) : Nat → List Nat → Nat → List Nat
  | 0, _, _ => []
  | fuel + 1, active, root =>
    if root ∈ active then [] else
      root :: (edges root).flatMap (walk edges fuel (root :: active))

/-- Declarative bounded simple-path reachability. -/
inductive Reach (edges : Nat → List Nat) : Nat → List Nat → Nat → Nat → Prop
  | here {n active r} : r ∉ active → Reach edges (n+1) active r r
  | step {n active r c v} : r ∉ active → c ∈ edges r →
      Reach edges n (r :: active) c v → Reach edges (n+1) active r v

theorem sound_complete (edges : Nat → List Nat) (fuel : Nat) (active : List Nat) (r v : Nat) :
    v ∈ walk edges fuel active r ↔ Reach edges fuel active r v := by
  induction fuel generalizing active r v with
  | zero =>
    constructor
    · simp [walk]
    · intro h; cases h
  | succ n ih =>
    constructor
    · intro h
      by_cases seen : r ∈ active
      · simp [walk, seen] at h
      · simp only [walk, ite_eq_right seen, List.mem_cons, List.mem_flatMap] at h
        rcases h with h | ⟨c, hc, hv⟩
        · subst v; exact .here seen
        · exact .step seen hc ((ih _ _ _).mp hv)
    · intro h
      cases h with
      | here h => simp [walk, h]
      | step h hc hv =>
        simp only [walk, ite_eq_right h, List.mem_cons, List.mem_flatMap]
        exact Or.inr ⟨_, hc, (ih _ _ _).mpr hv⟩

theorem forest_sound_complete (edges : Nat → List Nat) (fuel : Nat) (roots : List Nat) (v : Nat) :
    v ∈ roots.flatMap (walk edges fuel []) ↔ ∃ r ∈ roots, Reach edges fuel [] r v := by
  simp [List.mem_flatMap, sound_complete]


/-- A query on a fixed package database. The lookup may fail, including when
a direct name has the wrong version. 'needs' already selects the requested
public/private profile. Conflict declarations are tested over selected IDs. -/
structure Database (Request : Type) where
  lookup : Request → Option Nat
  needs : Nat → List Request
  conflicts : Nat → Nat → Bool

def children (db : Database R) (p : Nat) : List Nat := (db.needs p).filterMap db.lookup

def visited (db : Database R) (fuel : Nat) (roots : List R) : List Nat :=
  (roots.filterMap db.lookup).flatMap (walk (children db) fuel [])

/-- A missing dependency is an error even when its ID would not be emitted
at the traversal depth boundary. Checking all edge requests retains this fact. -/
def acceptsGraph (db : Database R) (fuel : Nat) (roots : List R) : Bool :=
  let ids := visited db fuel roots
  roots.all (fun r => (db.lookup r).isSome) &&
    ids.all (fun p => (db.needs p).all (fun r => (db.lookup r).isSome) &&
      ids.all (fun q => !db.conflicts p q))

def Selected (db : Database R) (fuel : Nat) (roots : List R) (p : Nat) : Prop :=
  ∃ r ∈ roots, ∃ id, db.lookup r = some id ∧ Reach (children db) fuel [] id p

theorem visited_iff (db : Database R) (fuel : Nat) (roots : List R) (p : Nat) :
    p ∈ visited db fuel roots ↔ Selected db fuel roots p := by
  simp only [visited, forest_sound_complete, List.mem_filterMap, Selected]
  constructor
  · rintro ⟨id, ⟨r, h, hr⟩, hp⟩
    exact ⟨r, h, id, hr, hp⟩
  · rintro ⟨r, h, id, hr, hp⟩
    exact ⟨id, ⟨r,h,hr⟩,hp⟩

/-- Whole dependency-graph acceptance on a fixed database. The right side
uses inductive paths rather than the output of the executable model. -/
theorem graph_sound_complete (db : Database R) (fuel : Nat) (roots : List R) :
    acceptsGraph db fuel roots = true ↔
      (∀ r ∈ roots, ∃ id, db.lookup r = some id) ∧
      (∀ p, Selected db fuel roots p →
        (∀ r ∈ db.needs p, ∃ id, db.lookup r = some id) ∧
        (∀ q, Selected db fuel roots q → db.conflicts p q = false)) := by
  simp [acceptsGraph, List.all_eq_true, Option.isSome_iff_exists, visited_iff]

/-- The first present direct entry shadows lower-priority files, including
when it cannot satisfy the requested version. Providers are considered only
after every eligible direct lookup missed. Directory errors are handled by
the I/O layer before a candidate set reaches this specification. -/
def choose (direct providers : List Nat) (versionOK offerOK : Nat → Bool) : Option Nat :=
  match direct with
  | p :: _ => if versionOK p then some p else none
  | [] => providers.find? offerOK

/-- The parsed search directories supply the present direct entries and
the catalog of provider entries in search order. A failed direct constraint
shadows every provider and every lower-priority direct file. -/
structure Catalog (R : Type) where
  direct : R → List Nat
  providers : R → List Nat
  versionOK : R → Nat → Bool
  offerOK : R → Nat → Bool
  needs : Nat → List R
  conflicts : Nat → Nat → Bool

def Catalog.database (c : Catalog R) : Database R where
  lookup r := choose (c.direct r) (c.providers r) (c.versionOK r) (c.offerOK r)
  needs := c.needs
  conflicts := c.conflicts

def Catalog.matches (c : Catalog R) (r : R) (id : Nat) : Prop :=
  match c.direct r with
  | p :: _ => c.versionOK r p = true ∧ p = id
  | [] => c.offerOK r id = true ∧ ∃ pre post, c.providers r = pre ++ id :: post ∧
      ∀ q ∈ pre, c.offerOK r q = false

theorem lookup_correct (c : Catalog R) (r : R) (p : Nat) :
    c.database.lookup r = some p ↔ c.matches r p := by
  cases h : c.direct r with
  | nil => simp [Catalog.database, Catalog.matches, choose, h, List.find?_eq_some_iff_append]
  | cons first rest =>
    cases hv : c.versionOK r first <;> simp [Catalog.database, Catalog.matches, choose, h, hv]

/-- Evaluate requests left to right, returning the first lookup failure. -/
private def collect (f : α → Option (List β)) : List α → Option (List β)
  | [] => some []
  | a :: rest => do
    let head ← f a
    let tail ← collect f rest
    pure (head ++ tail)

private theorem collect_spec (f : α → Option (List β)) (emit : α → List β)
    (ok : α → Prop) (hf : ∀ a v, f a = some v ↔ ok a ∧ v = emit a)
    (requests : List α) (out : List β) :
    collect f requests = some out ↔ (∀ a ∈ requests, ok a) ∧ out = requests.flatMap emit := by
  induction requests generalizing out with
  | nil => simp [collect, eq_comm]
  | cons a rest ih =>
    constructor
    · intro h
      cases ha : f a with
      | none => simp [collect, ha] at h
      | some head =>
        cases hr : collect f rest with
        | none => simp [collect, ha, hr] at h
        | some tail =>
          obtain ⟨ka, rfl⟩ := (hf a head).mp ha
          obtain ⟨kr, rfl⟩ := (ih tail).mp hr
          exact ⟨by simpa using And.intro ka kr, by simpa [collect, ha, hr, eq_comm] using h⟩
    · rintro ⟨ks, rfl⟩
      have ka := ks a (by simp)
      have kr : ∀ b ∈ rest, ok b := fun b hb => ks b (by simp [hb])
      simp [collect, (hf _ _).mpr ⟨ka,rfl⟩, (ih _).mpr ⟨kr,rfl⟩]

/-- Like Graph::visit, perform lookup even at a depth boundary. Only a
successful lookup may close a cycle or emit an empty trace at zero fuel. -/
def resolveRoute (db : Database R) : Nat → List Nat → R → Option (List Nat)
  | 0, _, request => (db.lookup request).map fun _ => []
  | n+1, active, request => do
    let p ← db.lookup request
    if p ∈ active then return []
    let rest ← collect (resolveRoute db n (p :: active)) (db.needs p)
    return p :: rest

private def emits (db : Database R) (fuel : Nat) (active : List Nat) (r : R) :=
  (db.lookup r).toList.flatMap (walk (children db) fuel active)

private def hasDeps (db : Database R) (p : Nat) := ∀ r ∈ db.needs p, (db.lookup r).isSome = true

private theorem trace_children (db : Database R) (n : Nat) (active : List Nat) (rs : List R) :
    rs.flatMap (emits db n active) =
      (rs.filterMap db.lookup).flatMap (walk (children db) n active) := by
  induction rs with
  | nil => rfl
  | cons r rs ih => cases h : db.lookup r <;> simp [emits, h, ih]

theorem route_correct (db : Database R) (fuel : Nat) (active : List Nat) (r : R) (out : List Nat) :
    resolveRoute db fuel active r = some out ↔
      ((db.lookup r).isSome = true ∧ ∀ p ∈ emits db fuel active r, hasDeps db p) ∧
      out = emits db fuel active r := by
  induction fuel generalizing active r out with
  | zero => cases h : db.lookup r <;> simp [resolveRoute, emits, walk, h, eq_comm]
  | succ n ih =>
    cases h : db.lookup r with
    | none => simp [resolveRoute, emits, h]
    | some p =>
      by_cases seen : p ∈ active
      · simp [resolveRoute, emits, h, walk, seen, eq_comm]
      · let rs := db.needs p
        let emit := emits db n (p :: active)
        let ok := fun q => (db.lookup q).isSome = true ∧ ∀ v ∈ emit q, hasDeps db v
        have cert := collect_spec _ emit ok (ih (p :: active)) rs
        have valid : (∀ q ∈ rs, ok q) ↔
            hasDeps db p ∧ ∀ v ∈ rs.flatMap emit, hasDeps db v := by
          simp only [ok, List.mem_flatMap, hasDeps, rs]
          grind
        have trace : emits db (n+1) active r = p :: rs.flatMap emit := by
          simp [emits, h, walk, seen, rs, emit, trace_children, children]
        have unfoldRoute : resolveRoute db (n+1) active r =
            (collect (resolveRoute db n (p :: active)) rs).map (p :: ·) := by
          simp [resolveRoute, h, seen, rs, Option.map_eq_bind, Function.comp_def]
        rw [trace, unfoldRoute]
        cases hc : collect (resolveRoute db n (p :: active)) rs with
        | none =>
          have bad : ¬ (∀ q ∈ rs, ok q) := by
            intro good
            have := (cert _).mpr ⟨good,rfl⟩
            simp [hc] at this
          have broken := fun hv => bad (valid.mpr hv)
          simp only [Option.map_none, reduceCtorEq, Option.isSome_some, true_and,
            List.forall_mem_cons, false_iff]
          exact fun h => broken h.1
        | some tail =>
          obtain ⟨good, rfl⟩ := (cert tail).mp hc
          obtain ⟨hp, hv⟩ := valid.mp good
          simp only [Option.map_some, Option.some.injEq, Option.isSome_some,
            List.forall_mem_cons, hp, true_and]
          exact ⟨fun e => ⟨hv, e.symm⟩, fun h => h.2.symm⟩

/-- Run the ordered, failure-aware traversal on every root, then reject
a conflict between any two visits. -/
def resolve (db : Database R) (fuel : Nat) (roots : List R) : Option (List Nat) := do
  let trace ← collect (resolveRoute db fuel []) roots
  if trace.all (fun p => trace.all (fun q => !db.conflicts p q)) then
    return trace
  else none

/-- The resolver returns exactly the declared visit order whenever all
reachable requirements and conflict checks succeed. Includes empty roots,
cycles, repeated edges, and unresolved requests at the depth boundary. -/
theorem resolver_correct (db : Database R) (fuel : Nat) (roots : List R) (out : List Nat) :
    resolve db fuel roots = some out ↔ acceptsGraph db fuel roots = true ∧ out = visited db fuel roots := by
  let trace := visited db fuel roots
  have ht : roots.flatMap (emits db fuel []) = trace := trace_children db fuel [] roots
  let ok := fun r => (db.lookup r).isSome = true ∧ ∀ p ∈ emits db fuel [] r, hasDeps db p
  have cert := collect_spec _ _ ok (route_correct db fuel []) roots
  have valid : (∀ r ∈ roots, ok r) ↔
      (∀ r ∈ roots, (db.lookup r).isSome = true) ∧ ∀ p ∈ trace, hasDeps db p := by
    rw [← ht]
    simp only [ok, List.mem_flatMap]
    grind
  have sat : acceptsGraph db fuel roots = true ↔
      (∀ r ∈ roots, ok r) ∧ trace.all (fun p => trace.all (fun q => !db.conflicts p q)) = true := by
    rw [valid]
    simp only [acceptsGraph, Bool.and_eq_true, List.all_eq_true, hasDeps, trace]
    constructor
    · rintro ⟨hr, hall⟩
      exact ⟨⟨hr, fun p hp => (hall p hp).1⟩, fun p hp => (hall p hp).2⟩
    · rintro ⟨⟨hr, hd⟩, hc⟩
      exact ⟨hr, fun p hp => ⟨hd p hp, hc p hp⟩⟩
  rw [sat]
  cases hc : collect (resolveRoute db fuel []) roots with
  | none =>
    have bad : ¬ ∀ r ∈ roots, ok r := fun hk => by
      have := (cert _).mpr ⟨hk, rfl⟩
      simp [hc] at this
    simp [resolve, hc, bad]
  | some v =>
    obtain ⟨good, heq⟩ := (cert v).mp hc
    rw [ht] at heq
    subst v
    unfold resolve
    rw [hc]
    let clear := trace.all (fun p => trace.all (fun q => !db.conflicts p q))
    change (if clear then some trace else none) = some out ↔
      ((∀ r ∈ roots, ok r) ∧ clear = true) ∧ out = trace
    by_cases accepted : clear = true
    · rw [ite_eq_left accepted, Option.some.injEq]
      exact ⟨fun e => ⟨⟨good, accepted⟩, e.symm⟩, fun h => h.2.symm⟩
    · rw [ite_eq_right accepted]
      simp [accepted]

/-- Compose priority lookup, dependency traversal and conflict rejection.
For every successful query, the trace is fixed by the enabled ordered edges. -/
theorem catalog_correct (c : Catalog R) (fuel : Nat) (roots : List R) (out : List Nat) :
    resolve c.database fuel roots = some out ↔
      ((∀ r ∈ roots, ∃ id, c.matches r id) ∧
       (∀ p, Selected c.database fuel roots p →
         (∀ r ∈ c.needs p, ∃ id, c.matches r id) ∧
         (∀ q, Selected c.database fuel roots q → c.conflicts p q = false))) ∧
      out = visited c.database fuel roots := by
  rw [resolver_correct, graph_sound_complete]
  simp only [lookup_correct]
  rfl

end PkgTraversal
