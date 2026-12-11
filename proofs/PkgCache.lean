import PkgBudget
import PkgDirectory

namespace PkgCache
open PkgDirectory (Slot)
open PkgBudget (step graphLimit)

/-- Entries below are the physical files. Production indices 0 and 1 are
reserved for the two builtin packages. Every other key is (pin index, leaf). -/
structure State where
  files : List Slot := []
  left : Nat := graphLimit
  deriving Inhabited

inductive Disk
  | absent
  | file (scan : Bool) (chunks charges : List Nat) (valid : Bool)

def event : Disk → PkgBudget.Event
  | .absent => .miss
  | .file scan chunks charges valid => .file scan chunks charges valid

def cached (reuse : Bool) (s : State) (k : Slot) :=
  if reuse then s.files.idxOf? k else none

/-- A loaded entry, an absent/skipped candidate, or a terminal failure. A cold
read is charged even when the parsed entry cannot be retained. -/
inductive Answer | found (index : Nat) | skipped | failed deriving DecidableEq
def load (reuse : Bool) (k : Slot) (d : Disk) (s : State) : Answer × State :=
  match cached reuse s k with
  | some i => (.found (2+i),s)
  | none =>
    let (ok,left) := step (event d) s.left
    match ok with
    | some true =>
      if s.files.length + 2 < 1024 then
        (.found (2+s.files.length),⟨s.files ++ [k],left⟩)
      else (.failed,{s with left})
    | some false => (.skipped,{s with left})
    | none => (.failed,{s with left})

theorem hit_iff (reuse : Bool) (s : State) (k : Slot) :
    (cached reuse s k).isSome = true ↔ reuse = true ∧ k ∈ s.files := by
  cases reuse <;> simp [cached,List.idxOf?]

theorem hit_preserves {s k i} (d : Disk) (h : cached true s k = some i) :
    load true k d s = (.found (2+i),s) := by simp [load,h]

theorem retain_once {s k d index t} (h : load true k d s = (.found index,t)) :
    ∀ d', load true k d' t = (.found index,t) := by
  intro d'
  unfold load at h
  cases hc : cached true s k with
  | some i =>
    simp [hc] at h
    obtain ⟨rfl,rfl⟩ := h
    exact hit_preserves d' hc
  | none =>
    cases hb : step (event d) s.left with
    | mk ok remaining =>
      cases ok with
      | none => simp [hc,hb] at h
      | some b =>
        cases b with
        | false => simp [hc,hb] at h
        | true =>
          by_cases fits : s.files.length + 2 < 1024
          · simp [hc,hb,fits] at h
            obtain ⟨rfl,rfl⟩ := h
            apply hit_preserves
            change s.files.findIdx? (fun x => x == k) = none at hc
            simp [cached,List.idxOf?,List.findIdx?_append,hc]
          · simp [hc,hb,fits] at h

theorem distinct_keys (s : State) (k : Slot) (d : Disk) (h : s.files.Nodup) :
    (load true k d s).2.files.Nodup := by
  cases hc : cached true s k with
  | some i => simpa [load,hc] using h
  | none =>
    have absent : k ∉ s.files := by
      intro hk
      have := (hit_iff true s k).2 ⟨rfl,hk⟩
      simp [hc] at this
    cases hb : step (event d) s.left with
    | mk ok left =>
      cases ok with
      | none => simpa [load,hc,hb] using h
      | some b =>
        cases b <;> simp [load,hc,hb,h] <;> split <;> simp [List.Nodup,List.pairwise_append] at * <;> grind

/-- When caching is on, two physical indices identifying the same file
must agree. With caching off the ancestor guard compares file keys instead. -/
theorem ancestor_identity {s : State} (distinct : s.files.Nodup) (i j : Fin s.files.length) :
    i = j ↔ s.files[i] = s.files[j] := by
  constructor
  · rintro rfl; rfl
  · intro he; exact Fin.ext (distinct.getElem_inj.mp he)

theorem cold_result (s : State) (k : Slot) (d : Disk) :
    (load false k d s).2.left = (step (event d) s.left).2 ∧
    ((load false k d s).1 = .found (2+s.files.length) ↔
      (step (event d) s.left).1 = some true ∧ s.files.length+2 < 1024) := by
  cases hb : step (event d) s.left with
  | mk ok left =>
    cases ok with
    | none => simp [load,cached,hb]
    | some b => cases b <;> simp [load,cached,hb] <;> split <;> simp_all

structure Trace where
  reads : List Slot
  result : Option (List (Option Nat) × State)

def Trace.answers (trace : Trace) := trace.result.map fun (ids,_) => ids.map Option.isSome

/-- Preserve even the last attempted read in the diagnostic trace. -/
def run (reuse : Bool) : List (Slot × Disk) → State → Trace
  | [], s => ⟨[], some ([],s)⟩
  | (k,d) :: rest, s =>
    let (answer,t) := load reuse k d s
    let reads := if (cached reuse s k).isSome then [] else [k]
    match answer with
    | .failed => ⟨reads,none⟩
    | _ =>
      let next := run reuse rest t
      let id := match answer with | .found i => some i | _ => none
      ⟨reads ++ next.reads, (fun (ids,u) => (id :: ids,u)) <$> next.result⟩

/-- Discovery publishes the IDs of admitted entries only after a complete
scan. Even an empty catalog is retained for subsequent virtual lookups. -/
def discover (reuse : Bool) (entries : List (Slot × Disk)) (prior : Option (List Nat)) (s : State) :
    List Slot × Option (List Nat × State) :=
  match prior with
  | some ids => ([],some (ids,s))
  | none =>
    let scanned := run reuse entries s
    (scanned.reads, scanned.result.map fun (ids,t) => (ids.reduceOption,t))

theorem catalog_reuse {reuse entries prior s ids t}
    (h : (discover reuse entries prior s).2 = some (ids,t)) (other : List (Slot × Disk)) :
    discover reuse other (some ids) t = ([], (discover reuse entries prior s).2) := by rw [h]; rfl

/-- Physical file numbers are independent of dependency object identities.
A direct lookup by package ID can reuse the most recently registered object;
an uninstalled spelling registers a new object. Paths and providers are detached. -/
inductive Lookup | named | uninstalled | detached deriving DecidableEq, Repr
abbrev Edge := Nat × Nat
structure Matches where
  edges : List (Edge × Nat) := []
  names : List (Nat × Nat) := []
  deriving Inhabited

def bindEdge (s : Matches) (e : Edge) (file : Nat) (kind : Lookup) : Option (Nat × Matches) := do
  if let some obj := s.edges.lookup e then return (obj,s)
  let fresh := s.edges.length+1
  if fresh > 65536 then none else
    let obj := if kind == .named then (s.names.lookup file).getD fresh else fresh
    let names := if kind == .detached then s.names else (file,obj)::s.names
    return (obj,⟨(e,obj)::s.edges,names⟩)

theorem bound_edge_stable {s e f kind obj t} (h : bindEdge s e f kind = some (obj,t)) :
    ∀ g k, bindEdge t e g k = some (obj,t) := by
  intro g k
  cases he : s.edges.lookup e with
  | some n => simp [bindEdge,he] at h; obtain ⟨rfl,rfl⟩ := h; simp [bindEdge,he]
  | none =>
    by_cases limit : s.edges.length+1 > 65536
    · simp [bindEdge,he,limit] at h
    · simp [bindEdge,he,limit] at h
      obtain ⟨rfl,rfl⟩ := h
      simp [bindEdge]

theorem prior_edges_preserved {s e f k o t old n}
    (prior : s.edges.lookup old = some n) (h : bindEdge s e f k = some (o,t)) :
    t.edges.lookup old = some n := by
  cases he : s.edges.lookup e with
  | some j => simp [bindEdge,he] at h; exact h.2 ▸ prior
  | none =>
    have different : old ≠ e := by rintro rfl; simp [he] at prior
    by_cases limit : s.edges.length+1 > 65536
    · simp [bindEdge,he,limit] at h
    · simp [bindEdge,he,limit] at h
      rw [← h.2]
      simp [List.lookup_cons,beq_eq_false_iff_ne.mpr different,prior]

theorem new_edge {s e f kind} (miss : s.edges.lookup e = none) :
    (bindEdge s e f kind).isSome = true ↔ s.edges.length < 65536 := by
  simp [bindEdge,miss]; omega

theorem detached_preserves_names {s e f obj t}
    (h : bindEdge s e f .detached = some (obj,t)) : t.names = s.names := by
  cases he : s.edges.lookup e with
  | some n => simp [bindEdge,he] at h; exact h.2 ▸ rfl
  | none =>
    by_cases limit : s.edges.length+1 > 65536
    · simp [bindEdge,he,limit] at h
    · simp [bindEdge,he,limit] at h; exact h.2 ▸ rfl

/-- Ordered audit visits for a bounded, cached query, after package selection.
The parent object and each dependency's declaration index identify the edge. -/
def bounded (needs : Nat → List (Nat × Lookup)) :
    Nat → List Nat → Nat → List (Nat × Lookup) → StateT Matches Option (List Nat)
  | 0, _, _, _ => pure []
  | depth+1, active, parent, requests => do
    let mut visits := []
    for ((file,kind),i) in requests.zipIdx do
      let (obj,t) ← liftM (bindEdge (← get) (parent,i) file kind)
      set t
      if obj ∉ active then
        visits := visits ++ [file] ++ (← bounded needs depth (obj::active) obj (needs file))
    return visits

/-- A probe happens before the ancestor check. A fresh object has no matching
ancestor in pkgconf's cache. With an explicit depth, its children may therefore
be visited again down to the bound. The flag here denotes an audited visit. -/
def route (stable : Nat → Bool) (edges : Nat → List Nat) : Nat → List Nat → Nat → List (Nat × Bool)
  | 0, _, _ => []
  | fuel+1, ancestors, root =>
    if stable root && root ∈ ancestors then [(root,false)] else
      (root,true) :: (edges root).flatMap (route stable edges fuel (root :: ancestors))

theorem visits_eq_walk (edges : Nat → List Nat) (fuel : Nat) (ancestors : List Nat) (root : Nat) :
    ((route (fun _ => true) edges fuel ancestors root).filterMap fun (n,visit) => if visit then some n else none)
      = PkgTraversal.walk edges fuel ancestors root := by
  induction fuel generalizing ancestors root with
  | zero => simp [route,PkgTraversal.walk]
  | succ n ih =>
    by_cases seen : root ∈ ancestors
    · simp [route,PkgTraversal.walk,seen]
    · simp [route,PkgTraversal.walk,seen,List.filterMap_flatMap,ih]

/-- For uncached bounded queries every route of fewer than fuel edges is
visited, including repeated nodes. Concatenation preserves sibling order. -/
def levels (edges : Nat → List Nat) : Nat → Nat → List Nat
  | 0, _ => []
  | n+1, root => root :: (edges root).flatMap (levels edges n)

theorem fresh_routes (edges : Nat → List Nat) (fuel : Nat) (ancestors : List Nat) (root : Nat) :
    route (fun _ => false) edges fuel ancestors root = (levels edges fuel root).map (·,true) := by
  induction fuel generalizing ancestors root with
  | zero => rfl
  | succ n ih => simp [route,levels,List.map_flatMap]; congr 1; funext a; exact ih _ a

end PkgCache
