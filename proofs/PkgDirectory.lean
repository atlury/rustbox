import PkgMetadata

namespace PkgDirectory
open PkgMetadata

/-- A pinned directory in search order. Entries retain getdents64 order. A
present leaf with no readable regular file is distinct from an absent leaf.
Search-only pins allow named reads and contribute no enumeration entries. -/
structure Dir where
  path : String
  entries : List (String × Option String)
  enumerable : Bool

/-- PKG_CONFIG_PATH precedes the selected personality paths. An explicitly set
PKG_CONFIG_LIBDIR replaces that list, including when its value is empty.
Each --with-path operand adds one directory to the personality. -/
def searchDirs (path : List Dir) (libdir : Option (List Dir)) (defaults additions : List Dir)
    (envOnly : Bool) := path ++ (if envOnly then [] else libdir.getD (defaults ++ additions))

abbrev Slot := Nat × String
structure File where
  slot : Slot
  path : String
  enumerable : Bool
  parsed : Option Package

def snapshot (dirs : List Dir) (seed : Bindings) (budget : Nat) : List File :=
  dirs.zipIdx.flatMap fun (d,i) => d.entries.filterMap fun (leaf,raw) =>
    if leaf.endsWith ".pc" then
      some ⟨(i,leaf), d.path ++ "/" ++ leaf, d.enumerable,
        raw.bind (fun s => (parse s (seed ++ [("pcfiledir",d.path)]) budget).map Prod.fst)⟩
    else none

private def components (s : String) := (s.splitOn "/").filter (fun c => c != "" && c != ".")

/-- The CLI has already validated the operand. A bare .pc filename denotes
the current directory. A path operand must match an explicitly pinned root. -/
def explicit (name : String) : Option (String × String) :=
  match (name.splitOn "/").reverse with
  | leaf :: p :: ps => some (String.intercalate "/" (p :: ps).reverse, leaf)
  | _ => if name.endsWith ".pc" then some (".",name) else none

def leaves (name root : String) (uninstalled : Bool) : List String :=
  match explicit name with
  | some (parent,leaf) =>
    if name.startsWith "/" == root.startsWith "/" && components parent == components root
    then [leaf] else []
  | none => (if uninstalled then [name ++ "-uninstalled.pc"] else []) ++ [name ++ ".pc"]

def slots (dirs : List Dir) (name : String) (uninstalled : Bool) : List Slot :=
  dirs.zipIdx.flatMap fun (d,i) => (leaves name d.path uninstalled).map (i, ·)

def idAt (fs : List File) (s : Slot) := fs.findIdx? (·.slot == s)

private def catalogAt (dirs : List Dir) (fs : List File) (uninstalled providers priv skipInternal : Bool) :
    PkgTraversal.Catalog Request :=
  let pkgs := fs.map fun f => ((f.slot.2.dropEnd 3).toString, f.parsed.getD {})
  let base := catalog pkgs priv skipInternal providers
  { base with
    direct := fun r => (slots dirs r.name uninstalled).filterMap (idAt fs)
    providers := fun r => if providers && (explicit r.name).isNone then
      (List.range fs.length).filter (fun i => (fs[i]?).any (·.enumerable)) else []
    versionOK := fun r i => (fs[i]?).any (fun f => f.parsed.isSome) && base.versionOK r i }

def selected (dirs : List Dir) (seed : Bindings) (budget : Nat) (uninstalled providers : Bool)
    (r : Request) : Option String := do
  let fs := snapshot dirs seed budget
  let id ← (catalogAt dirs fs uninstalled providers false false).database.lookup r
  return (← fs[id]?).path

/-- Interpret the fixed Rust suffix loop separately from the leaf specification.
The source check pins the loop through the call which reads the selected name. -/
private def suffixes := ["-uninstalled.pc", ".pc"]

private def probeLeaves (name root : String) (uninstalled : Bool) : List String :=
  let path := explicit name
  let eligible := path.all fun (parent,_) =>
    name.startsWith "/" == root.startsWith "/" && components parent == components root
  if eligible then suffixes.filterMap fun suffix =>
    if suffix.startsWith "-" && (path.isSome || !uninstalled) then none
    else some (path.elim (name ++ suffix) Prod.snd)
  else []

private def rustSuffixLoop :=
  "for suffix in [" ++ String.intercalate ", " (suffixes.map (fun s => "\"" ++ s ++ "\"")) ++ r#"] {
                if suffix.starts_with('-') && (explicit.is_some() || !self.uninstalled) {
                    continue;
                }
                let filename;
                let file = if let Some((_, f)) = explicit {
                    f
                } else {
                    filename = format!("{name}{suffix}");
                    &filename
                };
                if let Some(id) = self.load(dir, file, false)?"#

#guard (include_str "../applets/pkgconf/src/lib.rs").contains rustSuffixLoop

private theorem probeLeaves_eq (name root : String) (uninstalled : Bool) :
    probeLeaves name root uninstalled = leaves name root uninstalled := by
  cases hp : explicit name with
  | none => cases uninstalled <;> simp [leaves,probeLeaves,hp,suffixes] <;> rfl
  | some pair =>
    obtain ⟨parent,leaf⟩ := pair
    simp [leaves,probeLeaves,hp,suffixes]

/-- Operational lookup probes each root in turn. It stops issuing direct probes
at the first present leaf; version checking happens after this choice. -/
def firstRead (dirs : List Dir) (name : String) (uninstalled : Bool) (probe : Slot → Option Nat) :=
  dirs.zipIdx.findSome? fun (d,i) => (probeLeaves name d.path uninstalled).findSome? (fun leaf => probe (i,leaf))

theorem probes_in_order (dirs : List Dir) (name : String) (uninstalled : Bool) (probe : Slot → Option Nat) :
    firstRead dirs name uninstalled probe = ((slots dirs name uninstalled).filterMap probe).head? := by
  simp only [firstRead, probeLeaves_eq, slots, List.head?_filterMap]
  induction dirs.zipIdx with
  | nil => rfl
  | cons x xs ih =>
    obtain ⟨d,i⟩ := x
    simp only [List.flatMap_cons, List.findSome?_append, List.findSome?_map]
    cases h : (leaves name d.path uninstalled).findSome? (fun leaf => probe (i,leaf)) <;>
      simp [List.findSome?,Function.comp_def,h,ih]

theorem operational_lookup (dirs fs uninstalled providers priv skip r) :
    let c := catalogAt dirs fs uninstalled providers priv skip
    c.database.lookup r =
      match firstRead dirs r.name uninstalled (idAt fs) with
      | some id => if c.versionOK r id then some id else none
      | none => (c.providers r).find? (c.offerOK r) := by
  rw [probes_in_order]
  simp only [PkgTraversal.Catalog.database, catalogAt, PkgTraversal.choose]
  cases (slots dirs r.name uninstalled).filterMap (idAt fs) <;> rfl

/-- Once PKG_CONFIG_PATH supplies a direct file, changing defaults, additions
or PKG_CONFIG_LIBDIR cannot displace it. Version rejection remains terminal. -/
theorem path_shadows {path libdir defaults additions envOnly fs uninstalled providers priv skip r id}
    (h : firstRead path r.name uninstalled (idAt fs) = some id) :
    let dirs := searchDirs path libdir defaults additions envOnly
    let c := catalogAt dirs fs uninstalled providers priv skip
    c.database.lookup r = if c.versionOK r id then some id else none := by
  dsimp only
  rw [operational_lookup]
  unfold firstRead at h
  simp [firstRead,searchDirs,List.zipIdx_append,List.findSome?_append,h]

/-- An explicit file has exactly one eligible leaf per matching pin. Comparison
preserves absolute/relative paths and drops empty and dot components. -/
theorem explicit_slot {dirs name parent leaf uninstalled i file}
    (h : explicit name = some (parent,leaf)) :
    (i,file) ∈ slots dirs name uninstalled ↔ file = leaf ∧
      ∃ d, (d,i) ∈ dirs.zipIdx ∧ name.startsWith "/" = d.path.startsWith "/" ∧
        components parent = components d.path := by
  simp only [slots,List.mem_flatMap,List.mem_map]
  constructor
  · rintro ⟨⟨d,j⟩, hj, f, hf, he⟩
    cases he
    simp only [leaves,h] at hf
    split at hf
    next cond =>
      simp at hf cond
      exact ⟨hf,d,hj,cond⟩
    next => simp at hf
  · rintro ⟨rfl,d,hj,ha,hp⟩
    exact ⟨(d,i),hj,file,by simp [leaves,h,ha,hp],rfl⟩

/-- A missing prefix advances to the next pin. The first present direct file
decides the request even if unreadable, malformed or incompatible. -/
theorem first_direct {dirs fs uninstalled providers priv skip r pre slot rest id}
    (order : slots dirs r.name uninstalled = pre ++ slot :: rest)
    (absent : ∀ p ∈ pre, idAt fs p = none) (present : idAt fs slot = some id) :
    let c := catalogAt dirs fs uninstalled providers priv skip
    c.database.lookup r = if c.versionOK r id then some id else none := by
  have misses : pre.filterMap (idAt fs) = [] := List.filterMap_eq_nil_iff.mpr absent
  simp [PkgTraversal.Catalog.database, catalogAt, order, List.filterMap_append, misses, present,
    PkgTraversal.choose]

/-- The virtual lookup scans in the pinned directories' enumeration order.
A candidate wins exactly when it accepts the request and all earlier ones fail. -/
theorem first_provider {dirs fs uninstalled providers priv skip r id}
    (absent : ∀ p ∈ slots dirs r.name uninstalled, idAt fs p = none) :
    let c := catalogAt dirs fs uninstalled providers priv skip
    c.database.lookup r = some id ↔ c.offerOK r id = true ∧
      ∃ pre post, c.providers r = pre ++ id :: post ∧ ∀ j ∈ pre, c.offerOK r j = false := by
  apply Iff.trans (PkgTraversal.lookup_correct _ _ _)
  simp only [PkgTraversal.Catalog.matches, catalogAt,
    List.filterMap_eq_nil_iff.mpr absent]

/-- The graph theorem now obtains its lookup decisions from the directory
snapshot. IDs refer to the same physical slots for versions, edges and conflicts. -/
theorem directory_graph (dirs seed budget uninstalled providers priv skip depth roots out) :
    let c := catalogAt dirs (snapshot dirs seed budget) uninstalled providers priv skip
    PkgTraversal.resolve c.database depth roots = some out ↔
      ((∀ r ∈ roots, ∃ id, c.matches r id) ∧
       (∀ p, PkgTraversal.Selected c.database depth roots p →
         (∀ r ∈ c.needs p, ∃ id, c.matches r id) ∧
         (∀ q, PkgTraversal.Selected c.database depth roots q → c.conflicts p q = false))) ∧
        out = PkgTraversal.visited c.database depth roots := PkgTraversal.catalog_correct _ _ _ _

end PkgDirectory
