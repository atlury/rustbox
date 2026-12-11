import PkgMetadata

namespace PkgBudget

def fileLimit := 2^20
def graphLimit := 16 * fileLimit

/-- The reader charges a successful read before checking the per-file limit.
On a file error the bytes already read remain charged. -/
def readChunks (limit : Nat) : List Nat → Nat → Nat → Bool × Nat
  | [], _, left => (true,left)
  | n :: ns, seen, left =>
    if n > left then (false,0)
    else if seen + n > limit then (false,left-n)
    else readChunks limit ns (seen+n) (left-n)

theorem read_exact (limit : Nat) (ns : List Nat) (seen left : Nat) (h : seen ≤ limit) :
    (readChunks limit ns seen left).1 = true ↔
      ns.sum ≤ left ∧ seen + ns.sum ≤ limit := by
  induction ns generalizing seen left with
  | nil => simp [readChunks,h]
  | cons n ns ih =>
    simp only [readChunks,List.sum_cons]
    split <;> rename_i h₁
    · simp; omega
    · split <;> rename_i h₂
      · simp; omega
      · rw [ih _ _ (by omega)]; omega

theorem read_balance (limit : Nat) (ns : List Nat) (seen left : Nat)
    (h : (readChunks limit ns seen left).1 = true) :
    (readChunks limit ns seen left).2 + ns.sum = left := by
  induction ns generalizing seen left with
  | nil => simp [readChunks]
  | cons n ns ih =>
    simp only [readChunks] at h ⊢
    by_cases h₁ : n > left
    · simp [h₁] at h
    by_cases h₂ : seen+n > limit
    · simp [h₁,h₂] at h
    simp [h₁,h₂] at h ⊢
    have := ih _ _ h
    omega

theorem read_monotone (limit : Nat) (ns : List Nat) (seen left : Nat) :
    (readChunks limit ns seen left).2 ≤ left := by
  induction ns generalizing seen left with
  | nil => simp [readChunks]
  | cons n ns ih =>
    simp only [readChunks]
    split
    · exact Nat.zero_le _
    · split
      · exact Nat.sub_le ..
      · exact Nat.le_trans (ih _ _) (Nat.sub_le ..)

/-- Charges in parser order, ending at the first parser error or completion.
The list includes copied definitions and UTF-8 fragments appended on expansion. -/
def charge : List Nat → Nat → Bool × Nat
  | [], left => (true,left)
  | n :: ns, left => if n > left then (false,0) else charge ns (left-n)

theorem charge_sum (ns : List Nat) (left : Nat) :
    charge ns left = (decide (ns.sum ≤ left),left-ns.sum) := by
  induction ns generalizing left with
  | nil => simp [charge]
  | cons n ns ih =>
    simp only [charge,List.sum_cons]
    split
    · have : ¬ n + ns.sum ≤ left := by omega
      simp [this,Nat.sub_eq_zero_of_le (by omega : left ≤ n + ns.sum)]
    · rw [ih]
      have he : ns.sum ≤ left-n ↔ n + ns.sum ≤ left := by omega
      simp [he,Nat.sub_sub] <;> rfl

/-- A local parse may spend only the allowance lent by the graph. Return the
unused part on both success and error, including a locally exhausted scan. -/
def parseWindow (cap left : Nat) (ns : List Nat) : Bool × Nat :=
  let allowance := min cap left
  let (ok,unused) := charge ns allowance
  (ok,left-(allowance-unused))

theorem window_exact (cap left : Nat) (ns : List Nat) :
    parseWindow cap left ns =
      (decide (ns.sum ≤ min cap left), left - min cap ns.sum) := by
  simp only [parseWindow,charge_sum]
  congr 1
  omega

/-- On the two supported 64-bit targets a pair of Rust Strings occupies 48
bytes. The graph charges both inline headers and the copied key/value bytes
for each command-line or environment definition installed in a package. -/
def definitionCost (defs : PkgMetadata.Bindings) :=
  (defs.map fun (k,v) => 48 + k.utf8ByteSize + v.utf8ByteSize).sum

/-- Graph-field parsing of a named, readable UTF-8 file, with prepared seed
bindings (including pcfiledir). Only the copied definitions are debited here. -/
def parseNamed (raw : String) (defs seed : PkgMetadata.Bindings) (left : Nat) :
    Option (PkgMetadata.Package × PkgMetadata.State) :=
  let initial := raw.utf8ByteSize + definitionCost defs
  if raw.utf8ByteSize > fileLimit || initial > left then none else
    PkgMetadata.parseCharged raw seed (left-initial)

theorem named_balance {raw defs seed left p t} (h : parseNamed raw defs seed left = some (p,t)) :
    PkgMetadata.Fields (PkgMetadata.source raw).defs seed (PkgMetadata.source raw).fields {} p ∧
    raw.utf8ByteSize + definitionCost defs + t.left ≤ left := by
  unfold parseNamed at h
  dsimp only at h
  split at h
  · contradiction
  · rename_i fits
    simp at fits
    obtain ⟨hf,hb⟩ := PkgMetadata.parseCharged_sound h
    exact ⟨hf,by omega⟩

inductive Event
  | hit
  | miss
  | file (scan : Bool) (chunks charges : List Nat) (valid : Bool)
  deriving Repr

/-- An accepted file (true), an absent or skipped candidate (false), or a
terminal load error (none). Missing direct probes can advance to a later pin. -/
def step (e : Event) (left : Nat) : Option Bool × Nat :=
  match e with
  | .hit => (some true,left)
  | .miss => (some false,left)
  | .file scan chunks charges valid =>
    let (read,remaining) := readChunks fileLimit chunks 0 left
    let (parsed,rest) := if read then
        parseWindow (if scan then fileLimit else remaining) remaining charges
      else (false,remaining)
    ((if parsed && valid then some true else if scan && rest != 0 then some false else none),rest)

theorem step_monotone (e : Event) (left : Nat) : (step e left).2 ≤ left := by
  cases e with
  | hit | miss => exact Nat.le_refl left
  | file scan chunks charges valid =>
    have h := read_monotone fileLimit chunks 0 left
    unfold step
    cases he : readChunks fileLimit chunks 0 left with
    | mk ok rem =>
      simp only [he] at h
      cases ok <;> simp [he,window_exact] <;> omega

/-- A valid named file loads exactly when both its input and all expansion
charges fit. Successful reads of the same bytes have the same cost under any
chunking. A scan can impose the additional local expansion ceiling. -/
theorem load_exact (scan : Bool) (chunks charges : List Nat) (left : Nat) :
    (step (.file scan chunks charges true) left).1 = some true ↔
      chunks.sum ≤ fileLimit ∧ chunks.sum + charges.sum ≤ left ∧
      (scan = true → charges.sum ≤ fileLimit) := by
  have hr := read_exact fileLimit chunks 0 left (Nat.zero_le _)
  cases he : readChunks fileLimit chunks 0 left with
  | mk ok rem =>
    simp [he] at hr
    cases ok with
    | false =>
      cases scan <;> simp [step,he] at * <;> omega
    | true =>
      have fits := hr.mp rfl
      have hb := read_balance fileLimit chunks 0 left (by simp [he])
      simp [he] at hb
      cases scan <;> simp [step,he,window_exact] <;> omega

/-- Interpret load events in order, stopping at the first terminal failure. -/
def run : List Event → Nat → Option (List Bool × Nat)
  | [], left => some ([],left)
  | e :: es, left => do
    let (out,rem) := step e left
    let accepted ← out
    let (rest,finalBalance) ← run es rem
    return (accepted :: rest,finalBalance)

theorem trace_monotone {es left out finalBalance}
    (h : run es left = some (out,finalBalance)) : finalBalance ≤ left := by
  induction es generalizing left out with
  | nil => simp [run] at h; omega
  | cons e es ih =>
    have bound := step_monotone e left
    cases hs : step e left with
    | mk opt rem =>
      simp only [hs] at bound
      cases opt with
      | none => simp [run,hs] at h
      | some ok =>
        cases hr : run es rem with
        | none => simp [run,hs,hr] at h
        | some pair =>
          obtain ⟨tail,b⟩ := pair
          simp [run,hs,hr] at h
          exact Nat.le_trans (ih (h.2 ▸ hr)) bound

/-- For named valid metadata, a graph of cold loads succeeds exactly when the
total fits and each input fits its file limit. Cached probes cost zero and may
be omitted from the cold trace. The per-scan window does not apply here. -/
abbrev ColdFile := List Nat × List Nat
private def cost (f : ColdFile) := f.1.sum + f.2.sum
private def cold (f : ColdFile) := Event.file false f.1 f.2 true

theorem cold_trace_exact (files : List ColdFile) (left : Nat) :
    (run (files.map cold) left).isSome = true ↔
      (files.map cost).sum ≤ left ∧ ∀ f ∈ files, f.1.sum ≤ fileLimit := by
  induction files generalizing left with
  | nil => simp [run]
  | cons f fs ih =>
    obtain ⟨reads,charges⟩ := f
    have exactRead := read_exact fileLimit reads 0 left (Nat.zero_le _)
    cases he : readChunks fileLimit reads 0 left with
    | mk ok rem =>
      cases ok with
      | false =>
        simp [he] at exactRead
        simp [cold,run,step,he,cost] <;> omega
      | true =>
        have hb := read_balance fileLimit reads 0 left (by simp [he])
        simp [he] at hb exactRead
        by_cases affordable : charges.sum ≤ rem
        · simp [cold,run,step,he,window_exact,affordable,cost]
          cases hr : run (fs.map cold) (rem - charges.sum) with
          | none =>
            have ht := ih (rem - charges.sum)
            simp [hr] at ht ⊢
            grind
          | some pair =>
            have ht := (ih (rem - charges.sum)).mp (by simp [hr])
            simp at ht ⊢
            grind
        · simp [cold,run,step,he,window_exact,affordable,cost]
          omega

theorem exhausted_scan (chunks charges : List Nat) (valid : Bool) (left rem : Nat)
    (read : readChunks fileLimit chunks 0 left = (true,rem)) (large : fileLimit < charges.sum) :
    step (.file true chunks charges valid) left =
      (if rem ≤ fileLimit then none else some false, rem - fileLimit) := by
  have over : ¬charges.sum ≤ min fileLimit rem := by omega
  simp [step,read,window_exact,over,Nat.min_eq_left (Nat.le_of_lt large)]
  split <;> split <;> simp_all <;> omega

end PkgBudget
