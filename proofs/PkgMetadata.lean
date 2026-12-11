import PkgTraversal
import PkgVersion
import PkgProvides
import PkgFragment

namespace PkgMetadata

abbrev Bindings := List (String × String)
inductive Atom | literal (s : String) | ref (key : String) deriving DecidableEq, Repr
private inductive Mode | text | dollar | key (rev : List Char)

/-- Scan the original field once. Bytes obtained by substitution are never rescanned. -/
private def scan : List Char → Mode → Option (List Atom)
  | [], .text => some []
  | [], .dollar => some [.literal "$"]
  | [], .key _ => none
  | c :: cs, .key rev =>
    if c == '}' then (Atom.ref (String.ofList rev.reverse) :: ·) <$> scan cs .text
    else scan cs (.key (c :: rev))
  | c :: cs, .text =>
    if c == '$' then scan cs .dollar
    else (Atom.literal (String.singleton c) :: ·) <$> scan cs .text
  | c :: cs, .dollar =>
    if c == '{' then scan cs (.key [])
    else (Atom.literal (if c == '$' then "$" else "$" ++ String.singleton c) :: ·) <$> scan cs .text

def atoms (s : String) := scan s.toList .text

/- Declarative substitution. A finite derivation accounts for every referenced
definition. It has no memo table, traversal stack, depth counter or byte budget. -/
mutual
  inductive Value (defs seed : Bindings) : Atom → String → Prop
    | literal : Value defs seed (.literal s) s
    | seeded : seed.lookup k = some v → Value defs seed (.ref k) v
    | missing : seed.lookup k = none → defs.lookup k = none → Value defs seed (.ref k) ""
    | defined : seed.lookup k = none → defs.lookup k = some raw → atoms raw = some xs →
        Expansion defs seed xs v → Value defs seed (.ref k) v
  inductive Expansion (defs seed : Bindings) : List Atom → String → Prop
    | empty : Expansion defs seed [] ""
    | cons : Value defs seed a x → Expansion defs seed xs y → Expansion defs seed (a :: xs) (x ++ y)
end

structure State where
  cache : Bindings
  left : Nat
abbrev Answer := Option (String × State)

private def atomValue (read : String → State → Answer) (a : Atom) (s : State) : Answer :=
  match a with
  | .literal v => some (v,s)
  | .ref k => read k s

private def emit (read : String → State → Answer) : List Atom → State → Answer
  | [], s => some ("", s)
  | a :: rest, s => do
    let (v, t) ← atomValue read a s
    if v.utf8ByteSize > t.left then none else
      let (tail, u) ← emit read rest { t with left := t.left - v.utf8ByteSize }
      pure (v ++ tail, u)

/-- Depth counts uncached definitions on the active path. A cache hit or an unknown
key can still succeed at the limit. The byte account is shared with nested calls. -/
def expand (defs : Bindings) : Nat → List String → String → State → Answer
  | depth, active, raw, s => do
    let xs ← atoms raw
    emit (fun k t => match t.cache.lookup k with
      | some v => some (v, t)
      | none => match defs.lookup k with
        | none => some ("", t)
        | some body => match depth with
          | 0 => none
          | n+1 => do
            if k ∈ active then none else
              let (v, u) ← expand defs n (k :: active) body t
              pure (v, { u with cache := (k, v) :: u.cache })) xs s

private def Valid (defs seed : Bindings) (s : State) :=
  (∀ k v, s.cache.lookup k = some v → Value defs seed (.ref k) v) ∧
  (∀ k v, seed.lookup k = some v → s.cache.lookup k = some v)
private def Good (defs seed : Bindings) (s : State) (xs : List Atom) (v : String) (t : State) :=
  Expansion defs seed xs v ∧ Valid defs seed t ∧ v.utf8ByteSize + t.left ≤ s.left

private theorem emit_good (defs seed : Bindings) (read : String → State → Answer)
    (hr : ∀ k s v t, Valid defs seed s → read k s = some (v,t) →
      Value defs seed (.ref k) v ∧ Valid defs seed t ∧ t.left ≤ s.left)
    (xs : List Atom) (s : State) (v : String) (t : State) (hs : Valid defs seed s)
    (h : emit read xs s = some (v,t)) : Good defs seed s xs v t := by
  induction xs generalizing s v t with
  | nil =>
    simp [emit] at h
    obtain ⟨rfl, rfl⟩ := h
    exact ⟨.empty, hs, by simp⟩
  | cons a xs ih =>
    let get := atomValue read a s
    have step : ∀ x u, get = some (x,u) →
        Value defs seed a x ∧ Valid defs seed u ∧ u.left ≤ s.left := by
      intro x u hx
      cases a with
      | literal y =>
        change some (y,s) = some (x,u) at hx
        injection hx with he
        cases he
        exact ⟨.literal, hs, Nat.le_refl _⟩
      | ref k => exact hr k s x u hs hx
    rw [emit] at h
    change get.bind _ = some (v,t) at h
    cases hg : get with
    | none => simp [hg] at h
    | some pair =>
      obtain ⟨x,u⟩ := pair
      obtain ⟨hx, hu, hle⟩ := step _ _ hg
      simp only [hg, Option.bind_some] at h
      split at h
      · contradiction
      next size =>
        cases he : emit read xs {u with left := u.left - x.utf8ByteSize} with
        | none => simp [he] at h
        | some pair =>
          obtain ⟨y,w⟩ := pair
          simp [he] at h
          obtain ⟨rfl,rfl⟩ := h
          obtain ⟨hy, hw, hb⟩ := ih {u with left := u.left - x.utf8ByteSize} y w hu he
          refine ⟨.cons hx hy, hw, ?_⟩
          · simp only [String.utf8ByteSize_append]
            change y.utf8ByteSize + w.left ≤ u.left - x.utf8ByteSize at hb
            omega

private theorem expansion_good (defs seed : Bindings) (n : Nat) (path : List String) (raw : String)
    (s : State) (v : String) (t : State) (hs : Valid defs seed s)
    (h : expand defs n path raw s = some (v,t)) :
    ∃ xs, atoms raw = some xs ∧ Good defs seed s xs v t := by
  induction n generalizing path raw s v t with
  | zero | succ n ih =>
    rw [expand] at h
    cases ha : atoms raw with
    | none => simp [ha] at h
    | some xs =>
      simp only [ha] at h
      refine ⟨xs, rfl, emit_good _ _ _ ?_ _ _ _ _ hs h⟩
      intro k st val u hv hr
      cases hit : st.cache.lookup k with
      | some saved =>
        simp [hit] at hr
        obtain ⟨rfl,rfl⟩ := hr
        exact ⟨hv.1 _ _ hit, hv, Nat.le_refl _⟩
      | none =>
        have miss : seed.lookup k = none := by
          cases hk : seed.lookup k with
          | none => rfl
          | some x => exact absurd (hv.2 _ _ hk) (by simp [hit])
        cases hd : defs.lookup k with
        | none =>
          simp [hit,hd] at hr
          obtain ⟨rfl,rfl⟩ := hr
          exact ⟨.missing miss hd, hv, Nat.le_refl _⟩
        | some body =>
          simp only [hit, hd] at hr
          first
          | contradiction
          | split at hr
            · contradiction
            next =>
              cases he : expand defs n (k :: path) body st with
              | none => simp [he] at hr
              | some pair =>
                obtain ⟨x,w⟩ := pair
                simp [he] at hr
                obtain ⟨rfl,rfl⟩ := hr
                obtain ⟨ys, hy, hval, hw, hb⟩ := ih _ _ _ _ _ hv he
                have hx : Value defs seed (.ref k) x := .defined miss hd hy hval
                refine ⟨hx, ⟨?_, ?_⟩, by change w.left ≤ st.left; omega⟩
                · intro j y hj
                  by_cases hjk : j = k
                  · subst j; simp at hj; exact hj ▸ hx
                  · exact hw.1 _ _ (by simpa [List.lookup_cons, beq_eq_false_iff_ne.mpr hjk] using hj)
                · intro j y hj
                  have ne : j ≠ k := by intro e; subst j; simp [miss] at hj
                  simpa [List.lookup_cons, beq_eq_false_iff_ne.mpr ne] using hw.2 _ _ hj

theorem expansion_sound (defs seed : Bindings) (depth budget : Nat) (raw out : String) (t : State)
    (h : expand defs depth [] raw ⟨seed,budget⟩ = some (out,t)) :
    ∃ xs, atoms raw = some xs ∧ Expansion defs seed xs out ∧ out.utf8ByteSize + t.left ≤ budget := by
  obtain ⟨xs, ha, hv, _, hb⟩ := expansion_good defs seed _ _ _ _ _ _
    ⟨fun _ _ hk => .seeded hk, fun _ _ => id⟩ h
  exact ⟨xs, ha, hv, hb⟩

/-- File metadata admits simple package names. Explicit command-line paths are
handled separately by the CLI. Rust ASCII whitespace excludes vertical tab. -/
private def white (c : Char) := [9,10,12,13,32].contains c.toNat
private def trim (s : String) :=
  let ws := fun (c : Char) => white c || [11,133,160,5760,8232,8233,8239,8287,12288].contains c.toNat ||
    (8192 ≤ c.toNat && c.toNat ≤ 8202)
  ((s.dropWhile ws).dropEndWhile ws).toString
private def opChar (c : Char) := "<>=!".toList.contains c
private def validName (s : String) := !s.isEmpty && s != "." && s != ".." &&
  s.toList.all (fun c => c.isAlphanum || "_+.-".toList.contains c)
private def operator : String → Option PkgProvides.Op
  | "=" => some .eq | "!=" => some .ne | "<" => some .lt | "<=" => some .le
  | ">" => some .gt | ">=" => some .ge | _ => none

structure Request where
  name : String
  op : PkgProvides.Op := .any
  version : String := ""

private def words : List Char → List String
  | [] => []
  | c :: cs =>
    if white c then words cs
    else if c == ',' then "," :: words cs
    else
      let same := fun x => if opChar c then opChar x else !(opChar x || white x || x == ',')
      String.ofList (c :: cs.takeWhile same) :: words (cs.dropWhile same)
termination_by cs => cs.length
decreasing_by all_goals first | decreasing_trivial | (rw [List.dropWhile_eq_drop_findIdx_not, List.length_drop, List.length_cons]; omega)

def requests : List String → Option (List Request)
  | [] => some []
  | name :: rest => do
    if name == "," then requests rest
    else if !validName name then none
    else match rest with
      | o :: more =>
        if o.toList.head?.any opChar then
          let op ← operator o
          match more with
          | [] => none
          | v :: next =>
            if v == "," || v.toList.head?.any opChar then none
            else (⟨name,op,v⟩ :: ·) <$> requests next
        else (⟨name,.any,""⟩ :: ·) <$> requests (o :: more)
      | [] => some [⟨name,.any,""⟩]

/-- Declarative dependency-list grammar on lexer output. The lookahead excludes
consuming a bare name when a comparison must follow. -/
inductive Reads : List String → List Request → Prop
  | empty : Reads [] []
  | comma : Reads rest ds → Reads ("," :: rest) ds
  | bare : validName name = true → (rest.head?.bind (·.toList.head?)).any opChar = false →
      Reads rest ds → Reads (name :: rest) (⟨name,.any,""⟩ :: ds)
  | bound : validName name = true → o.toList.head?.any opChar = true → operator o = some op →
      (v == "," || v.toList.head?.any opChar) = false → Reads rest ds →
      Reads (name :: o :: v :: rest) (⟨name,op,v⟩ :: ds)

private theorem name_not_comma {s : String} (h : validName s = true) : (s == ",") = false := by
  apply beq_eq_false_iff_ne.mpr
  intro e; subst s; exact (by decide : validName "," ≠ true) h

theorem requests_complete {tokens ds} (h : Reads tokens ds) : requests tokens = some ds := by
  induction h with
  | empty => simp [requests]
  | comma _ ih => rw [requests.eq_def]; simpa using ih
  | @bare name rest ds hn look _ ih =>
    cases rest with
    | nil =>
      simp [requests] at ih
      subst ds; simp [requests, hn, name_not_comma hn]
    | cons o more =>
      change o.toList.head?.any opChar = false at look
      simp [requests, name_not_comma hn, hn, look, ih]
  | bound hn start ho last _ ih =>
    simp [requests, name_not_comma hn, hn, start, ho, last, ih]

theorem requests_sound {tokens ds} (h : requests tokens = some ds) : Reads tokens ds := by
  induction tokens using requests.induct generalizing ds with
  | case1 => simp [requests] at h; subst ds; exact .empty
  | case2 name rest hc ih =>
    have e : name = "," := beq_iff_eq.mp hc
    subst name
    rw [requests.eq_def] at h
    exact .comma (ih h)
  | case3 name rest hc hn =>
    rw [requests.eq_def] at h
    simp [hc,hn] at h
  | case4 name hc hn o more start ih =>
    have valid : validName name = true := by simpa using hn
    rw [requests.eq_def] at h
    cases ho : operator o with
    | none => simp [hc,valid,start,ho] at h
    | some op =>
      cases more with
      | nil => simp [hc,valid,start,ho] at h
      | cons v rest =>
        by_cases bad : (v == "," || v.toList.head?.any opChar) = true
        · simp [hc,valid,start,ho,bad] at h
        · have good := Bool.eq_false_iff.mpr bad
          cases tail : requests rest with
          | none => simp [hc,valid,start,ho,good,tail] at h
          | some out =>
            simp [hc,valid,start,ho,good,tail] at h
            subst ds; exact .bound valid start ho good (ih tail)
  | case5 name hc hn o more start ih =>
    have valid : validName name = true := by simpa using hn
    rw [requests.eq_def] at h
    cases tail : requests (o :: more) with
    | none => simp [hc,valid,start,tail] at h
    | some out =>
      simp [hc,valid,start,tail] at h
      subst ds; exact .bare valid (Bool.eq_false_iff.mpr start) (ih tail)
  | case6 name hc hn =>
    have valid : validName name = true := by simpa using hn
    simp [requests,hc,valid] at h
    subst ds; exact .bare valid rfl .empty

/-- Pending escapes are held until the next character or physical newline.
A comment ends the line immediately, even if its discarded text ends in a slash. -/
private def physical : List Char → Bool → List Char × Bool
  | [], pending => ([], pending)
  | '#' :: _, false => ([], false)
  | '#' :: cs, true => let (out, cont) := physical cs false; ('#' :: out, cont)
  | '\\' :: cs, false => physical cs true
  | c :: cs, pending =>
    let (out, cont) := physical cs false
    (if pending then '\\' :: c :: out else c :: out, cont)

/-- The production loop pushes each character, pops the quoting backslash at a
literal hash, and stops at a comment. Use a reversed buffer to model push/pop.
At the boundary keep a terminal escape separate until the newline is known. -/
private def buffer : List Char → Bool → List Char → List Char × Bool
  | [], e, rev => (if e then rev.tail else rev, e)
  | c :: cs, e, rev =>
    if c == '#' && !e then (rev, false)
    else buffer cs (c == '\\' && !e) (c :: (if c == '#' then rev.tail else rev))

theorem buffer_correct (cs : List Char) (pending : Bool) (doneRev : List Char) :
    buffer cs pending ((if pending then ['\\'] else []) ++ doneRev) =
      ((physical cs pending).1.reverse ++ doneRev, (physical cs pending).2) := by
  induction cs generalizing pending doneRev with
  | nil => cases pending <;> simp [buffer,physical]
  | cons c cs ih =>
    cases pending <;> by_cases hc : c = '#' <;> by_cases he : c = '\\' <;>
      simp_all [buffer, physical, List.reverse_cons, List.append_assoc] <;>
      simp_all [beq_eq_false_iff_ne.mpr he]

private def lines : List String → String → Bool → List String
  | [], acc, _ => [acc]
  | s :: rest, acc, cont =>
    let line := if cont then (s.dropWhile (fun c => c == ' ' || c == '\t')).toString else s
    let line := if !rest.isEmpty && line.endsWith "\r" then (line.dropEnd 1).toString else line
    let (out, pending) := physical line.toList false
    let value := acc ++ String.ofList out
    if rest.isEmpty then [if pending then value ++ "\\" else value]
    else if pending then lines rest value true else value :: lines rest "" false

theorem comment_ends_line (ignored : List Char) : physical ('#' :: ignored) false = ([], false) := rfl

structure Source where
  defs : Bindings := []
  fields : Bindings := []

def source (text : String) : Source := Id.run do
  let mut src : Source := {}
  for line in lines (text.splitOn "\n") "" false do
    let cs := (trim line).toList
    let (key, tail) := cs.span (fun c => c != '=' && c != ':')
    if let sep :: raw := tail then
      let entry := (trim (String.ofList key), trim (String.ofList raw))
      if sep == '=' then src := { src with defs := entry :: src.defs }
      else src := { src with fields := entry :: src.fields }
  return {src with fields := src.fields.reverse}

structure Package where
  title : String := ""
  description : Bool := false
  version : String := ""
  publicDeps : List Request := []
  privateDeps : List (Request × Bool) := []
  provides : List Request := []
  conflicts : List Request := []
  cflags : List String := []
  privateCflags : List String := []
  libs : List String := []
  privateLibs : List String := []

inductive EdgeField | publicDeps | privateDeps (internal : Bool) | provides | conflicts

def edgeField (name : String) : Option EdgeField := match name.toLower with
  | "requires" => some .publicDeps
  | "requires.private" => some (.privateDeps false)
  | "requires.internal" => some (.privateDeps true)
  | "provides" => some .provides
  | "conflicts" => some .conflicts
  | _ => none

def EdgeField.add (kind : EdgeField) (p : Package) (ds : List Request) : Package := match kind with
  | .publicDeps => {p with publicDeps := p.publicDeps ++ ds}
  | .privateDeps hidden => {p with privateDeps := p.privateDeps ++ ds.map (·,hidden)}
  | .provides => {p with provides := p.provides ++ ds}
  | .conflicts => {p with conflicts := p.conflicts ++ ds}

private def field (p : Package) (name val : String) : Option Package :=
  match edgeField name with
  | some kind => (kind.add p) <$> requests (words val.toList)
  | none => match name.toLower with
    | "name" => some {p with title := val}
    | "description" => some {p with description := true}
    | "version" => some {p with version := (val.takeWhile (fun c => c != ' ' && c != '\t')).toString}
    | "cflags" => (PkgFragment.tokenize val).map fun ws => {p with cflags := p.cflags ++ ws}
    | "cflags.private" => (PkgFragment.tokenize val).map fun ws => {p with privateCflags := p.privateCflags ++ ws}
    | "libs" => (PkgFragment.tokenize val).map fun ws => {p with libs := p.libs ++ ws}
    | "libs.private" => (PkgFragment.tokenize val).map fun ws => {p with privateLibs := p.privateLibs ++ ws}
    | _ => some p

theorem edge_field_iff {p q : Package} {name val : String} {kind : EdgeField}
    (hk : edgeField name = some kind) : field p name val = some q ↔
    ∃ ds, Reads (words val.toList) ds ∧ kind.add p ds = q := by
  simp only [field,hk]
  change Option.map (kind.add p) (requests (words val.toList)) = some q ↔ _
  rw [Option.map_eq_some_iff]
  constructor
  · rintro ⟨ds,h,e⟩; exact ⟨ds,requests_sound h,e⟩
  · rintro ⟨ds,h,e⟩; exact ⟨ds,requests_complete h,e⟩

private def readFields (defs : Bindings) : Bindings → Package → State → Option (Package × State)
  | [], p, s => some (p,s)
  | (k,raw) :: rest, p, s => do
    let (v,t) ← expand defs 64 [] raw s
    let next ← field p k v
    readFields defs rest next t

/-- The complete ordered sequence of raw fields has witnesses for substitution
and field interpretation. edge_field_iff characterises each graph update by its grammar. -/
inductive Fields (defs seed : Bindings) : Bindings → Package → Package → Prop
  | empty : Fields defs seed [] p p
  | cons : atoms raw = some xs → Expansion defs seed xs val → field p k val = some q →
      Fields defs seed rest q out → Fields defs seed ((k,raw) :: rest) p out

private theorem readFields_sound (defs seed fs : Bindings) (p out : Package) (s t : State)
    (hs : Valid defs seed s) (h : readFields defs fs p s = some (out,t)) :
    Fields defs seed fs p out ∧ Valid defs seed t ∧ t.left ≤ s.left := by
  induction fs generalizing p s with
  | nil =>
    simp [readFields] at h
    obtain ⟨rfl,rfl⟩ := h
    exact ⟨.empty, hs, Nat.le_refl _⟩
  | cons entry rest ih =>
    obtain ⟨k,raw⟩ := entry
    rw [readFields] at h
    cases he : expand defs 64 [] raw s with
    | none => simp [he] at h
    | some pair =>
      obtain ⟨v,u⟩ := pair
      obtain ⟨xs, hx, hv, hu, hb⟩ := expansion_good defs seed _ _ _ _ _ _ hs he
      cases hf : field p k v with
      | none => simp [he,hf] at h
      | some q =>
        obtain ⟨hf',ht,hl⟩ := ih q u hu (by simpa [he,hf] using h)
        exact ⟨.cons hx hv hf hf',ht,by omega⟩

private def finishVars (defs : Bindings) : List String → State → Option State
  | [], s => some s
  | k :: ks, s => do
    if (s.cache.lookup k).isSome then finishVars defs ks s else
      let raw ← defs.lookup k
      let (v,u) ← expand defs 64 [] raw s
      finishVars defs ks { u with cache := (k,v) :: u.cache }

/-- Each successful expansion can use its entry cache as its seed. This
gives a byte bound independent of any prior variable's derivation. -/
private theorem finish_balance {defs keys s t} (h : finishVars defs keys s = some t) :
    t.left ≤ s.left := by
  induction keys generalizing s with
  | nil => simp [finishVars] at h; exact h ▸ Nat.le_refl _
  | cons k ks ih =>
    rw [finishVars] at h
    split at h
    · exact ih h
    · cases hd : defs.lookup k with
      | none => simp [hd] at h
      | some raw =>
        cases he : expand defs 64 [] raw s with
        | none => simp [hd,he] at h
        | some pair =>
          obtain ⟨v,u⟩ := pair
          have hb := (expansion_sound defs s.cache 64 s.left raw v u he)
          obtain ⟨_,_,_,hb⟩ := hb
          have ht := ih (by simpa [hd,he] using h)
          exact Nat.le_trans ht (by change u.left ≤ s.left; omega)

def parseCharged (text : String) (seed : Bindings) (budget : Nat) : Option (Package × State) := do
  let src := source text
  let (p,s) ← readFields src.defs src.fields {} ⟨seed,budget⟩
  if p.title.isEmpty || !p.description || p.version.isEmpty then none else
    pure (p, ← finishVars src.defs ((src.defs.map Prod.fst).eraseDups.mergeSort) s)

/-- The graph uses the final bindings. The resource model also uses the
remaining balance after fields and unreferenced variables have been expanded. -/
def parse (text : String) (seed : Bindings) (budget : Nat) : Option (Package × Bindings) :=
  (parseCharged text seed budget).map fun (p,s) => (p,s.cache)

theorem parseCharged_sound {text seed budget p t} (h : parseCharged text seed budget = some (p,t)) :
    Fields (source text).defs seed (source text).fields {} p ∧ t.left ≤ budget := by
  unfold parseCharged at h
  cases he : readFields (source text).defs (source text).fields {} ⟨seed,budget⟩ with
  | none => simp [he] at h
  | some pair =>
    obtain ⟨q,u⟩ := pair
    simp [he] at h
    obtain ⟨_,h⟩ := h
    cases hv : finishVars (source text).defs (((source text).defs.map Prod.fst).eraseDups.mergeSort) u with
    | none => simp [hv] at h
    | some last =>
      simp [hv] at h
      obtain ⟨rfl,rfl⟩ := h
      obtain ⟨hf,_,hb⟩ := readFields_sound _ _ _ _ _ _ _ ⟨fun _ _ hk => .seeded hk, fun _ _ => id⟩ he
      exact ⟨hf,Nat.le_trans (finish_balance hv) hb⟩

theorem parse_fields {text seed budget p vars} (h : parse text seed budget = some (p,vars)) :
    Fields (source text).defs seed (source text).fields {} p := by
  obtain ⟨⟨q,t⟩,hq,e⟩ := Option.map_eq_some_iff.mp h
  have eq : q = p := congrArg Prod.fst e
  exact eq ▸ (parseCharged_sound hq).1

private def order (actual want : String) :=
  PkgVersion.program.eval (trim actual).toUTF8.data.toList (trim want).toUTF8.data.toList

private def directOK (r : Request) (p : Package) := PkgProvides.test r.op (order p.version r.version)
private def offerOK (r offer : Request) := r.name == offer.name &&
  PkgProvides.accepts r.op offer.op (if r.op == .any || offer.op == .any then .eq
    else PkgVersion.program.eval r.version.toUTF8.data.toList offer.version.toUTF8.data.toList)

abbrev Files := List (String × String)
abbrev Packages := List (String × Package)

/-- The input lists installed package stems in candidate search order. Filesystem
discovery, uninstalled variants, and built-in package names are outside this model. -/
def catalog (pkgs : Packages) (privateEdges skipInternal : Bool) (useProvides : Bool := true) : PkgTraversal.Catalog Request where
  direct r := (List.range pkgs.length).filter fun i => (pkgs[i]?).any (·.1 == r.name)
  providers _ := if useProvides then List.range pkgs.length else []
  versionOK r i := (pkgs[i]?).any fun (_,p) => directOK r p
  offerOK r i := (pkgs[i]?).any fun (_,p) =>
    (p.provides.find? (·.name == r.name)).any (offerOK r)
  needs i := (pkgs[i]?).elim [] fun (_,p) => p.publicDeps ++
    (if privateEdges then p.privateDeps.filterMap (fun (r,hidden) =>
      if hidden && skipInternal then none else some r) else [])
  conflicts i j := (pkgs[i]?).any fun (_,p) => (pkgs[j]?).any fun (name,q) =>
    p.conflicts.any fun r => (r.name == name && directOK r q) || (useProvides && q.provides.any (offerOK r))

def parseFiles (files : Files) (seed : Bindings) (budget : Nat) : Option Packages :=
  match files with
  | [] => some []
  | (name,text) :: rest => do
    let (p,_) ← parse text seed budget
    pure ((name,p) :: (← parseFiles rest seed budget))

inductive Origins (seed : Bindings) : Files → Packages → Prop
  | empty : Origins seed [] []
  | cons : Fields (source text).defs seed (source text).fields {} p → Origins seed fs ps →
      Origins seed ((name,text)::fs) ((name,p)::ps)

theorem parseFiles_origins {files pkgs seed budget} (h : parseFiles files seed budget = some pkgs) :
    Origins seed files pkgs := by
  induction files generalizing pkgs with
  | nil => simp [parseFiles] at h; subst pkgs; exact .empty
  | cons entry rest ih =>
    obtain ⟨name,text⟩ := entry
    cases hp : parse text seed budget with
    | none => simp [parseFiles, hp] at h
    | some pv =>
      obtain ⟨p,vars⟩ := pv
      cases ht : parseFiles rest seed budget with
      | none => simp [parseFiles, hp, ht] at h
      | some qs =>
        simp [parseFiles, hp, ht] at h
        subst pkgs
        exact .cons (parse_fields hp) (ih ht)

def query (files : Files) (seed : Bindings) (budget depth : Nat) (priv skipInternal : Bool)
    (roots : List Request) : Option (List Nat) := do
  let pkgs ← parseFiles files seed budget
  PkgTraversal.resolve (catalog pkgs priv skipInternal).database depth roots

/-- From raw graph metadata to successful lookup, accepted constraints, conflict
checks and the ordered visit trace. The budget starts after the initial seed. -/
theorem query_correct (files : Files) (seed : Bindings) (budget depth : Nat)
    (priv skipInternal : Bool) (roots : List Request) (out : List Nat) :
    query files seed budget depth priv skipInternal roots = some out ↔
      ∃ pkgs, parseFiles files seed budget = some pkgs ∧ Origins seed files pkgs ∧
        let c := catalog pkgs priv skipInternal
        ((∀ r ∈ roots, ∃ id, c.matches r id) ∧
         (∀ p, PkgTraversal.Selected c.database depth roots p →
           (∀ r ∈ c.needs p, ∃ id, c.matches r id) ∧
           (∀ q, PkgTraversal.Selected c.database depth roots q → c.conflicts p q = false))) ∧
          out = PkgTraversal.visited c.database depth roots := by
  cases h : parseFiles files seed budget with
  | none => simp [query,h]
  | some pkgs => simp [query,h,parseFiles_origins h,PkgTraversal.catalog_correct]

end PkgMetadata
