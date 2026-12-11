import PkgOrder

namespace PkgFragment

/-- Split one expanded .pc flag field. The reverse buffer contains only the
current word. A dangling escape or quote fails the entire field. -/
private def finishWord (rev : List Char) : List String :=
  if rev.isEmpty then [] else [String.ofList rev.reverse]

private def splitFlags (q : Option Char) (rev : List Char) : List Char → Option (List String)
  | [] => if q.isSome then none else some (finishWord rev)
  | c :: cs =>
    if q == some c then splitFlags none rev cs
    else if q.isNone && (c == '\'' || c == '"') then splitFlags (some c) rev cs
    else if c == '\\' && q != some '\'' then
      match _h : cs with
      | [] => none
      | next :: tail =>
        if q == some '"' && !['"', '\\', '$', '`'].contains next then splitFlags q (c :: rev) cs
        else splitFlags q (next :: rev) tail
    else if q.isNone && [' ', '\t', '\n', '\x0c', '\r'].contains c then
      (finishWord rev ++ ·) <$> splitFlags none [] cs
    else splitFlags q (c :: rev) cs
termination_by input => input.length
decreasing_by all_goals simp_all <;> omega

def tokenize (s : String) := splitFlags none [] s.toList

/-- A field is parsed independently, so the final option cannot take an
argument from the next package or from Libs.private. -/
def group (paired : String → String → Bool) : List String → List (String × Option String)
  | [] => []
  | [w] => [(w, none)]
  | w :: a :: rest =>
    if paired w a then (w, some a) :: group paired rest
    else (w, none) :: group paired (a :: rest)

def words (f : String × Option String) := f.1 :: f.2.toList

/-- Grouping preserves every token exactly once and in its original order,
including a trailing option with no argument. -/
theorem group_preserves (paired : String → String → Bool) (xs : List String) :
    (group paired xs).flatMap words = xs := by
  induction xs using group.induct paired with
  | case1 => rfl
  | case2 w => rfl
  | case3 w a rest h ih => simp [group, h, words, ih]
  | case4 w a rest h ih => simp [group, h, words, ih]


/-- Bytes within an open POSIX single-quoted shell word. An apostrophe
closes that quote, emits an escaped apostrophe, then reopens the quote. -/
def shellPayload : List UInt8 → List UInt8
  | [] => []
  | b :: bs =>
    if b = 39 then 39 :: 92 :: 39 :: 39 :: shellPayload bs
    else b :: shellPayload bs

/-- Decode the emitted subset of POSIX quoting, starting inside the quote
and consuming the closing delimiter. Other shell constructions are rejected. -/
def readQuoted : List UInt8 → Option (List UInt8)
  | [39] => some []
  | 39 :: 92 :: 39 :: 39 :: bs => (readQuoted bs).map (39 :: ·)
  | b :: bs => if b = 39 then none else (readQuoted bs).map (b :: ·)
  | [] => none

theorem shell_payload_roundtrip (bytes : List UInt8) :
    readQuoted (shellPayload bytes ++ [39]) = some bytes := by
  induction bytes with
  | nil => rfl
  | cons b bs ih =>
    by_cases quote : b = 39
    · subst b; simp [shellPayload, readQuoted, ih]
    · simp [shellPayload, quote]
      generalize hx : shellPayload bs ++ [39] = suffix at *
      cases suffix with
      | nil => simp at hx
      | cons x xs => simp [readQuoted, quote, ih]

theorem shell_payload_bytes (bytes : List UInt8) :
    (shellPayload bytes).length = bytes.length + 3 * bytes.count 39 := by
  induction bytes with
  | nil => rfl
  | cons b bs ih =>
    by_cases quote : b = 39
    · subst b; simp [shellPayload, ih]; omega
    · simp [shellPayload, quote, ih, Nat.add_right_comm]

/-- Encode one POSIX argument. The caller supplies the predicate for ordinary
characters (including its position-dependent policy for tilde). -/
def encode (ordinary : Bool → Char → Bool) (first : Bool) : List Char → List Char
  | [] => []
  | c :: cs =>
    let tail := encode ordinary false cs
    if c = '\n' then '\'' :: '\n' :: '\'' :: tail
    else if c = '\\' || c = '\'' || !ordinary first c then '\\' :: c :: tail
    else c :: tail

/-- Read the shell forms emitted for a nonempty argument. Ordinary characters
and escaped characters are consumed singly. Quoted newlines stay literal. -/
def unquote (ordinary : Bool → Char → Bool) (first : Bool) : List Char → Option (List Char)
  | [] => some []
  | '\\' :: c :: cs => if c = '\n' then none else (unquote ordinary false cs).map (c :: ·)
  | '\'' :: '\n' :: '\'' :: cs => (unquote ordinary false cs).map ('\n' :: ·)
  | c :: cs => if c = '\\' ∨ c = '\'' ∨ !ordinary first c then none else (unquote ordinary false cs).map (c :: ·)

theorem argument_roundtrip (ordinary : Bool → Char → Bool) (first : Bool) (cs : List Char) :
    unquote ordinary first (encode ordinary first cs) = some cs := by
  induction cs generalizing first with
  | nil => rfl
  | cons c cs ih =>
    by_cases nl : c = '\n'
    · subst c; simp [encode, unquote, ih]
    · by_cases escape : (c = '\\' || c = '\'' || !ordinary first c) = true
      · simp [encode, nl, escape, unquote, ih]
      · have h := escape
        simp at h
        simp [encode, nl, escape]
        generalize hx : encode ordinary false cs = tail at *
        have ht := ih false
        rw [hx] at ht
        cases tail with
        | nil => simp_all [unquote]
        | cons d ds => simp_all [unquote]


def ordinary (first : Bool) (c : Char) : Bool :=
  (c.isAlphanum || "_+-=.,/:@~".toList.contains c) && !(first && c == '~')

def shellWord (cs : List Char) : List Char :=
  if cs.isEmpty then ['\'', '\''] else encode ordinary true cs

def readWord (cs : List Char) : Option (List Char) :=
  if cs = ['\'', '\''] then some [] else unquote ordinary true cs

theorem shell_word_roundtrip (cs : List Char) : readWord (shellWord cs) = some cs := by
  cases cs with
  | nil => rfl
  | cons c cs =>
    have h : encode ordinary true (c :: cs) ≠ ['\'', '\''] := by
      simp only [encode]
      split
      · simp
      · split
        · simp
        · rename_i hc
          simp at hc
          simp [hc]
    simpa [readWord, shellWord, h] using argument_roundtrip ordinary true (c :: cs)

/-- Positions describe the original command line. An ordinary duplicate can
remove an earlier ordinary fragment. Forwarded options and non-search group
members have no duplicate-map entry and retain their positions. -/
structure Entry where
  pos : Nat
  keepOrder : Bool
  deriving DecidableEq

def updateOrder (kept : List Entry) (e : Entry) (old : Option Nat) : List Entry :=
  (kept.filter fun prev => e.keepOrder || prev.keepOrder || old != some prev.pos) ++ [e]

theorem protected_step (kept : List Entry) (e : Entry) (old : Option Nat) :
    (updateOrder kept e old).filter Entry.keepOrder =
      (kept ++ [e]).filter Entry.keepOrder := by
  simp only [updateOrder, List.filter_append, List.filter_filter]
  congr 1
  apply List.filter_congr
  intro a _
  cases a.keepOrder <;> simp_all

theorem protected_order (initial : List Entry) (steps : List (Entry × Option Nat)) :
    (steps.foldl (fun kept s => updateOrder kept s.1 s.2) initial).filter Entry.keepOrder =
      (initial ++ steps.map Prod.fst).filter Entry.keepOrder := by
  induction steps generalizing initial with
  | nil => simp
  | cons s rest ih =>
    simp only [List.foldl_cons, List.map_cons, ih, List.filter_append, protected_step]
    cases h : s.1.keepOrder <;> simp [h]

/-- The supported operand-taking options. Forwarding consumes the next token
even when it starts with a dash. Input fields are grouped independently. -/
private def joined := ["-I", "-L", "-l"]
private def paired := joined ++ ["-framework", "-isystem", "-idirafter", "-include",
  "-imacros", "-iquote", "-Xlinker", "-Xassembler", "-Xpreprocessor"]
private def special := ["-framework", "-isystem", "-idirafter", "-pthread", "-Wa,", "-Wl,",
  "-Wp,", "-trigraphs", "-pedantic", "-ansi", "-std=", "-stdlib=", "-include", "-nostdinc",
  "-nostdlibinc", "-nobuiltininc", "-lib:"]

def takesOperand (w a : String) : Bool :=
  paired.contains w && (w.startsWith "-X" || !a.startsWith "-")

/-- A legal grouping consumes the longest permitted prefix at each position. -/
inductive Grouping : List String → List (String × Option String) → Prop
  | nil : Grouping [] []
  | last (w) : Grouping [w] [(w, none)]
  | pair {w a rest fs} : takesOperand w a = true → Grouping rest fs →
      Grouping (w :: a :: rest) ((w, some a) :: fs)
  | single {w a rest fs} : takesOperand w a = false → Grouping (a :: rest) fs →
      Grouping (w :: a :: rest) ((w, none) :: fs)

theorem grouping_iff (xs fs) : Grouping xs fs ↔ group takesOperand xs = fs := by
  constructor
  · intro h
    induction h with
    | nil => rfl
    | last w => rfl
    | pair h _ ih => simp [group, h, ih]
    | single h _ ih => simp [group, h, ih]
  · rintro rfl
    induction xs using group.induct takesOperand with
    | case1 => exact .nil
    | case2 w => exact .last w
    | case3 w a rest h ih => simpa [group, h] using Grouping.pair h ih
    | case4 w a rest h ih => simpa [group, h] using Grouping.single (by simpa using h) ih

/-- A class byte of zero denotes an ordinary untyped fragment. Rust examines
the first byte after the dash only when it is ASCII. Non-ASCII UTF-8 scalars
start with a byte above 127 and therefore also yield zero. -/
def kind (w : String) (argument : Option String) : Nat :=
  if (argument.isSome && !joined.contains w) || special.any (fun p => w.startsWith p)
  then 0 else match w.toList with
    | '-' :: c :: _ => if c.toNat < 128 then c.toNat else 0
    | _ => 0

def selectorBit (libs : Bool) (k : Nat) : Nat :=
  if libs then (if k = 76 then 1 else if k = 108 then 2 else 4)
  else if k = 73 then 1 else 2

/-- A missing key denotes a position-sensitive fragment. The list is stored
in reverse command-line order, so the tail after an old entry starts at the
previous surviving fragment in the production ordered map. -/
private abbrev Fragment := String × Option String
private structure Item where
  flag : Fragment
  key : Option Nat
  ty : Nat
private structure Order where
  scope : Nat := 0
  groups : Nat := 0
  newest : List Item := []

private def protectedFlags (xs : List Item) : List Fragment :=
  xs.filterMap (fun x => if x.key.isNone then some x.flag else none)

private def mergePublic (f : Item) (search : Bool) (xs : List Item) : List Item :=
  let differs := fun (old : Item) => old.key != f.key || old.flag != f.flag
  let before := xs.takeWhile differs
  match xs.dropWhile differs with
  | [] => f :: xs
  | old :: older =>
    if search then xs
    else if older.head?.all (fun prev => f.ty == 0 || [108,76,73].contains prev.ty || prev.ty == f.ty)
      then f :: (before ++ older)
      else f :: (before ++ old :: older)

private theorem merge_public_keeps_order (f : Item) (key : Nat) (hf : f.key = some key)
    (search : Bool) (xs : List Item) :
    protectedFlags (mergePublic f search xs) = protectedFlags xs := by
  let differs := fun (old : Item) => old.key != f.key || old.flag != f.flag
  have joined := List.takeWhile_append_dropWhile (p := differs) (l := xs)
  have found := List.head?_dropWhile_not differs xs
  unfold mergePublic
  change protectedFlags (match xs.dropWhile differs with
    | [] => f :: xs
    | old :: older => if search then xs else
        if older.head?.all (fun prev => f.ty == 0 || [108,76,73].contains prev.ty || prev.ty == f.ty)
        then f :: (xs.takeWhile differs ++ older)
        else f :: (xs.takeWhile differs ++ old :: older)) = _
  cases ht : xs.dropWhile differs with
  | nil => simp [protectedFlags,hf]
  | cons old older =>
    rw [ht] at joined found
    simp [differs,hf] at found
    have orig := congrArg protectedFlags joined
    simp [protectedFlags, found.1] at orig
    dsimp only
    split
    · rfl
    · split <;> simpa [protectedFlags,hf,found.1] using orig

private def classifyPosition (scope groups : Nat) (f : Fragment) : Nat × Nat × Bool × Item := Id.run do
  let ty := kind f.1 f.2
  let search := [73,76,70].contains ty
  let control := if f.1 == "-Xlinker" then f.2
    else (f.1.dropPrefix? "-Wl,").map String.Slice.toString
  let scope := scope + control.isSome.toNat
  let ops := control.toList.flatMap fun c => if f.1 == "-Xlinker" then [c] else c.splitOn ","
  let groups := ops.foldl (fun n opt =>
    if ["--start-group","-("].contains opt then n+1
    else if ["--end-group","-)"].contains opt then n-1 else n) groups
  let key := if control.isSome || (groups != 0 && !search) then none else some (if search then 0 else scope)
  return (scope,groups,search,⟨f,key,ty⟩)

private def advance (s : Order) (f : Fragment) : Order :=
  let (scope, groups, search, item) := classifyPosition s.scope s.groups f
  ⟨scope, groups, if item.key.isNone then item :: s.newest else mergePublic item search s.newest⟩

/-- Compute the expected subsequence directly from the scope and group depth,
without a duplicate map or any ordinary arguments. -/
private def controlTrace (scope groups : Nat) : List Fragment → List Fragment
  | [] => []
  | f :: fs =>
    let (scope', groups', _, item) := classifyPosition scope groups f
    (if item.key.isNone then [item.flag] else []) ++ controlTrace scope' groups' fs

private theorem ordered_trace (s : Order) (fs : List Fragment) :
    (protectedFlags ((fs.foldl advance s).newest)).reverse =
      (protectedFlags s.newest).reverse ++ controlTrace s.scope s.groups fs := by
  induction fs generalizing s with
  | nil => simp [controlTrace]
  | cons f fs ih =>
    simp only [List.foldl_cons, ih, advance, controlTrace]
    obtain ⟨scope,groups,search,item⟩ := classifyPosition s.scope s.groups f
    cases hk : item.key with
    | none => simp [hk,protectedFlags,List.append_assoc]
    | some k => simp [merge_public_keeps_order item k hk]

theorem public_linker_order (fs : List (String × Option String)) :
    (protectedFlags ((fs.foldl advance {}).newest)).reverse = controlTrace 0 0 fs := by
  simpa [protectedFlags] using ordered_trace {} fs

private abbrev Key := Nat × Fragment

private def inputs (scope groups : Nat) : List (Fragment × Bool) → List (PkgOrder.Input Key Fragment)
  | [] => []
  | (f, priv) :: fs =>
    let (scope', groups', search, item) := classifyPosition scope groups f
    ⟨f, item.key.map (fun k => (k,f)), priv, search⟩ :: inputs scope' groups' fs

private def movable (s : PkgOrder.State Key Fragment) (e : PkgOrder.Input Key Fragment)
    (old : Nat) : Bool :=
  let ty := kind e.flag.1 e.flag.2
  let prev := (List.range old).reverse.findSome? s.ordered
  prev.all fun c =>
    let t := kind c.flag.1 c.flag.2
    ty == 0 || [108,76,73].contains t || t == ty

/-- Enumerate surviving fragments by increasing insertion index, as the Rust
ordered map does. Use a new group operation for each field, including private
fields, since an option cannot borrow its operand from the following field. -/
private def indexedFragments (fields : List (List String × Bool)) : List Fragment :=
  let fs := fields.flatMap fun (ws,priv) => (group takesOperand ws).map (·,priv)
  let es := inputs 0 0 fs
  let state := PkgOrder.run movable PkgOrder.empty 0 es
  (List.range es.length).filterMap fun i => (state.ordered i).map PkgOrder.Cell.flag

/-- Argument projection for the ordering certificate's unfiltered, unrooted
fields. Its paths are already normalized and outside the system directories. -/
def indexedFlags (fields : List (List String × Bool)) : List String :=
  (indexedFragments fields).flatMap fun (w,a) =>
    if joined.contains w && a.isSome then [w ++ a.getD ""] else words (w,a)

private theorem expected_positions (scope groups : Nat) (fs : List (Fragment × Bool)) :
    (inputs scope groups fs).filterMap PkgOrder.expected =
      controlTrace scope groups (fs.map Prod.fst) := by
  induction fs generalizing scope groups with
  | nil => rfl
  | cons x xs ih =>
    obtain ⟨f,priv⟩ := x
    simp only [inputs, List.map_cons, controlTrace]
    have flag : (classifyPosition scope groups f).2.2.2.flag = f := rfl
    generalize eq : classifyPosition scope groups f = result at flag ⊢
    obtain ⟨sc,gr,se,item⟩ := result
    change item.flag = f at flag
    cases h : item.key <;> simp [PkgOrder.expected,flag,ih]

private theorem indices_filter {α β : Type} (es : List α) (f : α → Option β) :
    (List.range es.length).filterMap (fun i => es[i]?.bind f) = es.filterMap f := by
  induction es with
  | nil => rfl
  | cons e es ih =>
    rw [List.length_cons,List.range_succ_eq_map]
    cases he : f e <;> simp [List.filterMap_map, Function.comp_def,he,ih]

/-- Every protected fragment occurs at its own index in the final ordered map.
The extracted subsequence includes adjacent or nested controls, repeated flags
inside a group, and flags originating in private dependency fields. -/
theorem indexed_control_order (fs : List (Fragment × Bool)) :
    let es := inputs 0 0 fs
    (List.range es.length).filterMap (PkgOrder.pinned (PkgOrder.run movable PkgOrder.empty 0 es)) =
      controlTrace 0 0 (fs.map Prod.fst) := by
  let es := inputs 0 0 fs
  have project : PkgOrder.pinned (PkgOrder.run movable PkgOrder.empty 0 es) =
      fun i => es[i]?.bind PkgOrder.expected := funext (PkgOrder.indexed_linker_order es movable)
  change (List.range es.length).filterMap _ = _
  rw [project, indices_filter]
  exact expected_positions ..

def publicLibraryNames (fields : List (List String)) : List String :=
  (indexedFragments (fields.map (·,false))).filterMap fun (w,a) =>
    if selectorBit true (kind w a) = 2 then some (w ++ a.getD "") else none

/-- Expected library-name arguments for a single field prior to duplicate removal. -/
def libraryArguments (xs : List String) : List String :=
  (group takesOperand xs).filterMap fun (w, a) =>
    if selectorBit true (kind w a) = 2 then some (w ++ a.getD "") else none

private theorem libname_bit (k : Nat) : selectorBit true k = 2 ↔ k = 108 := by
  by_cases h : k = 76 <;> by_cases l : k = 108 <;> simp_all [selectorBit]

theorem libname_iff (w : String) (a : Option String) :
    selectorBit true (kind w a) = 2 ↔
      (a.isSome && !joined.contains w || special.any (fun p => w.startsWith p)) = false ∧
      ∃ rest, w.toList = '-' :: 'l' :: rest := by
  rw [libname_bit]
  unfold kind
  split
  · rename_i rejected; simp only [rejected]; simp
  · rename_i h
    simp only [Bool.not_eq_true] at h
    simp only [h, true_and]
    cases hw : w.toList with
    | nil => simp
    | cons d ds =>
      cases ds with
      | nil => cases hd : d == '-' <;> split <;> simp_all
      | cons c cs =>
        by_cases dash : d = '-'
        · subst d
          have code : c.toNat = 108 ↔ c = 'l' := by
            constructor
            · intro hc; exact Char.ext (UInt32.toNat_inj.mp hc)
            · rintro rfl; decide
          by_cases small : c.toNat < 128
          · simp [small, code]
          · have ne : c ≠ 'l' := by rintro rfl; contradiction
            simp [small, ne]
        · split <;> simp_all

private def rustStrings (items : List String) (sep : String) :=
  String.intercalate sep (items.map (fun s => "\"" ++ s ++ "\""))

-- Check the tables, predicate order, byte selection and pairing rule against
-- the production functions. The interpretation trusts Rust's UTF-8 and
-- iterator contracts. The source check also detects intervening code changes.
private def kindSource :=
  "fn kind(self) -> u8 {\n        if self.argument.is_some() && !matches!(self.word, " ++
  rustStrings (joined.take 1 ++ (joined.drop 1).reverse) " | " ++ ")\n            || [\n                " ++
  rustStrings special ",\n                " ++ r#",
            ]
            .iter()
            .any(|s| self.word.starts_with(s))
        {
            return 0;
        }
        self.word
            .strip_prefix('-')
            .and_then(|s| s.bytes().next())
            .filter(u8::is_ascii)
            .unwrap_or(0)
    }"#

private def pairSource :=
  "let paired = matches!(\n            word,\n            " ++ rustStrings (paired.take 2) " | " ++
  "\n                | " ++ rustStrings (paired.drop 2) "\n                | " ++ r#"
        );
        let argument = if paired
            && (word.starts_with("-X") || words.peek().is_some_and(|s| !s.starts_with('-')))
        {
            words.next()
        } else {
            None
        };
        Some(Flag { word, argument })"#

#guard (include_str "../applets/pkgconf/src/fragment.rs").contains kindSource
#guard (include_str "../applets/pkgconf/src/fragment.rs").contains pairSource
#guard (include_str "../applets/pkgconf/src/fragment.rs").contains r#"let kind = match (libs, ty) {
                (true, b'L') | (false, b'I') => 1,
                (true, b'l') | (false, _) => 2,
                (true, _) => 4,
            };"#

end PkgFragment
