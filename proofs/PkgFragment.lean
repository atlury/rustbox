import Std

namespace PkgFragment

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

end PkgFragment
