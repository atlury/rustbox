import Std

namespace PkgFragment

/-- A field is parsed independently, so the final option cannot take an
argument from the next package or from Libs.private. -/
def group (paired : String → Bool) : List String → List (String × Option String)
  | [] => []
  | [w] => [(w, none)]
  | w :: a :: rest =>
    if paired w then (w, some a) :: group paired rest
    else (w, none) :: group paired (a :: rest)

def words (f : String × Option String) := f.1 :: f.2.toList

/-- Grouping preserves every token exactly once and in its original order,
including a trailing option with no argument. -/
theorem group_preserves (paired : String → Bool) (xs : List String) :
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

end PkgFragment
