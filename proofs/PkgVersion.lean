import Std

namespace PkgVersion

-- One numeric segment from version.rs. The executable compares normalized lengths
-- and then the first differing ASCII digit. Values here are unbounded naturals.
abbrev Digit := Fin 10

def value : List Digit → Nat
  | [] => 0
  | d :: rest => d.val * 10 ^ rest.length + value rest

private theorem place_lt {a b x y place : Nat}
    (hab : a < b) (hx : x < place) : a * place + x < b * place + y := by
  have le := Nat.mul_le_mul_right place (Nat.succ_le_of_lt hab)
  rw [Nat.succ_mul] at le
  omega

theorem below_place (ds : List Digit) : value ds < 10 ^ ds.length := by
  induction ds with
  | nil => decide
  | cons d ds ih =>
    simp only [value, List.length_cons, Nat.pow_succ]
    simpa [Nat.mul_comm] using place_lt (y := 0) d.isLt ih

theorem drop_zeroes (ds : List Digit) :
    value (ds.dropWhile (fun d => d.val == 0)) = value ds := by
  induction ds with
  | nil => rfl
  | cons d ds ih =>
    by_cases h : d.val = 0
    · simp [List.dropWhile, h, value, ih]
    · have keep : (d.val == 0) = false := beq_eq_false_iff_ne.mpr h
      simp [List.dropWhile, keep, value]

def lexLess : List Digit → List Digit → Prop
  | a :: xs, b :: ys => a.val < b.val ∨ (a = b ∧ lexLess xs ys)
  | _, _ => False

theorem equal_length {xs ys : List Digit} (h : xs.length = ys.length) :
    lexLess xs ys ↔ value xs < value ys := by
  induction xs generalizing ys with
  | nil => cases ys <;> simp_all [lexLess, value]
  | cons a xs ih =>
    cases ys with
    | nil => simp at h
    | cons b ys =>
      simp only [List.length_cons, Nat.succ.injEq] at h
      simp only [lexLess, value, h]
      have hx := below_place xs
      rw [h] at hx
      rcases Nat.lt_trichotomy a.val b.val with l | e | g
      · have n := place_lt (y := value ys) l hx
        simp [l, n]
      · have eq : a = b := Fin.ext e
        subst b
        simpa using ih h
      · have n := place_lt (y := value xs) g (below_place ys)
        have ne : a ≠ b := by intro e; subst b; omega
        simp [Nat.not_lt_of_gt g, ne, Nat.not_lt_of_gt n]

theorem shorter {xs ys : List Digit} {head : Digit}
    (h : xs.length ≤ ys.length) (nonzero : head.val ≠ 0) :
    value xs < value (head :: ys) := by
  have p := Nat.pow_le_pow_right (by decide : 0 < 10) h
  have q := Nat.mul_le_mul_right (10 ^ ys.length) (show 1 ≤ head.val by omega)
  simp only [Nat.one_mul] at q
  have b := below_place xs
  simp only [value]
  omega

/-- Rust byte strings in the C-locale comparison profile. -/
abbrev Bytes := List UInt8
abbrev Key := Nat × Nat × Bytes
def keyCmp (a b : Key) := (compare a.1 b.1).then
  ((compare a.2.1 b.2.1).then (compare a.2.2 b.2.2))

inductive Class | letter | digit | tilde | other deriving DecidableEq, Repr
def classify (b : UInt8) : Class :=
  if (65 ≤ b && b ≤ 90) || (97 ≤ b && b ≤ 122) then .letter
  else if 48 ≤ b && b ≤ 57 then .digit
  else if b == 126 then .tilde else .other

def foldCase (b : UInt8) := if 65 ≤ b && b ≤ 90 then b + 32 else b

/-- Only letters and digits form multi-byte chunks. Predicates for chunk_by
see adjacent bytes. In particular two consecutive tildes are separate chunks. -/
def joins (k : Class) (a b : UInt8) := classify a == k && classify b == k

private def adjacent (f : UInt8 → UInt8 → Bool) (prev : UInt8) :
    Bytes → Bytes × Bytes
  | [] => ([], [])
  | x :: xs =>
    if f prev x then
      let (front, back) := adjacent f x xs
      (x :: front, back)
    else ([], x :: xs)

private theorem remaining_le (f : UInt8 → UInt8 → Bool) (prev : UInt8) (xs : Bytes) :
    (adjacent f prev xs).2.length ≤ xs.length := by
  induction xs generalizing prev with
  | nil => exact Nat.le_refl 0
  | cons x xs ih =>
    by_cases h : f prev x <;> simp [adjacent, h]
    exact Nat.le_succ_of_le (ih x)

private def chunks (f : UInt8 → UInt8 → Bool) : Bytes → List Bytes
  | [] => []
  | x :: xs =>
    let run := adjacent f x xs
    (x :: run.1) :: chunks f run.2
termination_by xs => xs.length
decreasing_by
  exact Nat.lt_succ_of_le (remaining_le _ _ _)

inductive Payload | empty | raw | significant deriving DecidableEq
structure Rule where
  test : Class
  rank : Nat
  payload : Payload
structure Program where
  grouped : List Class
  rules : List Rule
  ending : Nat

def program : Program :=
  ⟨[.letter, .digit], [⟨.tilde, 0, .empty⟩, ⟨.letter, 2, .raw⟩, ⟨.digit, 3, .significant⟩], 1⟩

def Rule.key (rule : Rule) (xs : Bytes) : Key :=
  match rule.payload with
  | .empty => (rule.rank, 0, [])
  | .raw => (rule.rank, 0, xs)
  | .significant =>
    let digits := xs.drop (xs.findIdx (· != 48))
    (rule.rank, digits.length, digits)

def Program.keys (p : Program) (xs : Bytes) : List Key :=
  let runs := chunks (fun a b => p.grouped.any (fun k => joins k a b)) xs
  runs.filterMap (fun run => do
    let x ← run.head?
    let rule ← p.rules.find? (fun r => r.test == classify x)
    return rule.key run) ++ [(p.ending, 0, [])]

def Program.eval (p : Program) (a b : Bytes) : Ordering :=
  if a.map foldCase == b.map foldCase then .eq else List.compareLex keyCmp (p.keys a) (p.keys b)

/-- Independent scanner: consume a maximal ASCII run from the head, skip
separators, and emit tildes individually. -/
def referenceKeys : Bytes → List Key
  | [] => [(1, 0, [])]
  | x :: xs =>
    match classify x with
    | .letter =>
      let pred := fun b => classify b == .letter
      (2, 0, x :: xs.takeWhile pred) :: referenceKeys (xs.dropWhile pred)
    | .digit =>
      let pred := fun b => classify b == .digit
      let digits := (x :: xs.takeWhile pred).dropWhile (· == 48)
      (3, digits.length, digits) :: referenceKeys (xs.dropWhile pred)
    | .tilde => (0, 0, []) :: referenceKeys xs
    | .other => referenceKeys xs
termination_by xs => xs.length
decreasing_by all_goals simp_wf; all_goals first | decreasing_trivial | (
  apply Nat.lt_succ_of_le
  rw [List.dropWhile_eq_drop_findIdx_not, List.length_drop]
  omega)

private theorem run_span (k : Class) (hk : k = .letter ∨ k = .digit) (x : UInt8)
    (hx : classify x = k) (xs : Bytes) :
    adjacent (fun a b => program.grouped.any (fun c => joins c a b)) x xs =
      (xs.takeWhile (fun b => classify b == k), xs.dropWhile (fun b => classify b == k)) := by
  induction xs generalizing x with
  | nil => rfl
  | cons b bs ih =>
    by_cases hb : classify b = k
    · have rest := ih b hb
      rcases hk with rfl | rfl <;>
        simpa [adjacent, program, joins, hx, hb, List.takeWhile, List.dropWhile] using
          congrArg (fun p : Bytes × Bytes => (b :: p.1, p.2)) rest
    · have miss : (classify b == k) = false := beq_eq_false_iff_ne.mpr hb
      rcases hk with rfl | rfl <;> simp [adjacent, program, joins, hx, miss, List.takeWhile, List.dropWhile]

private theorem single_span (x : UInt8) (hx : classify x = .tilde ∨ classify x = .other)
    (xs : Bytes) : adjacent (fun a b => program.grouped.any (fun c => joins c a b)) x xs = ([], xs) := by
  cases xs with
  | nil => rfl
  | cons b bs => rcases hx with hx | hx <;> simp [adjacent, program, joins, hx]

theorem keys_correct (xs : Bytes) : program.keys xs = referenceKeys xs := by
  induction xs using referenceKeys.induct with
  | case1 => simp [Program.keys, chunks, referenceKeys, program]
  | case2 x xs h pred ih =>
    simp only [Program.keys] at ih ⊢
    rw [chunks, run_span .letter (Or.inl rfl) _ h, referenceKeys]
    simpa [program, h, Rule.key] using congrArg ((2, 0, x :: xs.takeWhile (fun b => classify b == .letter)) :: ·) ih
  | case3 x xs h pred ih =>
    simp only [Program.keys] at ih ⊢
    rw [chunks, run_span .digit (Or.inr rfl) _ h, referenceKeys]
    have trim (bs : Bytes) : bs.drop (bs.findIdx (· != 48)) = bs.dropWhile (· == 48) :=
      (List.dropWhile_eq_drop_findIdx_not (p := (· == 48))).symm
    simpa [program, h, Rule.key, trim, pred] using
      congrArg (((3, ((x :: xs.takeWhile pred).dropWhile (· == 48)).length, (x :: xs.takeWhile pred).dropWhile (· == 48)) : Key) :: ·) ih
  | case4 x xs h ih =>
    simp only [Program.keys] at ih ⊢
    rw [chunks, single_span _ (Or.inl h), referenceKeys]
    simpa [program, h, Rule.key] using congrArg (((0,0,[]) : Key) :: ·) ih
  | case5 x xs h ih =>
    simp only [Program.keys] at ih ⊢
    rw [chunks, single_span _ (Or.inr h), referenceKeys]
    simpa [program, h] using ih

theorem comparator_correct (a b : Bytes) :
    program.eval a b =
      (if a.map foldCase = b.map foldCase then .eq else List.compareLex keyCmp (referenceKeys a) (referenceKeys b)) := by
  simp [Program.eval, keys_correct]

private def asciiDigit (d : Digit) : UInt8 := UInt8.ofNat (48 + d.val)

private theorem ascii_value (d : Digit) : (asciiDigit d).toNat = 48 + d.val := by
  simp [asciiDigit, UInt8.toNat_ofNat, Nat.mod_eq_of_lt (show 48 + d.val < 256 by omega)]

private theorem ascii_lt (a b : Digit) : asciiDigit a < asciiDigit b ↔ a.val < b.val := by
  simp [UInt8.lt_iff_toNat_lt, ascii_value]

private theorem spelling_lt (xs ys : List Digit) (h : xs.length = ys.length) :
    compare (xs.map asciiDigit) (ys.map asciiDigit) = .lt ↔ value xs < value ys := by
  rw [← equal_length h]
  induction xs generalizing ys with
  | nil => cases ys <;> simp_all [lexLess]
  | cons a xs ih =>
    cases ys with
    | nil => simp at h
    | cons b ys =>
      simp only [List.length_cons, Nat.succ.injEq] at h
      simp only [List.map_cons, List.compare_cons_cons, lexLess]
      rcases Nat.lt_trichotomy a.val b.val with hl | he | hg
      · have c := Std.compare_eq_lt.mpr ((ascii_lt a b).mpr hl)
        simp [hl, c]
      · have e := Fin.ext he; subst b
        simp [ih ys h]
      · have c := Std.compare_eq_gt.mpr ((ascii_lt b a).mpr hg)
        have ne : a ≠ b := fun e => by subst b; omega
        simp [c, ne, Nat.not_lt_of_gt hg]

private def norm (xs : List Digit) := xs.dropWhile (fun d => d.val == 0)
private def numericRule : Rule := ⟨.digit, 3, .significant⟩

private theorem digit_key (xs : List Digit) :
    numericRule.key (xs.map asciiDigit) = (3, (norm xs).length, (norm xs).map asciiDigit) := by
  have trim (bs : Bytes) : bs.drop (bs.findIdx (· != 48)) = bs.dropWhile (· == 48) :=
    (List.dropWhile_eq_drop_findIdx_not (p := (· == 48))).symm
  have mapped : (xs.map asciiDigit).dropWhile (· == 48) = (norm xs).map asciiDigit := by
    induction xs with
    | nil => rfl
    | cons d ds ih =>
      have eqz : (asciiDigit d == 48) = (d.val == 0) := by
        by_cases z : d.val = 0
        · simp [asciiDigit, z]
        · have n : asciiDigit d ≠ 48 := by
            intro bad
            have := ascii_value d
            rw [bad] at this
            change 48 = _ at this
            omega
          rw [beq_eq_false_iff_ne.mpr n, beq_eq_false_iff_ne.mpr z]
      simp only [List.map_cons, norm, List.dropWhile_cons, eqz]
      split <;> first | exact ih | rfl
  simp only [numericRule, Rule.key, trim, mapped, List.length_map]

private theorem shorter_norm {xs ys : List Digit} (h : (norm xs).length < (norm ys).length) :
    value xs < value ys := by
  rw [← drop_zeroes xs, ← drop_zeroes ys]
  change value (norm xs) < value (norm ys)
  have head := List.head?_dropWhile_not (fun d : Digit => d.val == 0) ys
  generalize hy : norm ys = ysNorm at h ⊢
  rw [show ys.dropWhile (fun d => d.val == 0) = ysNorm from hy] at head
  cases ysNorm with
  | nil => simp at h
  | cons y tail =>

    exact shorter (Nat.le_of_lt_succ h) (by simpa using head)

/-- The numeric tuple used by the actual rule orders ASCII digit runs by
their unbounded decimal values, including all-zero runs. -/
theorem numeric_key_lt (xs ys : List Digit) :
    keyCmp (numericRule.key (xs.map asciiDigit)) (numericRule.key (ys.map asciiDigit)) = .lt ↔
      value xs < value ys := by
  rw [digit_key, digit_key]
  simp only [keyCmp, Std.ReflOrd.compare_self, Ordering.eq_then]
  rcases Nat.lt_trichotomy (norm xs).length (norm ys).length with h | h | h
  · simp [Nat.compare_eq_lt.mpr h, shorter_norm h]
  · rw [Nat.compare_eq_eq.mpr h, Ordering.eq_then, spelling_lt _ _ h]
    simp [norm, drop_zeroes]
  · simp [Nat.compare_eq_gt.mpr h, Nat.not_lt_of_gt (shorter_norm h)]

/- The source boundary is the following small fragment of safe Rust. A Program
denotes keys built by chunk_by, filter_map, and a final singleton. Its rendering
uses the corresponding slice/iterator operations and Rust's tuple Ord. Lean
checks the complete Rust module, so a change to a predicate, pattern, key,
fast path or iterator order requires rechecking the interpretation. The
library contracts, compiler and this renderer are trusted at this boundary. -/

private def Class.rustPattern : Class → String
  | .letter => "b'A'..=b'Z' | b'a'..=b'z'"
  | .digit => "b'0'..=b'9'"
  | .tilde => "b'~'"
  | .other => "x if !x.is_ascii_alphanumeric() && *x != b'~'"

private def Class.rustTest (k : Class) (v : String) : String :=
  match k with
  | .letter => v ++ ".is_ascii_alphabetic()"
  | .digit => v ++ ".is_ascii_digit()"
  | .tilde => "*" ++ v ++ " == b'~'"
  | .other => "!" ++ v ++ ".is_ascii_alphanumeric() && *" ++ v ++ " != b'~'"

private def Rule.rust (r : Rule) : String :=
  let someKey := fun len bytes => "Some((" ++ toString r.rank ++ ", " ++ len ++ ", " ++ bytes ++ "))"
  let result := match r.payload with
    | .empty => someKey "0" "&[]" ++ ","
    | .raw => someKey "0" "run" ++ ","
    | .significant => "{\n            let first = run.iter().position(|&c| c != b'0').unwrap_or(run.len());\n            let digits = &run[first..];\n            " ++
        someKey "digits.len()" "digits" ++ "\n        }"
  "        " ++ r.test.rustPattern ++ " => " ++ result ++ "\n"

private def Program.rust (p : Program) : String :=
  let both := fun k : Class => "(" ++ k.rustTest "a" ++ " && " ++ k.rustTest "b" ++ ")"
  r#"// SPDX-License-Identifier: GPL-3.0-or-later
use core::cmp::Ordering;

// Lexicographic fields: segment kind, significant digit count, byte spelling.
// A tilde sorts before exhaustion, then letters, then numeric segments.
type Key<'a> = (u8, usize, &'a [u8]);

fn key(run: &[u8]) -> Option<Key<'_>> {
    match run.first()? {
"# ++ String.join (p.rules.map Rule.rust) ++ r#"        _ => None,
    }
}

fn parts(bytes: &[u8]) -> impl Iterator<Item = Key<'_>> {
    bytes
        .chunk_by(|a, b| {
            "# ++ String.intercalate "\n                || " (p.grouped.map both) ++ r#"
        })
        .filter_map(key)
        .chain(core::iter::once(("# ++ toString p.ending ++ r#", 0, &[][..])))
}

pub(super) fn vercmp(a: &str, b: &str) -> Ordering {
    if a.eq_ignore_ascii_case(b) {
        Ordering::Equal
    } else {
        parts(a.as_bytes()).cmp(parts(b.as_bytes()))
    }
}
"#

set_option maxHeartbeats 4000000 in
set_option maxRecDepth 8192 in
theorem production_comparator :
    program.rust = (include_str "../applets/pkgconf/src/version.rs") ∧
    ∀ a b, program.eval a b =
      (if a.map foldCase = b.map foldCase then .eq else List.compareLex keyCmp (referenceKeys a) (referenceKeys b)) :=
  ⟨by decide, comparator_correct⟩

/-- Direct constraints consume trimmed operands. The comparison result alone
determines the verdict once the operator has been parsed. -/
inductive Relation | eq | ne | lt | le | gt | ge deriving DecidableEq

def Relation.accepts (r : Relation) (o : Ordering) := match r with
  | .eq => o == Ordering.eq | .ne => o != Ordering.eq | .lt => o == Ordering.lt
  | .le => o != Ordering.gt | .gt => o == Ordering.gt | .ge => o != Ordering.lt

private def operators : List (List String × Relation) :=
  [(["=", "=="], .eq), (["!="], .ne), (["<"], .lt), (["<="], .le),
   ([">"], .gt), ([">="], .ge)]

def allows (op : String) (o : Ordering) :=
  (operators.find? (fun row => row.1.contains op)).any (fun row => row.2.accepts o)

private def Relation.rust : Relation → String
  | .eq => "== Ordering::Equal" | .ne => "!= Ordering::Equal"
  | .lt => "== Ordering::Less" | .le => "!= Ordering::Greater"
  | .gt => "== Ordering::Greater" | .ge => "!= Ordering::Less"

private def constraintSource :=
  "pub(super) fn check_ver(actual: &str, op: &str, want: &str) -> bool {\n    let ord = vercmp(actual.trim(), want.trim());\n    match op {\n" ++
  String.join (operators.map fun (names, rel) =>
    "        " ++ String.intercalate " | " (names.map fun n => "\"" ++ n ++ "\"") ++
      " => ord " ++ rel.rust ++ ",\n") ++ "        _ => false,\n    }\n}\n"

theorem supported_constraints (o : Ordering) :
    allows "=" o = (o == Ordering.eq) ∧ allows "==" o = (o == Ordering.eq) ∧
    allows "!=" o = (o != Ordering.eq) ∧ allows "<" o = (o == Ordering.lt) ∧
    allows "<=" o = (o != Ordering.gt) ∧ allows ">" o = (o == Ordering.gt) ∧
    allows ">=" o = (o != Ordering.lt) := by cases o <;> decide

theorem unknown_constraint (op : String) (h : op ∉ ["=", "==", "!=", "<", "<=", ">", ">="])
    (o : Ordering) : allows op o = false := by
  simp only [List.mem_cons, List.not_mem_nil, or_false, not_or] at h
  rcases h with ⟨a,b,c,d,e,f,g⟩
  simp [allows, operators, a, b, c, d, e, f, g]

-- Check the production dispatcher against the same table at elaboration time.
#guard (include_str "../applets/pkgconf/src/pc.rs").startsWith
  ("// SPDX-License-Identifier: GPL-3.0-or-later\nuse super::*;\nuse crate::fragment::words;\nuse core::cmp::Ordering;\n" ++ constraintSource)

end PkgVersion
