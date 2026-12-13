import Std

-- tests/m4-mir.py appends the definitions extracted from each target's
-- release MIR and instantiates these contracts. No native_decide or axioms.
namespace MacroSpec

def initial (n : Nat) : Bool :=
  (65 ≤ n && n ≤ 90) || (97 ≤ n && n ≤ 122) || n == 95

def rest (n : Nat) : Bool := initial n || (48 ≤ n && n ≤ 57)

-- Independent precedence tiers, lowest to highest. Tokens outside the
-- infix grammar must stop precedence climbing.
def precedence (op : String) : Nat :=
  let tiers := [["LOr"], ["LAnd"], ["Or"], ["Xor"], ["And"],
    ["Assign","Eq","NotEq"], ["Ls","Lseq","Gt","Gteq"], ["LShift","RShift"],
    ["Plus","Minus"], ["Times","Divide","Modulo"], ["Exponent"]]
  match tiers.findIdx? (·.contains op) with
  | some i => i+1
  | none => 0

-- Current file line and whether its trailing newline is waiting for the
-- next character. The specification advances one byte at a time.
abbrev Position := Nat × Bool
def step (p : Position) (b : Nat) : Position :=
  (p.1 + p.2.toNat, b == 10)

def cursor (p : Position) := p.1 + p.2.toNat

theorem countLines (xs : List Nat) (p : Position) :
    cursor (xs.foldl step p) = cursor p + xs.count 10 := by
  induction xs generalizing p with
  | nil => simp
  | cons x xs ih =>
    rw [List.foldl_cons, ih, List.count_cons]
    by_cases h : x = 10 <;> simp [cursor, step, h] <;> omega

theorem lastByte (xs : List Nat) (p : Position) :
    (xs.foldl step p).2 = (xs.getLast?.map (· == 10)).getD p.2 := by
  induction xs generalizing p with
  | nil => rfl
  | cons x xs ih =>
    rw [List.foldl_cons, ih]
    cases xs <;> rfl

-- Exact specified result for a bulk update. Intermediate natural additions
-- fit a 64-bit usize when the incoming cursor plus the slice length fits.
def bulk (p : Position) (xs : List Nat) : Position :=
  if xs.isEmpty then p else
    let n := xs.count 10
    if xs.getLast? == some 10 then (cursor p + (n-1), true)
    else (cursor p + n, false)

theorem bulkCorrect (p : Position) (xs : List Nat) :
    bulk p xs = xs.foldl step p := by
  have h := countLines xs p
  have last := lastByte xs p
  cases xs with
  | nil => rfl
  | cons x xs =>
    let ys := x :: xs
    obtain ⟨b,hb⟩ : ∃ b, ys.getLast? = some b := ⟨_, List.getLast?_eq_some_getLast (by simp [ys])⟩
    change bulk p ys = ys.foldl step p
    change (ys.foldl step p).2 = (ys.getLast?.map (· == 10)).getD p.2 at last
    have ne : ys.isEmpty = false := rfl
    have hn : (ys.foldl step p).1 + (ys.foldl step p).2.toNat = cursor p + ys.count 10 := h
    rw [hb] at last
    by_cases he : b = 10
    · have pos : 0 < ys.count 10 := List.count_pos_iff.mpr (by
        subst b
        exact List.mem_of_getLast? hb)
      simp [he] at last
      apply Prod.ext <;> simp [bulk, ne, hb, he, last] <;> simp [last] at hn <;> omega
    · have hbne : (b == 10) = false := by simp [he]
      simp [hbne] at last
      apply Prod.ext <;> simp [bulk, ne, hb, he, last] <;> simp [last] at hn <;> omega

theorem bound (p : Position) (xs : List Nat) (fits : cursor p + xs.length < 2^64) :
    cursor (bulk p xs) < 2^64 := by
  rw [bulkCorrect, countLines]
  have := List.count_le_length (a := 10) (l := xs)
  omega

theorem splitInvariant (p : Position) (a b : List Nat) :
    bulk (bulk p a) b = bulk p (a ++ b) := by
  simp only [bulkCorrect, List.foldl_append]

-- Successful reads are finite, nonempty chunks, followed by EOF. Compacting
-- the consumed prefix must preserve every byte of outstanding lookahead.
def look (i : Nat) (buf : List Nat) : List (List Nat) → Option Nat
  | [] => buf[i]?
  | r :: rs => if i < buf.length then buf[i]? else look i (buf ++ r) rs

theorem lookCorrect (i : Nat) (buf : List Nat) (reads : List (List Nat)) :
    look i buf reads = (buf ++ reads.flatten)[i]? := by
  induction reads generalizing buf with
  | nil => simp [look]
  | cons r rs ih =>
    rw [look]
    split
    · exact (List.getElem?_append_left ‹i < buf.length›).symm
    · rw [ih, List.flatten_cons, List.append_assoc]

theorem compactCorrect (consumed unread : List Nat) (i : Nat) (reads : List (List Nat)) :
    look i ((consumed ++ unread).drop consumed.length) reads =
      (unread ++ reads.flatten)[i]? := by
  simp [lookCorrect]

def add64 (x y : Nat) := (x + y) % 2^64
theorem add64_assoc (x y z : Nat) : add64 (add64 x y) z = add64 (x+y) z := by
  simp [add64, Nat.mod_add_mod]

theorem fits64 (p : Position) (xs : List Nat) (h : cursor p + xs.length < 2^64)
    (k : Nat) (hk : k ≤ xs.count 10) : add64 (cursor p) k = cursor p + k := by
  have := List.count_le_length (a := 10) (l := xs)
  exact Nat.mod_eq_of_lt (by omega)

end MacroSpec
