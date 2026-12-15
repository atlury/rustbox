import Std

/- Crochemore and Perrin, JACM 38 (1991), sections 2–5.
   Zero-based positions. All access predicates carry an explicit length. -/
namespace TwoWay
abbrev Bytes := Nat → UInt8
variable {x t : Bytes} {m n c p q a d i : Nat}

def Occurs (x t : Bytes) (m n a : Nat) : Prop :=
  a + m ≤ n ∧ ∀ j < m, x j = t (a + j)

def First (x t : Bytes) (m n : Nat) (result : Option Nat) : Prop :=
  match result with
  | none => ∀ a, ¬Occurs x t m n a
  | some a => Occurs x t m n a ∧ ∀ b < a, ¬Occurs x t m n b

theorem empty : First x t 0 n (some 0) := by
  simp [First, Occurs]

theorem tooShort (h : n < m) : First x t m n none := by
  intro a hit
  have := hit.1
  omega

def Period (x : Bytes) (m p : Nat) : Prop :=
  ∀ j, j + p < m → x j = x (j + p)

-- A local period compares only pairs straddling the cut.
def Cross (x : Bytes) (m c d : Nat) : Prop :=
  ∀ j, j < c → c ≤ j + d → j + d < m → x j = x (j + d)

structure Critical (x : Bytes) (m c p : Nat) : Prop where
  cut : c < p
  bound : p ≤ m
  period : Period x m p
  least : ∀ d, 0 < d → Cross x m c d → p ≤ d

-- The measured period of the right factor. Unlike p, q need not
-- be a period of the entire needle.
structure RightPeriod (x : Bytes) (m c q : Nat) : Prop where
  pos : 0 < q
  fits : c + q ≤ m
  suffixEq : ∀ j, c ≤ j → j + q < m → x j = x (j + q)
  minimal : ∀ r, 0 < r → (∀ j, c ≤ j → j + r < m → x j = x (j + r)) → q ≤ r

theorem periodChoice (h : Critical x m c p) (r : RightPeriod x m c q) :
    ((∀ j < c, x j = x (j + q)) → q = p) ∧
    (¬(∀ j < c, x j = x (j + q)) → max c (m - c) + 1 ≤ p) := by
  have cut := h.cut
  have le := r.minimal p (by omega) (fun j _ => h.period j)
  constructor
  · intro agrees
    exact Nat.le_antisymm le (h.least q r.pos (fun j lt _ _ => agrees j lt))
  intro disagrees
  by_cases fits : c + p ≤ m
  · have eq : q = p := by
      apply Classical.byContradiction
      intro ne
      have cross : Cross x m c (p - q) := by
        intro j lt ge _
        have same := r.suffixEq (j + (p - q)) ge (by omega)
        rw [show j + (p - q) + q = j + p by omega] at same
        exact (h.period j (by omega)).trans same.symm
      have := h.least (p - q) (by omega) cross
      have := r.pos
      omega
    apply False.elim
    apply disagrees
    intro j lt
    rw [eq]
    exact h.period j (by omega)
  omega

-- Lemma 2.1 in the direction needed by the forward scan. Subtract
-- a global period until the remaining local repetition must be zero.
theorem extendsRight (h : Critical x m c p) (fits : c + d ≤ m)
    (localRep : Cross x m c d) : Period x m d := by
  induction d using Nat.strongRecOn with
  | ind d ih =>
    by_cases zero : d = 0
    · simp [zero, Period]
    have pos := h.cut
    have le := h.least d (by omega) localRep
    have shorter : Cross x m c (d - p) := by
      intro j lt ge inside
      have eq := h.period (j + (d - p)) (by omega)
      rw [show j + (d - p) + p = j + d by omega] at eq
      exact (localRep j lt (by omega) (by omega)).trans eq.symm
    have rest := ih (d - p) (by omega) (by omega) shorter
    intro j hj
    have eq := h.period (j + (d - p)) (by omega)
    rw [show j + (d - p) + p = j + d by omega] at eq
    exact (rest j (by omega)).trans eq

theorem overlap (matched : ∀ j, c ≤ j → j < i → x j = t (a + j))
    (fit : i = m ∨ c + d ≤ i) (hit : Occurs x t m n (a + d)) :
    Cross x m c d := by
  intro j lt ge inside
  rw [hit.2 j (by omega), matched (j + d) ge (by omega)]
  congr 1
  omega

-- The next candidate starts at a + i - c + 1.
theorem rightMismatch (h : Critical x m c p) (bound : i < m)
    (matched : ∀ j, c ≤ j → j < i → x j = t (a + j))
    (bad : x i ≠ t (a + i)) (early : c + d ≤ i) :
    ¬Occurs x t m n (a + d) := by
  intro hit
  have rep := extendsRight h (d := d) (by omega) (overlap matched (.inr early) hit)
  have eq := rep (i - d) (by omega)
  rw [show i - d + d = i by omega] at eq
  apply bad
  rw [← eq, hit.2 (i - d) (by omega)]
  congr 1
  omega

-- q can be the true period or any conservative lower bound.
theorem leftMismatch (h : Critical x m c p) (shift : q ≤ p)
    (right : ∀ j, c ≤ j → j < m → x j = t (a + j))
    (bound : i < c) (bad : x i ≠ t (a + i)) (early : d < q) :
    ¬Occurs x t m n (a + d) := by
  intro hit
  by_cases zero : d = 0
  · subst d
    exact bad (hit.2 i (by have := h.cut; have := h.bound; omega))
  have := h.least d (by omega) (overlap right (.inl rfl) hit)
  omega

theorem remember (h : Critical x m c p)
    (right : ∀ j, c ≤ j → j < m → x j = t (a + j)) (lt : i < m - p) :
    x i = t (a + p + i) := by
  have := h.cut
  rw [h.period i (by omega), right (i + p) (by omega) (by omega)]
  congr 1
  omega

theorem anchor (ne : 0 < m) (skip : ∀ j < d, t (a + (m - 1) + j) ≠ x (m - 1))
    (lt : i < d) : ¬Occurs x t m n (a + i) := by
  intro hit
  apply skip i lt
  rw [hit.2 (m - 1) (by omega)]
  congr 1
  omega

-- Accumulate exclusions from each skip into the earliest-match specification.
def Clear (x t : Bytes) (m n a : Nat) : Prop := ∀ b < a, ¬Occurs x t m n b

theorem advance (prior : Clear x t m n a)
    (skip : ∀ j < d, ¬Occurs x t m n (a + j)) : Clear x t m n (a + d) := by
  intro b lt
  by_cases old : b < a
  · exact prior b old
  simpa [Nat.add_sub_cancel' (Nat.le_of_not_gt old)] using skip (b - a) (by omega)

theorem exhausted (prior : Clear x t m n a) (done : n < a + m) :
    First x t m n none := by
  intro b hit
  exact prior b (by have := hit.1; omega) hit

theorem found (prior : Clear x t m n a) (fits : a + m ≤ n)
    (mem : ∀ j < i, x j = t (a + j))
    (left : ∀ j, i ≤ j → j < c → x j = t (a + j))
    (right : ∀ j, max c i ≤ j → j < m → x j = t (a + j)) :
    First x t m n (some a) := by
  refine ⟨⟨fits, ?_⟩, prior⟩
  intro j lt
  by_cases before : j < i
  · exact mem j before
  by_cases low : j < c
  · exact left j (by omega) low
  exact right j (by omega) lt

-- Comparison budget for the right and left scans. Each advance by d
-- earns 2*d comparisons, plus credit for previously matched bytes past c.
def Budget (c a memory spent : Nat) : Prop := spent ≤ 2*a + (memory - c)

variable {s cost : Nat}

theorem mismatchBudget (prior : Budget c a s cost) (start : max c s ≤ i) :
    a < a + (i - c + 1) ∧
    Budget c (a + (i - c + 1)) 0 (cost + (i - max c s + 1)) := by
  unfold Budget at *
  omega

-- A complete right scan and a failed left scan together cost at most m-s.
theorem shiftBudget (prior : Budget c a s cost) (cut : c < q) (valid : s ≤ m)
    (next : d = m - q ∨ m ≤ 2*q) :
    a < a + q ∧ Budget c (a + q) d (cost + (m - s)) := by
  unfold Budget at *
  omega

theorem finalBudget (prior : Budget c a s cost) (fits : a + m ≤ n) (valid : s ≤ m) :
    cost + (m - s) ≤ 2*n := by
  unfold Budget at *
  omega

-- Maximal suffix arithmetic with l = left + 1 in wrapping representation.
-- The sentinel left = usize::MAX corresponds to l = 0.
def Valid (m l r k p : Nat) : Prop :=
  l ≤ r ∧ 1 ≤ k ∧ k ≤ p ∧ l + p ≤ r + 1 ∧ r + k ≤ m

inductive Step : Nat → Nat → Nat → Nat → Nat → Nat → Nat → Nat → Prop
  | less : Step l r k z l (r+k) 1 (r+k+1-l)
  | more : Step l r k z (r+1) (r+1) 1 1
  | equal (ne : k ≠ z) : Step l r k z l r (k+1) z
  | repeatBlock : Step l r z z l (r+z) 1 z

theorem initial (pos : 0 < m) : Valid m 0 0 1 1 := by unfold Valid; omega

theorem suffixStep {l r k l' r' k' p' : Nat} (v : Valid m l r k p)
    (go : r + k < m) (step : Step l r k p l' r' k' p') :
    l + k - 1 < m ∧ Valid m l' r' k' p' ∧
    l + r + k < l' + r' + k' ∧ l' + r' + k' ≤ 2*m := by
  unfold Valid at *
  cases step <;> omega

theorem suffixResult {l r k : Nat} (v : Valid m l r k p) :
    l < m ∧ 0 < p ∧ l + p ≤ m := by
  unfold Valid at *
  omega

end TwoWay
