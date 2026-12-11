import Std

namespace PkgVersion

-- One numeric segment from pc.rs. The executable compares normalized lengths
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

end PkgVersion
