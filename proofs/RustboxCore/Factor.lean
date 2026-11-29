namespace RustboxCore.Factor

def listProd : List Nat → Nat := List.foldr (· * ·) 1

def factorFuel : Nat → Nat → Nat → List Nat
  | 0, n, _ => if 2 ≤ n then [n] else []
  | fuel + 1, n, d =>
    if n < 2 then []
    else if d * d > n then [n]
    else if n % d == 0 then d :: factorFuel fuel (n / d) d
    else factorFuel fuel n (d + 1)

def trialFactorize (n : Nat) : List Nat :=
  if n < 2 then [] else factorFuel n n 2

theorem factorFuel_all_ge_two (fuel n d : Nat) (hd : 2 ≤ d) :
    ∀ p ∈ factorFuel fuel n d, 2 ≤ p := by
  induction fuel generalizing n d with
  | zero =>
    unfold factorFuel
    split
    · next h =>
      intro p hp
      simp at hp
      subst hp
      exact h
    · intro p hp
      simp at hp
  | succ f ih =>
    unfold factorFuel
    split
    · intro p hp; simp at hp
    · split
      · next hge _ =>
        intro p hp
        simp at hp
        subst hp
        omega
      · split
        · intro p hp
          simp only [List.mem_cons] at hp
          rcases hp with rfl | hmem
          · exact hd
          · exact ih (n / d) d hd p hmem
        · intro p hp
          exact ih n (d + 1) (by omega) p hp

theorem factorFuel_prod (fuel n d : Nat) (hn : 2 ≤ n) (hd : 2 ≤ d) :
    listProd (factorFuel fuel n d) = n := by
  induction fuel generalizing n d with
  | zero =>
    unfold factorFuel
    simp [hn, listProd]
  | succ f ih =>
    unfold factorFuel
    have hnot : ¬ (n < 2) := by omega
    simp only [hnot, ↓reduceIte]
    split
    · simp [listProd]
    · next hsq =>
      split
      · next hmod =>
        have hdvd : d ∣ n := Nat.dvd_of_mod_eq_zero (beq_iff_eq.mp hmod)
        have hd_le_q : d ≤ n / d := (Nat.le_div_iff_mul_le (by omega)).mpr (by omega)
        have hq : 2 ≤ n / d := by omega
        change d * listProd (factorFuel f (n / d) d) = n
        rw [ih (n / d) d hq hd, Nat.mul_comm, Nat.div_mul_cancel hdvd]
      · exact ih n (d + 1) hn (by omega)

theorem trialFactorize_prod (n : Nat) (hn : 1 ≤ n) :
    listProd (trialFactorize n) = n := by
  unfold trialFactorize
  split
  · next h =>
    have : n = 1 := by omega
    subst this
    rfl
  · next h =>
    exact factorFuel_prod n n 2 (by omega) (by omega)

end RustboxCore.Factor
