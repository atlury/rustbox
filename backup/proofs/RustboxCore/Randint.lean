namespace RustboxCore.Randint

def lastUsable (randmax genmax : Nat) : Nat :=
  randmax - ((randmax - genmax) % (genmax + 1))

def randintReduced (randnum genmax : Nat) : Nat :=
  randnum % (genmax + 1)

def bitWidth (n : Nat) : Nat :=
  if n == 0 then 0 else n.log2 + 1

def randpermBound (h n : Nat) : Nat :=
  ((bitWidth n + 1) * h + 7) / 8

theorem randintReduced_le_genmax (randnum genmax : Nat) :
    randintReduced randnum genmax ≤ genmax := by
  unfold randintReduced
  have hlt : randnum % (genmax + 1) < genmax + 1 := Nat.mod_lt randnum (Nat.succ_pos genmax)
  omega

theorem randint_accept_quotient_le
    (randnum randmax genmax : Nat)
    (hlt : genmax < randmax)
    (hle : randnum ≤ lastUsable randmax genmax) :
    randnum / (genmax + 1) ≤ (randmax - genmax) / (genmax + 1) := by
  unfold lastUsable at hle
  have hc : 0 < genmax + 1 := Nat.succ_pos genmax
  have hrm : (randmax - genmax) % (genmax + 1) ≤ randmax - genmax :=
    Nat.mod_le (randmax - genmax) (genmax + 1)
  have hdiv :
      randmax - genmax =
        ((randmax - genmax) / (genmax + 1)) * (genmax + 1) +
          (randmax - genmax) % (genmax + 1) := by
    rw [Nat.mul_comm]
    exact (Nat.div_add_mod (randmax - genmax) (genmax + 1)).symm
  have hlast :
      randmax - (randmax - genmax) % (genmax + 1) + 1 =
        ((randmax - genmax) / (genmax + 1) + 1) * (genmax + 1) := by
    rw [Nat.add_mul, Nat.one_mul]
    omega
  have hlt_mul : randnum < ((randmax - genmax) / (genmax + 1) + 1) * (genmax + 1) := by
    omega
  have hq : randnum / (genmax + 1) < (randmax - genmax) / (genmax + 1) + 1 :=
    (Nat.div_lt_iff_lt_mul hc).2 hlt_mul
  omega

theorem randint_retry_bound
    (randnum randmax genmax : Nat)
    (hgt : lastUsable randmax genmax < randnum)
    (hle : randnum ≤ randmax)
    (hlt : genmax < randmax) :
    randnum % (genmax + 1) ≤ (randmax - genmax) % (genmax + 1) - 1 := by
  unfold lastUsable at hgt
  have hc : 0 < genmax + 1 := Nat.succ_pos genmax
  have hmod_lt : (randmax - genmax) % (genmax + 1) < genmax + 1 :=
    Nat.mod_lt (randmax - genmax) hc
  have hdiv :
      randmax - genmax =
        (genmax + 1) * ((randmax - genmax) / (genmax + 1)) +
          (randmax - genmax) % (genmax + 1) :=
    (Nat.div_add_mod (randmax - genmax) (genmax + 1)).symm
  have hlast :
      randmax - (randmax - genmax) % (genmax + 1) + 1 =
        (genmax + 1) * ((randmax - genmax) / (genmax + 1) + 1) := by
    rw [Nat.mul_add, Nat.mul_one]
    omega
  have hk_lt :
      randnum - (genmax + 1) * ((randmax - genmax) / (genmax + 1) + 1) <
        (randmax - genmax) % (genmax + 1) := by
    omega
  have hk_mod :
      ((genmax + 1) * ((randmax - genmax) / (genmax + 1) + 1) +
          (randnum - (genmax + 1) * ((randmax - genmax) / (genmax + 1) + 1))) %
        (genmax + 1) =
        (randnum - (genmax + 1) * ((randmax - genmax) / (genmax + 1) + 1)) % (genmax + 1) :=
    Nat.mul_add_mod (genmax + 1) ((randmax - genmax) / (genmax + 1) + 1)
      (randnum - (genmax + 1) * ((randmax - genmax) / (genmax + 1) + 1))
  have hsmall :
      (randnum - (genmax + 1) * ((randmax - genmax) / (genmax + 1) + 1)) % (genmax + 1) =
        randnum - (genmax + 1) * ((randmax - genmax) / (genmax + 1) + 1) :=
    Nat.mod_eq_of_lt (Nat.lt_trans hk_lt hmod_lt)
  have hrand :
      (genmax + 1) * ((randmax - genmax) / (genmax + 1) + 1) +
        (randnum - (genmax + 1) * ((randmax - genmax) / (genmax + 1) + 1)) = randnum := by
    omega
  rw [← hrand, hk_mod, hsmall]
  omega

theorem randpermBound_zero_left (n : Nat) :
    randpermBound 0 n = 0 := by
  simp [randpermBound]

end RustboxCore.Randint
