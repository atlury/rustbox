import Std

namespace BcDivision

-- One step of uint.rs long division. Shifting in one input bit leaves a
-- remainder below 2*d, so a single comparison and subtraction suffice.
def step (d q r bit : Nat) : Nat × Nat :=
  let t := 2*r + bit
  if t < d then (2*q, t) else (2*q+1, t-d)

theorem step_inv {d q r bit : Nat} (hr : r < d) (hb : bit ≤ 1) :
    let next := step d q r bit
    next.1*d + next.2 = 2*(q*d+r)+bit ∧ next.2 < d := by
  dsimp only
  by_cases h : 2*r+bit < d
  · simp [step, h, Nat.mul_add, Nat.mul_assoc, Nat.add_assoc]
  · simp only [step, h, ↓reduceIte, Nat.add_mul, Nat.mul_assoc, Nat.one_mul, Nat.mul_add]
    constructor <;> omega

-- The invariant survives a whole high-to-low traversal, starting with (0,0).
theorem fold_inv (d : Nat) (hd : 0 < d) (bits : List Bool) :
    let qr := bits.foldl (fun p b => step d p.1 p.2 b.toNat) (0, 0)
    let value := bits.foldl (fun n b => 2*n + b.toNat) 0
    qr.1*d + qr.2 = value ∧ qr.2 < d := by
  suffices ∀ (xs : List Bool) (q r n : Nat), q*d+r = n → r < d →
      let p := xs.foldl (fun p b => step d p.1 p.2 b.toNat) (q,r)
      p.1*d+p.2 = xs.foldl (fun n b => 2*n+b.toNat) n ∧ p.2 < d by
    exact this bits 0 0 0 (by simp) hd
  intro xs
  induction xs with
  | nil => simp
  | cons b xs ih =>
    intro q r n eq hr
    have hb : b.toNat ≤ 1 := by cases b <;> decide
    have h := step_inv (q := q) hr hb
    simp only [List.foldl_cons]
    let p := step d q r b.toNat
    have next : p.1*d+p.2 = 2*n+b.toNat := eq ▸ h.1
    exact ih p.1 p.2 _ next h.2

end BcDivision
