import Std

namespace NmAddress

-- Model the sixteen low-nibble extractions in Symbol.prefix, least significant first.
def nibbles : Nat → Nat → List Nat
  | 0, _ => []
  | k + 1, n => (n % 16) :: nibbles k (n / 16)

def decode : List Nat → Nat
  | [] => 0
  | d :: ds => d + 16 * decode ds

theorem roundtrip (k n : Nat) (h : n < 16 ^ k) : decode (nibbles k n) = n := by
  induction k generalizing n with
  | zero => simp_all [nibbles, decode]
  | succ k ih =>
    simp only [nibbles, decode]
    rw [Nat.pow_succ] at h
    rw [ih (n / 16) (by omega)]
    exact Nat.mod_add_div n 16

theorem elf64 (n : UInt64) : decode (nibbles 16 n.toNat) = n.toNat :=
  roundtrip _ _ n.toBitVec.isLt

theorem elf32 (n : UInt32) : decode (nibbles 8 n.toNat) = n.toNat :=
  roundtrip _ _ n.toBitVec.isLt

end NmAddress
