import Std.Tactic.BVDecide

namespace AwkBitwise

abbrev Word := BitVec 64

-- The Rust evaluator retains a 53-bit significand above the low zero bits.
def resultMask (x : Word) : Word :=
  x &&& ((0x1fffffffffffff : Word) <<< min x.ctz 11)

-- Independent rule: visit the top eleven bits from high to low. A bit can
-- remain set exactly when its distance from the lowest set bit is below 53.
def trim : Nat → Word → Word
  | 0, x => x
  | k+1, x =>
    let low : Word := (1 <<< (k+1)) - 1
    let high : Word := 1 <<< (53+k)
    trim k (if x &&& low == 0 then x else x &&& ~~~high)

theorem result_agrees_with_trimming (x : Word) : resultMask x = trim 11 x := by
  simp only [resultMask, trim]
  bv_decide

-- The retained significand fits in binary64 and shifting it back loses no bits.
theorem fits_significand (x : Word) :
    let e := min x.ctz 11
    let m := resultMask x >>> e
    m < (1 <<< 53 : Word) ∧ m <<< e = resultMask x := by
  simp only [resultMask]
  bv_decide

end AwkBitwise
