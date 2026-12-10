import Std

namespace ElfLayout

-- rank counts retained headers strictly before an old index.
def rank (keep : Nat → Bool) : Nat → Nat
  | 0 => 0
  | i+1 => rank keep i + if keep i then 1 else 0

theorem monotone (k : Nat → Bool) {i j : Nat} (h : i ≤ j) :
    rank k i ≤ rank k j := by
  induction h with
  | refl => exact Nat.le_refl _
  | step _ ih => simp only [rank]; omega

theorem distinctKept (k : Nat → Bool) {i j : Nat} (kept : k i = true) (later : i < j) :
    rank k i < rank k j := by
  have h := monotone k (i := i+1) (j := j) later
  simp [rank, kept] at h
  omega

-- Every copied byte in a selected section lies inside the raw output.
theorem rawImageBounds {first addr length last byte : Nat}
    (lo : first ≤ addr) (hi : addr + length ≤ last) (inSection : byte < length) :
    addr - first + byte < last - first := by omega

end ElfLayout
