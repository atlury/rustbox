namespace Rustbox.Shred

/-- The Rust engine rounds file size up to the block boundary using saturating addition. -/
def rounded (size block : Nat) : Nat :=
  if block = 0 ∨ size % block = 0 then size
  else min (2^64 - 1) (size + (block - size % block))

theorem coversOriginal (size block : Nat) (h : size < 2^64) : size ≤ rounded size block := by
  unfold rounded
  split
  · exact Nat.le_refl _
  · omega

theorem bounded (size block : Nat) (h : size < 2^64) : rounded size block < 2^64 := by
  unfold rounded
  split
  · exact h
  · omega

theorem exactBlocks (size block : Nat) (h : size % block = 0) : rounded size block = size := by
  simp [rounded, h]

end Rustbox.Shred
