namespace RustboxCore.E2fsMagic

def ext2BlockSize (logBlk : Nat) : Nat :=
  1024 * (2 ^ (min logBlk 6))

def ext2GroupCount (blocksCount firstDataBlock blocksPerGroup : Nat) : Nat :=
  if blocksPerGroup = 0 || blocksCount ≤ firstDataBlock then
    0
  else
    (blocksCount - firstDataBlock + blocksPerGroup - 1) / blocksPerGroup

def magicPrefixLen (off maxLen dataLen : Nat) : Nat :=
  if off + maxLen ≤ dataLen then maxLen
  else if off ≤ dataLen then dataLen - off
  else 0

theorem ext2_block_size_bounds (logBlk : Nat) :
    1024 ≤ ext2BlockSize logBlk ∧ ext2BlockSize logBlk ≤ 65536 := by
  unfold ext2BlockSize
  have hmin : min logBlk 6 ≤ 6 := Nat.min_le_right logBlk 6
  have hpow_ge : 1 ≤ 2 ^ (min logBlk 6) := Nat.one_le_pow _ _ (by omega)
  have hpow_le : 2 ^ (min logBlk 6) ≤ 2 ^ 6 := Nat.pow_le_pow_right (by omega) hmin
  have h64 : 2 ^ 6 = 64 := by decide
  omega

theorem ext2_group_count_cover (blocksCount firstDataBlock blocksPerGroup : Nat)
    (hpg : blocksPerGroup > 0) (hbc : firstDataBlock < blocksCount) :
    blocksCount - firstDataBlock ≤ ext2GroupCount blocksCount firstDataBlock blocksPerGroup * blocksPerGroup := by
  unfold ext2GroupCount
  have hcond : (blocksPerGroup = 0 || blocksCount ≤ firstDataBlock) = false := by
    simp [Nat.ne_of_gt hpg, Nat.not_le_of_gt hbc]
  rw [hcond]
  simp only [Bool.false_eq_true, ↓reduceIte]
  have hrem := Nat.div_add_mod (blocksCount - firstDataBlock + blocksPerGroup - 1) blocksPerGroup
  have hmod : (blocksCount - firstDataBlock + blocksPerGroup - 1) % blocksPerGroup < blocksPerGroup :=
    Nat.mod_lt _ hpg
  have hmul : blocksPerGroup * ((blocksCount - firstDataBlock + blocksPerGroup - 1) / blocksPerGroup) =
      ((blocksCount - firstDataBlock + blocksPerGroup - 1) / blocksPerGroup) * blocksPerGroup := Nat.mul_comm _ _
  omega

theorem magic_prefix_len_in_bounds (off maxLen dataLen : Nat) (h : off ≤ dataLen) :
    off + magicPrefixLen off maxLen dataLen ≤ dataLen := by
  unfold magicPrefixLen
  split
  · assumption
  · simp [h]

end RustboxCore.E2fsMagic
