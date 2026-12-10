namespace RustboxCore.Ext2Layout

def ext2InodeGroup (ino inodesPerGroup : Nat) : Nat :=
  if ino == 0 || inodesPerGroup == 0 then 0 else (ino - 1) / inodesPerGroup

def ext2InodeIndex (ino inodesPerGroup : Nat) : Nat :=
  if ino == 0 || inodesPerGroup == 0 then 0 else (ino - 1) % inodesPerGroup

def jbd2RingWrap (seqOffset first maxlen : Nat) : Nat :=
  if maxlen ≤ first then first else first + (seqOffset % (maxlen - first))

theorem ext2_inode_bijection (ino ipg : Nat)
    (hino : 1 ≤ ino) (hipg : 0 < ipg) :
    ext2InodeGroup ino ipg * ipg + ext2InodeIndex ino ipg + 1 = ino ∧
    ext2InodeIndex ino ipg < ipg := by
  unfold ext2InodeGroup ext2InodeIndex
  have hc : (ino == 0 || ipg == 0) = false := by
    have h1 : ino ≠ 0 := by omega
    have h2 : ipg ≠ 0 := by omega
    simp [h1, h2]
  rw [hc]
  simp only [Bool.false_eq_true, ↓reduceIte]
  have hdiv := Nat.div_add_mod (ino - 1) ipg
  have hmod : (ino - 1) % ipg < ipg := Nat.mod_lt _ hipg
  have hmul : ((ino - 1) / ipg) * ipg = ipg * ((ino - 1) / ipg) := Nat.mul_comm _ _
  omega

theorem jbd2_ring_wrap_bounds (seqOffset first maxlen : Nat)
    (h : first < maxlen) :
    first ≤ jbd2RingWrap seqOffset first maxlen ∧
    jbd2RingWrap seqOffset first maxlen < maxlen := by
  unfold jbd2RingWrap
  have hnot : ¬(maxlen ≤ first) := by omega
  simp only [hnot, ↓reduceIte]
  have hrem : seqOffset % (maxlen - first) < maxlen - first := Nat.mod_lt _ (by omega)
  omega

end RustboxCore.Ext2Layout
