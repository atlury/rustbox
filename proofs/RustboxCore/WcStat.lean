import Std.Tactic.BVDecide

namespace RustboxCore.WcStat

def wcTabAdvance (col : Nat) : Nat :=
  col + (8 - col % 8)

theorem wcTabAdvance_gt (col : Nat) :
    col < wcTabAdvance col := by
  unfold wcTabAdvance
  have hmod : col % 8 < 8 := Nat.mod_lt col (by decide)
  omega

theorem wcTabAdvance_mod_eight (col : Nat) :
    (wcTabAdvance col) % 8 = 0 := by
  unfold wcTabAdvance
  have hmod : col % 8 < 8 := Nat.mod_lt col (by decide)
  omega

def statPermBits (mode : UInt32) : UInt32 :=
  mode &&& (0o7777 : UInt32)

theorem statPermBits_idem (m : UInt32) :
    statPermBits (statPermBits m) = statPermBits m := by
  unfold statPermBits
  apply UInt32.toBitVec_inj.mp
  bv_decide

theorem statPermBits_le (m : UInt32) :
    (statPermBits m).toNat ≤ 0o7777 := by
  unfold statPermBits
  change (m.toBitVec &&& 0o7777#32).toNat ≤ (0o7777#32).toNat
  have hle : BitVec.ule (m.toBitVec &&& 0o7777#32) 0o7777#32 := by
    bv_decide
  exact BitVec.ule_iff_toNat_le.mp hle

def mkdirDefaultMode (umask : UInt32) : UInt32 :=
  (0o777 : UInt32) &&& (~~~umask)

theorem mkdirDefaultMode_le (u : UInt32) :
    (mkdirDefaultMode u).toNat ≤ 0o777 := by
  unfold mkdirDefaultMode
  change (0o777#32 &&& ~~~u.toBitVec).toNat ≤ (0o777#32).toNat
  have hle : BitVec.ule (0o777#32 &&& ~~~u.toBitVec) 0o777#32 := by
    bv_decide
  exact BitVec.ule_iff_toNat_le.mp hle

end RustboxCore.WcStat
