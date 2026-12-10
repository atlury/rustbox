import Std.Tactic.BVDecide

namespace RustboxCore.UtilLinuxSetarch

/-- Extract low-byte execution domain type (`pers & PER_MASK`, `PER_MASK = 0x00ff`). -/
def persType (p : BitVec 32) : BitVec 32 :=
  p &&& 0x00ff#32

/-- Extract upper 24-bit bug-emulation option flags (`pers & ~PER_MASK`). -/
def persOptions (p : BitVec 32) : BitVec 32 :=
  p &&& ~~~0x00ff#32

/-- Clear a matched option flag during `show_personality` (`opts & ~flag`). -/
def persClearOpt (opts flag : BitVec 32) : BitVec 32 :=
  opts &&& ~~~flag

/-- Combine execution domain and option flags (`dom | opts`). -/
def persCombine (dom opts : BitVec 32) : BitVec 32 :=
  dom ||| opts

theorem pers_partition (p : BitVec 32) :
    persType p ||| persOptions p = p := by
  unfold persType persOptions
  bv_decide

theorem pers_disjoint (p : BitVec 32) :
    persType p &&& persOptions p = 0#32 := by
  unfold persType persOptions
  bv_decide

theorem persType_lt_256 (p : BitVec 32) :
    (persType p).toNat < 256 := by
  have h : persType p < 256#32 := by
    unfold persType
    bv_decide
  simpa using (BitVec.lt_def.mp h)

theorem persType_idempotent (p : BitVec 32) :
    persType (persType p) = persType p := by
  unfold persType
  bv_decide

theorem persClearOpt_clears (opts flag : BitVec 32) :
    persClearOpt opts flag &&& flag = 0#32 := by
  unfold persClearOpt
  bv_decide

theorem persClearOpt_idempotent (opts flag : BitVec 32) :
    persClearOpt (persClearOpt opts flag) flag = persClearOpt opts flag := by
  unfold persClearOpt
  bv_decide

theorem persCombine_preserves_type (dom opts : BitVec 32)
    (h : persType opts = 0#32) :
    persType (persCombine dom opts) = persType dom := by
  unfold persType persCombine at *
  bv_decide

end RustboxCore.UtilLinuxSetarch
