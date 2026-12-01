import Std.Tactic.BVDecide

namespace RustboxCore.ProcpsShadow

def unixSecToEpochDays (sec : BitVec 64) : BitVec 64 :=
  sec / 86400#64

def subidNextStart (curMax minBase : BitVec 64) : BitVec 64 :=
  if curMax > minBase then curMax else minBase

def pmapExitCode (foundAny allFound : Bool) : BitVec 8 :=
  if !foundAny then 42#8 else if !allFound then 1#8 else 0#8

def cryptHashBodyValidLen (id : BitVec 8) (len : BitVec 16) : Bool :=
  if id == 49#8 then len == 22#16
  else if id == 53#8 then len == 43#16
  else if id == 54#8 then len == 86#16
  else false

theorem unixSecToEpochDays_le (sec : BitVec 64) :
    unixSecToEpochDays sec <= sec := by
  unfold unixSecToEpochDays
  rw [BitVec.le_def, BitVec.toNat_udiv]
  exact Nat.div_le_self sec.toNat 86400

theorem unixSecToEpochDays_sample :
    unixSecToEpochDays 1796083200#64 = 20788#64 := by
  decide

theorem subidNextStart_ge_min (curMax minBase : BitVec 64) :
    subidNextStart curMax minBase >= minBase := by
  unfold subidNextStart
  bv_decide

theorem subidNextStart_ge_cur (curMax minBase : BitVec 64) :
    subidNextStart curMax minBase >= curMax := by
  unfold subidNextStart
  bv_decide

theorem pmapExitCode_trichotomy (foundAny allFound : Bool) :
    pmapExitCode foundAny allFound = 0#8
      ∨ pmapExitCode foundAny allFound = 1#8
      ∨ pmapExitCode foundAny allFound = 42#8 := by
  unfold pmapExitCode
  bv_decide

theorem pmapExitCode_none_missing :
    pmapExitCode false false = 42#8
      ∧ pmapExitCode true false = 1#8
      ∧ pmapExitCode true true = 0#8 := by
  decide

theorem cryptHashBodyValidLen_sha512 :
    cryptHashBodyValidLen 54#8 86#16 = true
      ∧ cryptHashBodyValidLen 54#8 10#16 = false := by
  decide

theorem cryptHashBodyValidLen_md5_sha256 :
    cryptHashBodyValidLen 49#8 22#16 = true
      ∧ cryptHashBodyValidLen 53#8 43#16 = true
      ∧ cryptHashBodyValidLen 55#8 86#16 = false := by
  decide

end RustboxCore.ProcpsShadow
