import Std.Tactic.BVDecide

namespace RustboxCore.UtilLinuxBits

def bitsApplyAnd (acc mask : BitVec 64) : BitVec 64 :=
  acc &&& mask

def bitsApplyOr (acc mask : BitVec 64) : BitVec 64 :=
  acc ||| mask

def bitsApplyXor (acc mask : BitVec 64) : BitVec 64 :=
  acc ^^^ mask

def bitsApplyClear (acc mask : BitVec 64) : BitVec 64 :=
  acc &&& ~~~mask

def nibbleAt (word nib : BitVec 64) : BitVec 64 :=
  (word >>> ((nib &&& 15#64) <<< 2)) &&& 0xF#64

def colcrtRub (col n : Nat) : Nat :=
  col - Nat.min col n

theorem bitsApplyClear_disjoint (acc mask : BitVec 64) :
    (bitsApplyClear acc mask) &&& mask = 0#64 := by
  unfold bitsApplyClear
  bv_decide

theorem bitsApplyOr_Clear_partition (acc mask : BitVec 64) :
    bitsApplyOr (bitsApplyClear acc mask) (bitsApplyAnd acc mask) = acc := by
  unfold bitsApplyOr bitsApplyClear bitsApplyAnd
  bv_decide

theorem bitsApplyXor_involution (acc mask : BitVec 64) :
    bitsApplyXor (bitsApplyXor acc mask) mask = acc := by
  unfold bitsApplyXor
  bv_decide

theorem cpuWord_eraseLowest (word : BitVec 64) (h : word ≠ 0) :
    word &&& (word - 1) = word ^^^ (1#64 <<< word.ctz) ∧
    word &&& (word - 1) < word := by
  bv_decide

theorem cpuMask_digit_in_range (bit width : Nat) (h : bit < width) :
    bit / 4 < (width + 3) / 4 ∧ bit % 4 < min (width - (bit / 4) * 4) 4 := by
  omega

theorem nibbleAt_bounds (word nib : BitVec 64) :
    nibbleAt word nib ≤ 0xF#64 := by
  unfold nibbleAt
  bv_decide

theorem colcrtRub_le (col n : Nat) :
    colcrtRub col n ≤ col := by
  unfold colcrtRub
  omega

end RustboxCore.UtilLinuxBits
