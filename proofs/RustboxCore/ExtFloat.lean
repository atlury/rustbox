import Std.Tactic.BVDecide

namespace RustboxCore.ExtFloat

def bf16ToF32Bits (b : BitVec 16) : BitVec 32 :=
  b.zeroExtend 32 <<< 16

def f32BitsTop16 (w : BitVec 32) : BitVec 16 :=
  (w >>> 16).truncate 16

theorem bf16ToF32Bits_roundtrip (b : BitVec 16) :
    f32BitsTop16 (bf16ToF32Bits b) = b := by
  unfold f32BitsTop16 bf16ToF32Bits
  bv_decide

def bf16SignBit (b : BitVec 16) : BitVec 1 :=
  (b >>> 15).truncate 1

def f32SignBit (w : BitVec 32) : BitVec 1 :=
  (w >>> 31).truncate 1

theorem bf16ToF32Bits_sign (b : BitVec 16) :
    f32SignBit (bf16ToF32Bits b) = bf16SignBit b := by
  unfold f32SignBit bf16SignBit bf16ToF32Bits
  bv_decide

def odPadAt (fields i pad : Nat) : Nat :=
  if fields == 0 then 0 else (i * pad) / fields

theorem odPadAt_zero_right (fields i : Nat) :
    odPadAt fields i 0 = 0 := by
  unfold odPadAt
  by_cases h : fields == 0
  · simp [h]
  · simp [h]

theorem odPadAt_self (fields pad : Nat) (h : 0 < fields) :
    odPadAt fields fields pad = pad := by
  unfold odPadAt
  have hne : (fields == 0) = false := by
    exact beq_false_of_ne (Nat.ne_of_gt h)
  simp [hne, Nat.mul_div_cancel_left pad h]

end RustboxCore.ExtFloat
