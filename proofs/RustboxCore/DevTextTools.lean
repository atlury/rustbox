import Std.Tactic.BVDecide

namespace RustboxCore.DevTextTools

def locate02IsSingleByte (d : BitVec 16) : Bool :=
  BitVec.sle (-127#16) d && BitVec.sle d 127#16

def locate02EscapeHi (d : BitVec 16) : BitVec 8 :=
  (d >>> 8).truncate 8

def locate02EscapeLo (d : BitVec 16) : BitVec 8 :=
  d.truncate 8

def locate02EscapeUnpack (hi lo : BitVec 8) : BitVec 16 :=
  ((hi.zeroExtend 16) <<< 8) ||| (lo.zeroExtend 16)

def terminfoPadBytes (nameBytes boolCount : BitVec 32) : BitVec 32 :=
  (nameBytes + boolCount) &&& 1#32

def terminfoMagic (maxNum : BitVec 32) : BitVec 16 :=
  if maxNum > 32767#32 then 0x021E#16 else 0x011A#16

def bcMulScale (aScale bScale curScale : Nat) : Nat :=
  Nat.min (aScale + bScale) (Nat.max curScale (Nat.max aScale bScale))

theorem locate02_excludes_escape (d : BitVec 16) :
    locate02IsSingleByte d = true → d.truncate 8 ≠ 0x80#8 := by
  unfold locate02IsSingleByte
  bv_decide

theorem locate02_escape_roundtrip (d : BitVec 16) :
    locate02EscapeUnpack (locate02EscapeHi d) (locate02EscapeLo d) = d := by
  unfold locate02EscapeUnpack locate02EscapeHi locate02EscapeLo
  bv_decide

theorem terminfo_pad_le_one (nameBytes boolCount : BitVec 32) :
    terminfoPadBytes nameBytes boolCount <= 1#32 := by
  unfold terminfoPadBytes
  bv_decide

theorem terminfo_word_aligned (nameBytes boolCount : BitVec 32) :
    (((12#32 + nameBytes + boolCount) + terminfoPadBytes nameBytes boolCount) &&& 1#32) = 0#32 := by
  unfold terminfoPadBytes
  bv_decide

theorem terminfo_16bit_safe (maxNum : BitVec 32) :
    terminfoMagic maxNum = 0x011A#16 → maxNum <= 32767#32 := by
  unfold terminfoMagic
  bv_decide

theorem terminfo_magic_dichotomy (maxNum : BitVec 32) :
    terminfoMagic maxNum = 0x011A#16 ∨ terminfoMagic maxNum = 0x021E#16 := by
  unfold terminfoMagic
  bv_decide

theorem bc_mul_scale_le_sum (aScale bScale curScale : Nat) :
    bcMulScale aScale bScale curScale ≤ aScale + bScale := by
  unfold bcMulScale
  exact Nat.min_le_left _ _

theorem bc_mul_scale_ge_max (aScale bScale curScale : Nat) :
    Nat.max aScale bScale ≤ bcMulScale aScale bScale curScale := by
  unfold bcMulScale
  exact Nat.le_min.mpr ⟨Nat.max_le.mpr ⟨Nat.le_add_right _ _, Nat.le_add_left _ _⟩, Nat.le_max_right _ _⟩

end RustboxCore.DevTextTools
