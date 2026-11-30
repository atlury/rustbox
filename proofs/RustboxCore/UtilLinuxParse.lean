import Std.Tactic.BVDecide

namespace RustboxCore.UtilLinuxParse

def uuidVariantCode (b8 : BitVec 8) : BitVec 8 :=
  if (b8 &&& 0x80#8) == 0#8 then 0#8
  else if (b8 &&& 0x40#8) == 0#8 then 1#8
  else if (b8 &&& 0x20#8) == 0#8 then 2#8
  else 3#8

def uuidVersionNibble (b6 : BitVec 8) : BitVec 8 :=
  (b6 >>> 4) &&& 0x0f#8

def scolsColumnWidth (wmax hdrLen whint : Nat) (noHeader : Bool) : Nat :=
  let wmin := if noHeader then 1 else if hdrLen == 0 then 1 else hdrLen
  let w :=
    if wmax <= wmin then wmin
    else if whint >= 1 && wmax < whint && wmin < whint then whint
    else wmax
  if wmax == 0 && noHeader && wmin == 1 && w <= 1 then 0 else w

theorem uuidVariantCode_bounds (b8 : BitVec 8) :
    uuidVariantCode b8 ≤ 3#8 := by
  unfold uuidVariantCode
  bv_decide

theorem uuidVariantCode_stamp_dce (b8 : BitVec 8) :
    uuidVariantCode ((b8 &&& 0x3f#8) ||| 0x80#8) = 1#8 := by
  unfold uuidVariantCode
  bv_decide

theorem uuidVersionNibble_bounds (b6 : BitVec 8) :
    uuidVersionNibble b6 ≤ 0x0f#8 := by
  unfold uuidVersionNibble
  bv_decide

theorem scolsColumnWidth_ge_max (wmax hdrLen whint : Nat) (noHeader : Bool) :
    wmax ≤ scolsColumnWidth wmax hdrLen whint noHeader := by
  unfold scolsColumnWidth
  dsimp
  split <;> simp_all <;> repeat' split <;> try simp_all <;> omega

end RustboxCore.UtilLinuxParse
