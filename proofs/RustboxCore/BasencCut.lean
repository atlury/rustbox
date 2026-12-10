import Std.Tactic.BVDecide

namespace RustboxCore.BasencCut

def b16EncNibble (n : UInt8) : UInt8 :=
  let v := n &&& 15
  if v < 10 then v + 48 else (v - 10) + 65

def b16DecNibble (c : UInt8) : UInt8 :=
  if 48 ≤ c && c ≤ 57 then c - 48
  else if 65 ≤ c && c ≤ 70 then (c - 65) + 10
  else if 97 ≤ c && c ≤ 102 then (c - 97) + 10
  else 255

def b16DecByte (hi lo : UInt8) : UInt16 :=
  let h := b16DecNibble hi
  let l := b16DecNibble lo
  if (h ||| l) ≥ 16 then 0xffff else ((h <<< 4) ||| l).toUInt16

theorem b16_roundtrip (b : UInt8) :
    b16DecByte (b16EncNibble (b >>> 4)) (b16EncNibble b) = b.toUInt16 := by
  unfold b16DecByte b16DecNibble b16EncNibble
  bv_decide

def b2BitAscii (bit : BitVec 1) : BitVec 8 :=
  if bit == 1#1 then 49#8 else 48#8

def b2MsbPack (b0 b1 b2 b3 b4 b5 b6 b7 : BitVec 8) : BitVec 8 :=
  ((b0 &&& 1#8) <<< 7) |||
  ((b1 &&& 1#8) <<< 6) |||
  ((b2 &&& 1#8) <<< 5) |||
  ((b3 &&& 1#8) <<< 4) |||
  ((b4 &&& 1#8) <<< 3) |||
  ((b5 &&& 1#8) <<< 2) |||
  ((b6 &&& 1#8) <<< 1) |||
  (b7 &&& 1#8)

def b2LsbPack (b0 b1 b2 b3 b4 b5 b6 b7 : BitVec 8) : BitVec 8 :=
  (b0 &&& 1#8) |||
  ((b1 &&& 1#8) <<< 1) |||
  ((b2 &&& 1#8) <<< 2) |||
  ((b3 &&& 1#8) <<< 3) |||
  ((b4 &&& 1#8) <<< 4) |||
  ((b5 &&& 1#8) <<< 5) |||
  ((b6 &&& 1#8) <<< 6) |||
  ((b7 &&& 1#8) <<< 7)

theorem b2_msb_roundtrip (b : BitVec 8) :
    b2MsbPack
      (b2BitAscii ((b >>> 7).truncate 1))
      (b2BitAscii ((b >>> 6).truncate 1))
      (b2BitAscii ((b >>> 5).truncate 1))
      (b2BitAscii ((b >>> 4).truncate 1))
      (b2BitAscii ((b >>> 3).truncate 1))
      (b2BitAscii ((b >>> 2).truncate 1))
      (b2BitAscii ((b >>> 1).truncate 1))
      (b2BitAscii (b.truncate 1)) = b := by
  unfold b2MsbPack b2BitAscii
  bv_decide

theorem b2_lsb_roundtrip (b : BitVec 8) :
    b2LsbPack
      (b2BitAscii (b.truncate 1))
      (b2BitAscii ((b >>> 1).truncate 1))
      (b2BitAscii ((b >>> 2).truncate 1))
      (b2BitAscii ((b >>> 3).truncate 1))
      (b2BitAscii ((b >>> 4).truncate 1))
      (b2BitAscii ((b >>> 5).truncate 1))
      (b2BitAscii ((b >>> 6).truncate 1))
      (b2BitAscii ((b >>> 7).truncate 1)) = b := by
  unfold b2LsbPack b2BitAscii
  bv_decide

def cutRangeContains (lo hi pos : Nat) : Bool :=
  decide (1 ≤ pos ∧ lo ≤ pos ∧ (hi = 0 ∨ pos ≤ hi))

theorem cutRangeContains_zero_pos (lo hi : Nat) :
    cutRangeContains lo hi 0 = false := by
  simp [cutRangeContains]

theorem cutRangeContains_singleton (n : Nat) (h : 1 ≤ n) :
    cutRangeContains n n n = true := by
  simp [cutRangeContains, h]

/-- Joining two ordered, overlapping or adjacent intervals preserves membership.
    Open ends have already been normalized to the largest machine position. -/
theorem cut_merge_contains (lo hi next last pos : Nat)
    (ordered : lo ≤ next) (touch : next ≤ hi + 1) (hiPos : 0 < hi) (lastPos : 0 < last) :
    cutRangeContains lo (max hi last) pos =
      (cutRangeContains lo hi pos || cutRangeContains next last pos) := by
  apply Bool.eq_iff_iff.mpr
  simp [cutRangeContains, Nat.ne_of_gt hiPos, Nat.ne_of_gt lastPos]
  omega

end RustboxCore.BasencCut
