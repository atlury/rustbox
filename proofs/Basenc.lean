import Std.Tactic.BVDecide

namespace Rustbox.Basenc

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

-- The carry remains strictly below the input radix at each little-endian digit.
theorem encode_carry (digit carry : Nat) (hd : digit < 58) (hc : carry < 256) :
    digit * 256 + carry < 65536 ∧ (digit * 256 + carry) / 58 < 256 := by omega

theorem decode_carry (digit carry : Nat) (hd : digit < 256) (hc : carry < 58) :
    digit * 58 + carry < 65536 ∧ (digit * 58 + carry) / 256 < 58 := by omega

end Rustbox.Basenc
