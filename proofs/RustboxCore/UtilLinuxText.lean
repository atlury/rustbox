import Std.Tactic.BVDecide

namespace RustboxCore.UtilLinuxText

def ulHexEncNibble (x : UInt8) : UInt8 :=
  let v := x &&& 15
  if v < 10 then v + 48 else (v - 10) + 97

def ulHexDecNibble (c : UInt8) : UInt8 :=
  if 48 ≤ c && c ≤ 57 then c - 48
  else if 97 ≤ c && c ≤ 102 then (c - 97) + 10
  else if 65 ≤ c && c ≤ 70 then (c - 65) + 10
  else 255

def ulHexDecByte (hi lo : UInt8) : UInt16 :=
  let h := ulHexDecNibble hi
  let l := ulHexDecNibble lo
  if (h ||| l) ≥ 16 then 0xffff else ((h <<< 4) ||| l).toUInt16

theorem ul_hex_roundtrip (b : UInt8) :
    ulHexDecByte (ulHexEncNibble (b >>> 4)) (ulHexEncNibble b) = b.toUInt16 := by
  unfold ulHexDecByte ulHexDecNibble ulHexEncNibble
  bv_decide

def colrmTabAdvance (ct : UInt64) : UInt64 :=
  (ct + 8) &&& (~~~7)

theorem colrmTabAdvance_aligned (ct : UInt64) :
    (colrmTabAdvance ct) &&& 7 = 0 := by
  unfold colrmTabAdvance
  bv_decide

def colrmKeepBefore (first ct : Nat) : Bool :=
  first == 0 || ct < first

theorem colrmKeepBefore_zero (ct : Nat) :
    colrmKeepBefore 0 ct = true := by
  simp [colrmKeepBefore]

end RustboxCore.UtilLinuxText
