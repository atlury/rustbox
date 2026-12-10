import Std.Tactic.BVDecide

namespace RustboxCore.Base64

def encodeSextet (v : UInt8) : UInt8 :=
  let s := v &&& 63
  if s < 26 then s + 65
  else if s < 52 then (s - 26) + 97
  else if s < 62 then (s - 52) + 48
  else if s == 62 then 43
  else 47

def decodeSextet (b : UInt8) : UInt8 :=
  if 65 ≤ b && b ≤ 90 then b - 65
  else if 97 ≤ b && b ≤ 122 then (b - 97) + 26
  else if 48 ≤ b && b ≤ 57 then (b - 48) + 52
  else if b == 43 then 62
  else if b == 47 then 63
  else 255

def encodeBlock3 (b0 b1 b2 : UInt8) : UInt32 :=
  let c0 := encodeSextet (b0 >>> 2)
  let c1 := encodeSextet (((b0 &&& 0x03) <<< 4) ||| (b1 >>> 4))
  let c2 := encodeSextet (((b1 &&& 0x0f) <<< 2) ||| (b2 >>> 6))
  let c3 := encodeSextet (b2 &&& 0x3f)
  c0.toUInt32 ||| (c1.toUInt32 <<< 8) ||| (c2.toUInt32 <<< 16) ||| (c3.toUInt32 <<< 24)

def decodeBlock4 (packed : UInt32) : UInt32 :=
  let c0 := packed.toUInt8
  let c1 := (packed >>> 8).toUInt8
  let c2 := (packed >>> 16).toUInt8
  let c3 := (packed >>> 24).toUInt8
  let v0 := decodeSextet c0
  let v1 := decodeSextet c1
  let v2 := decodeSextet c2
  let v3 := decodeSextet c3
  if (v0 ||| v1 ||| v2 ||| v3) >= 64 then 0xffffffff
  else
    let b0 := (v0 <<< 2) ||| (v1 >>> 4)
    let b1 := (v1 <<< 4) ||| (v2 >>> 2)
    let b2 := (v2 <<< 6) ||| v3
    b0.toUInt32 ||| (b1.toUInt32 <<< 8) ||| (b2.toUInt32 <<< 16)

theorem decodeSextet_encodeSextet (x : UInt8) :
    decodeSextet (encodeSextet (x &&& 63)) = x &&& 63 := by
  unfold decodeSextet encodeSextet
  bv_decide

theorem decodeBlock4_encodeBlock3 (b0 b1 b2 : UInt8) :
    decodeBlock4 (encodeBlock3 b0 b1 b2) =
      b0.toUInt32 ||| (b1.toUInt32 <<< 8) ||| (b2.toUInt32 <<< 16) := by
  unfold decodeBlock4 encodeBlock3 decodeSextet encodeSextet
  bv_decide

end RustboxCore.Base64
