import Std.Tactic.BVDecide

namespace RustboxCore.Base32

def encodeQuintet (v : UInt8) : UInt8 :=
  let q := v &&& 31
  if q < 26 then q + 65
  else (q - 26) + 50

def decodeQuintet (b : UInt8) : UInt8 :=
  if 65 ≤ b && b ≤ 90 then b - 65
  else if 50 ≤ b && b ≤ 55 then (b - 50) + 26
  else 255

def encodeBlock5 (b0 b1 b2 b3 b4 : UInt8) : UInt64 :=
  let c0 := encodeQuintet (b0 >>> 3)
  let c1 := encodeQuintet (((b0 &&& 0x07) <<< 2) ||| (b1 >>> 6))
  let c2 := encodeQuintet ((b1 >>> 1) &&& 0x1f)
  let c3 := encodeQuintet (((b1 &&& 0x01) <<< 4) ||| (b2 >>> 4))
  let c4 := encodeQuintet (((b2 &&& 0x0f) <<< 1) ||| (b3 >>> 7))
  let c5 := encodeQuintet ((b3 >>> 2) &&& 0x1f)
  let c6 := encodeQuintet (((b3 &&& 0x03) <<< 3) ||| (b4 >>> 5))
  let c7 := encodeQuintet (b4 &&& 0x1f)
  c0.toUInt64
    ||| (c1.toUInt64 <<< 8)
    ||| (c2.toUInt64 <<< 16)
    ||| (c3.toUInt64 <<< 24)
    ||| (c4.toUInt64 <<< 32)
    ||| (c5.toUInt64 <<< 40)
    ||| (c6.toUInt64 <<< 48)
    ||| (c7.toUInt64 <<< 56)

def decodeBlock8 (packed : UInt64) : UInt64 :=
  let v0 := decodeQuintet packed.toUInt8
  let v1 := decodeQuintet (packed >>> 8).toUInt8
  let v2 := decodeQuintet (packed >>> 16).toUInt8
  let v3 := decodeQuintet (packed >>> 24).toUInt8
  let v4 := decodeQuintet (packed >>> 32).toUInt8
  let v5 := decodeQuintet (packed >>> 40).toUInt8
  let v6 := decodeQuintet (packed >>> 48).toUInt8
  let v7 := decodeQuintet (packed >>> 56).toUInt8
  if (v0 ||| v1 ||| v2 ||| v3 ||| v4 ||| v5 ||| v6 ||| v7) >= 32 then 0xffffffffffffffff
  else
    let b0 := (v0 <<< 3) ||| (v1 >>> 2)
    let b1 := (v1 <<< 6) ||| (v2 <<< 1) ||| (v3 >>> 4)
    let b2 := (v3 <<< 4) ||| (v4 >>> 1)
    let b3 := (v4 <<< 7) ||| (v5 <<< 2) ||| (v6 >>> 3)
    let b4 := (v6 <<< 5) ||| v7
    b0.toUInt64
      ||| (b1.toUInt64 <<< 8)
      ||| (b2.toUInt64 <<< 16)
      ||| (b3.toUInt64 <<< 24)
      ||| (b4.toUInt64 <<< 32)

theorem decodeQuintet_encodeQuintet (x : UInt8) :
    decodeQuintet (encodeQuintet (x &&& 31)) = x &&& 31 := by
  unfold decodeQuintet encodeQuintet
  bv_decide

theorem decodeBlock8_encodeBlock5 (b0 b1 b2 b3 b4 : UInt8) :
    decodeBlock8 (encodeBlock5 b0 b1 b2 b3 b4) =
      b0.toUInt64
        ||| (b1.toUInt64 <<< 8)
        ||| (b2.toUInt64 <<< 16)
        ||| (b3.toUInt64 <<< 24)
        ||| (b4.toUInt64 <<< 32) := by
  unfold decodeBlock8 encodeBlock5 decodeQuintet encodeQuintet
  bv_decide

end RustboxCore.Base32