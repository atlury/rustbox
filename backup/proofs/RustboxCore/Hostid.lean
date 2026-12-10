import Std.Tactic.BVDecide

namespace RustboxCore.Hostid

def hostidWordSwap (x : UInt32) : UInt32 :=
  (x <<< 16) ||| (x >>> 16)

def hexDigit (n : UInt32) : UInt8 :=
  let d := (n &&& 15).toNat
  if d < 10 then UInt8.ofNat (48 + d) else UInt8.ofNat (87 + d)

def formatHostid (id : UInt32) : List UInt8 :=
  [ hexDigit (id >>> 28)
  , hexDigit (id >>> 24)
  , hexDigit (id >>> 20)
  , hexDigit (id >>> 16)
  , hexDigit (id >>> 12)
  , hexDigit (id >>> 8)
  , hexDigit (id >>> 4)
  , hexDigit id
  , 10
  ]

theorem hostidWordSwap_involution (x : UInt32) :
    hostidWordSwap (hostidWordSwap x) = x := by
  unfold hostidWordSwap
  bv_decide

theorem formatHostid_length (id : UInt32) :
    (formatHostid id).length = 9 := rfl

theorem formatHostid_last (id : UInt32) :
    (formatHostid id).getLast? = some 10 := rfl

end RustboxCore.Hostid
