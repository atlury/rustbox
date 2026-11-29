import Std.Tactic.BVDecide

namespace RustboxCore.Sum

def bsdStep (c : UInt16) (b : UInt8) : UInt16 :=
  let rot := (c >>> 1) ||| ((c &&& 1) <<< 15)
  rot + b.toUInt16

def bsdSum (xs : List UInt8) : UInt16 :=
  xs.foldl bsdStep 0

def sysvFold (s : UInt32) : UInt16 :=
  let r := (s &&& (0xffff : UInt32)) + (s >>> 16)
  ((r &&& (0xffff : UInt32)) + (r >>> 16)).toUInt16

def sysvSum (xs : List UInt8) : UInt16 :=
  let s := xs.foldl (fun acc b => acc + b.toUInt32) 0
  sysvFold s

theorem bsdStep_lt_65536 (c : UInt16) (b : UInt8) :
    (bsdStep c b).toNat < 65536 :=
  UInt16.toNat_lt (bsdStep c b)

theorem sysvFold_lt_65536 (s : UInt32) :
    (sysvFold s).toNat < 65536 :=
  UInt16.toNat_lt (sysvFold s)

theorem sysvFold_fixed_low (x : UInt16) :
    sysvFold x.toUInt32 = x := by
  unfold sysvFold
  bv_decide

end RustboxCore.Sum