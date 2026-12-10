namespace RustboxCore.ShredExpr

def shredRoundUp (size blksize : Nat) : Nat :=
  if blksize == 0 then
    size
  else
    let rem := size % blksize
    if rem == 0 then size else size + (blksize - rem)

theorem shredRoundUp_ge (size blksize : Nat) :
    size ≤ shredRoundUp size blksize := by
  unfold shredRoundUp
  split
  · omega
  · dsimp
    split <;> omega

theorem shredRoundUp_zero_left (blksize : Nat) :
    shredRoundUp 0 blksize = 0 := by
  unfold shredRoundUp
  split
  · rfl
  · simp

def shredPeriodicBytes (pat : UInt32) : UInt8 × UInt8 × UInt8 :=
  let low : UInt32 := pat &&& 0xfff
  let bits : UInt32 := low ||| (low <<< 12)
  ( ((bits >>> 4) &&& 0xff).toUInt8
  , ((bits >>> 8) &&& 0xff).toUInt8
  , (bits &&& 0xff).toUInt8
  )

def allAsciiZeros : List UInt8 → Bool
  | [] => false
  | [b] => b == 48
  | b :: bs => (b == 48) && allAsciiZeros bs

def exprIsNullBytes : List UInt8 → Bool
  | [] => true
  | 45 :: rest => allAsciiZeros rest
  | bs => allAsciiZeros bs

theorem exprIsNullBytes_empty :
    exprIsNullBytes [] = true := rfl

theorem exprIsNullBytes_minus_only :
    exprIsNullBytes [45] = false := rfl

end RustboxCore.ShredExpr
