import Std.Tactic.BVDecide

namespace RustboxCore.Mode

def chmodModeBits : UInt32 := 0o7777
def sIsuid : UInt32 := 0o4000
def sIsgid : UInt32 := 0o2000
def sIsvtx : UInt32 := 0o1000
def sIrusr : UInt32 := 0o0400
def sIwusr : UInt32 := 0o0200
def sIxusr : UInt32 := 0o0100
def sIrgrp : UInt32 := 0o0040
def sIwgrp : UInt32 := 0o0020
def sIxgrp : UInt32 := 0o0010
def sIroth : UInt32 := 0o0004
def sIwoth : UInt32 := 0o0002
def sIxoth : UInt32 := 0o0001
def sIrwxugo : UInt32 := 0o0777
def modeRwUgo : UInt32 := 0o0666

inductive ModeOp where
  | set
  | add
  | remove
  deriving DecidableEq, Repr

inductive ModeFlag where
  | ordinary
  | xIfAnyX
  | copyExisting
  deriving DecidableEq, Repr

structure ModeChange where
  op : ModeOp
  flag : ModeFlag
  affected : UInt32
  value : UInt32
  mentioned : UInt32
  deriving DecidableEq, Repr

def parseOctalLoop : List UInt8 → Nat → Option UInt32
  | [], acc => if acc ≤ 0o7777 then some (UInt32.ofNat acc) else none
  | b :: rest, acc =>
    if 48 ≤ b && b ≤ 55 then
      let next := acc * 8 + (b.toNat - 48)
      if next ≤ 0o7777 then parseOctalLoop rest next else none
    else
      none

def parseOctalMode : List UInt8 → Option UInt32
  | [] => none
  | bs => parseOctalLoop bs 0

def applyFlag (newmode : UInt32) (dir : Bool) (flag : ModeFlag) (val0 : UInt32) : UInt32 :=
  match flag with
  | .ordinary => val0
  | .copyExisting =>
    let v0 := val0 &&& newmode
    let rBits := sIrusr ||| sIrgrp ||| sIroth
    let wBits := sIwusr ||| sIwgrp ||| sIwoth
    let xBits := sIxusr ||| sIxgrp ||| sIxoth
    let v1 := if (v0 &&& rBits) != 0 then v0 ||| rBits else v0
    let v2 := if (v1 &&& wBits) != 0 then v1 ||| wBits else v1
    if (v2 &&& xBits) != 0 then v2 ||| xBits else v2
  | .xIfAnyX =>
    let xBits := sIxusr ||| sIxgrp ||| sIxoth
    if ((newmode &&& xBits) != 0) || dir then val0 ||| xBits else val0

def applyOneChange (newmode : UInt32) (dir : Bool) (umask : UInt32) (c : ModeChange) : UInt32 :=
  let affected := c.affected
  let omitBits := (if dir then (sIsuid ||| sIsgid) else 0) &&& (~~~c.mentioned)
  let val1 := applyFlag newmode dir c.flag c.value
  let scope := if affected != 0 then affected else (~~~umask)
  let val := val1 &&& (scope &&& (~~~omitBits))
  match c.op with
  | .set =>
    let preserved := (if affected != 0 then (~~~affected) else 0) ||| omitBits
    ((newmode &&& preserved) ||| val) &&& chmodModeBits
  | .add => (newmode ||| val) &&& chmodModeBits
  | .remove => (newmode &&& (~~~val)) &&& chmodModeBits

def modeAdjustLoop (dir : Bool) (umask : UInt32) (cur : UInt32) : List ModeChange → UInt32
  | [] => cur
  | c :: rest => modeAdjustLoop dir umask (applyOneChange cur dir umask c) rest

def modeAdjust (oldmode : UInt32) (dir : Bool) (umask : UInt32) (changes : List ModeChange) : UInt32 :=
  modeAdjustLoop dir umask (oldmode &&& chmodModeBits) changes

def linuxMakedev (major minor : UInt32) : UInt64 :=
  let maj : UInt64 := major.toUInt64
  let min : UInt64 := minor.toUInt64
  (((maj &&& (0x00000fff : UInt64)) <<< 8) ||| ((maj &&& (0xfffff000 : UInt64)) <<< 32)) |||
  ((min &&& (0x000000ff : UInt64)) ||| ((min &&& (0xffffff00 : UInt64)) <<< 12))

def linuxMajor (dev : UInt64) : UInt32 :=
  (((dev &&& (0x00000000000fff00 : UInt64)) >>> 8) |||
   ((dev &&& (0xfffff00000000000 : UInt64)) >>> 32)).toUInt32

def linuxMinor (dev : UInt64) : UInt32 :=
  ((dev &&& (0x00000000000000ff : UInt64)) |||
   ((dev &&& (0x00000ffffff00000 : UInt64)) >>> 12)).toUInt32

private theorem and_chmodModeBits_eq_of_le (x : UInt32) :
    (x &&& chmodModeBits) &&& chmodModeBits = x &&& chmodModeBits := by
  bv_decide

theorem applyOneChange_masked (cur : UInt32) (dir : Bool) (umask : UInt32) (c : ModeChange) :
    applyOneChange cur dir umask c &&& chmodModeBits = applyOneChange cur dir umask c := by
  unfold applyOneChange
  cases c.op <;> bv_decide

theorem modeAdjustLoop_masked (dir : Bool) (umask cur : UInt32) (changes : List ModeChange)
    (hcur : cur &&& chmodModeBits = cur) :
    modeAdjustLoop dir umask cur changes &&& chmodModeBits = modeAdjustLoop dir umask cur changes := by
  induction changes generalizing cur with
  | nil => simpa [modeAdjustLoop] using hcur
  | cons c rest ih =>
    unfold modeAdjustLoop
    apply ih
    exact applyOneChange_masked cur dir umask c

theorem modeAdjust_masked (oldmode : UInt32) (dir : Bool) (umask : UInt32) (changes : List ModeChange) :
    modeAdjust oldmode dir umask changes &&& chmodModeBits = modeAdjust oldmode dir umask changes := by
  unfold modeAdjust
  apply modeAdjustLoop_masked
  bv_decide

theorem linuxMajor_makedev (major minor : UInt32) :
    linuxMajor (linuxMakedev major minor) = major := by
  unfold linuxMajor linuxMakedev
  bv_decide

theorem linuxMinor_makedev (major minor : UInt32) :
    linuxMinor (linuxMakedev major minor) = minor := by
  unfold linuxMinor linuxMakedev
  bv_decide

theorem parseOctalLoop_le (bs : List UInt8) (acc : Nat) (m : UInt32) :
    parseOctalLoop bs acc = some m → m.toNat ≤ 0o7777 := by
  induction bs generalizing acc with
  | nil =>
    unfold parseOctalLoop
    split
    · next h =>
      intro heq
      injection heq with hm
      subst hm
      have hlt : acc < 4294967296 := by omega
      simp [Nat.mod_eq_of_lt hlt]
      exact h
    · intro h; cases h
  | cons b rest ih =>
    unfold parseOctalLoop
    dsimp only
    split
    · split
      · exact ih _
      · intro h; cases h
    · intro h; cases h

theorem parseOctalMode_le (bs : List UInt8) (m : UInt32) :
    parseOctalMode bs = some m → m.toNat ≤ 0o7777 := by
  cases bs with
  | nil =>
    intro h
    cases h
  | cons b rest =>
    exact parseOctalLoop_le (b :: rest) 0 m

end RustboxCore.Mode
