import Std.Tactic.BVDecide

namespace RustboxCore.CksumNumfmt

def crc32PosixBitStep (crc : BitVec 32) : BitVec 32 :=
  if crc.msb then (crc <<< 1) ^^^ 0x04C11DB7#32 else crc <<< 1

def crc32PosixBit8 (crc : BitVec 32) : BitVec 32 :=
  crc32PosixBitStep (crc32PosixBitStep (crc32PosixBitStep (crc32PosixBitStep
    (crc32PosixBitStep (crc32PosixBitStep (crc32PosixBitStep (crc32PosixBitStep crc)))))))

def crc32PosixTableEntry (b : BitVec 8) : BitVec 32 :=
  crc32PosixBit8 (b.zeroExtend 32 <<< 24)

def crc32PosixByteStep (crc : BitVec 32) (b : BitVec 8) : BitVec 32 :=
  (crc <<< 8) ^^^ crc32PosixTableEntry (b ^^^ ((crc >>> 24).truncate 8))

def crc32IeeeBitStep (crc : BitVec 32) : BitVec 32 :=
  if crc.getLsbD 0 then (crc >>> 1) ^^^ 0xEDB88320#32 else crc >>> 1

def crc32IeeeBit8 (crc : BitVec 32) : BitVec 32 :=
  crc32IeeeBitStep (crc32IeeeBitStep (crc32IeeeBitStep (crc32IeeeBitStep
    (crc32IeeeBitStep (crc32IeeeBitStep (crc32IeeeBitStep (crc32IeeeBitStep crc)))))))

def crc32IeeeTableEntry (b : BitVec 8) : BitVec 32 :=
  crc32IeeeBit8 (b.zeroExtend 32)

def crc32IeeeByteStep (crc : BitVec 32) (b : BitVec 8) : BitVec 32 :=
  (crc >>> 8) ^^^ crc32IeeeTableEntry ((crc ^^^ b.zeroExtend 32).truncate 8)

def crc32Finalize (crc : BitVec 32) : BitVec 32 :=
  ~~~crc

theorem crc32Finalize_involutive (crc : BitVec 32) :
    crc32Finalize (crc32Finalize crc) = crc := by
  unfold crc32Finalize
  bv_decide

theorem crc32PosixByteStep_xor_decomp (crc : BitVec 32) (b : BitVec 8) :
    crc32PosixBit8 (crc ^^^ (b.zeroExtend 32 <<< 24)) = crc32PosixByteStep crc b := by
  unfold crc32PosixByteStep crc32PosixTableEntry crc32PosixBit8 crc32PosixBitStep
  bv_decide

theorem crc32IeeeByteStep_xor_decomp (crc : BitVec 32) (b : BitVec 8) :
    crc32IeeeBit8 (crc ^^^ b.zeroExtend 32) = crc32IeeeByteStep crc b := by
  unfold crc32IeeeByteStep crc32IeeeTableEntry crc32IeeeBit8 crc32IeeeBitStep
  bv_decide

def appendPosixLengthAux : Nat → Nat → BitVec 32 → BitVec 32
  | 0, _, crc => crc
  | fuel + 1, n, crc =>
    if n == 0 then crc
    else
      let low : BitVec 8 := BitVec.ofNat 8 (n % 256)
      appendPosixLengthAux fuel (n / 256) (crc32PosixByteStep crc low)

def crc32Posix (xs : List UInt8) : UInt32 :=
  let init : BitVec 32 := 0#32
  let c1 := xs.foldl (fun acc b => crc32PosixByteStep acc b.toBitVec) init
  let c2 := appendPosixLengthAux 16 xs.length c1
  (crc32Finalize c2).toNat.toUInt32

def crc32IeeeUpdate (crc : BitVec 32) (xs : List UInt8) : BitVec 32 :=
  crc32Finalize (xs.foldl (fun acc b => crc32IeeeByteStep acc b.toBitVec) (crc32Finalize crc))

theorem crc32IeeeUpdate_append (crc : BitVec 32) (a b : List UInt8) :
    crc32IeeeUpdate crc (a ++ b) = crc32IeeeUpdate (crc32IeeeUpdate crc a) b := by
  simp only [crc32IeeeUpdate, List.foldl_append, crc32Finalize_involutive]

def crc32Ieee (xs : List UInt8) : UInt32 :=
  (crc32IeeeUpdate 0 xs).toNat.toUInt32

def numfmtScaleTenthsDown (val base : Nat) : Nat :=
  (val * 10) / base

def numfmtScaleTenthsUp (val base : Nat) : Nat :=
  (val * 10 + base - 1) / base

theorem numfmtScaleTenthsDown_le_up (val base : Nat) (hbase : 0 < base) :
    numfmtScaleTenthsDown val base ≤ numfmtScaleTenthsUp val base := by
  unfold numfmtScaleTenthsDown numfmtScaleTenthsUp
  apply Nat.div_le_div_right
  omega

theorem numfmtScaleTenthsUp_sub_down_le_one (val base : Nat) (hbase : 0 < base) :
    numfmtScaleTenthsUp val base - numfmtScaleTenthsDown val base ≤ 1 := by
  unfold numfmtScaleTenthsDown numfmtScaleTenthsUp
  have hmod : (val * 10) % base < base := Nat.mod_lt (val * 10) hbase
  have hdiv : val * 10 = base * (val * 10 / base) + (val * 10) % base :=
    (Nat.div_add_mod (val * 10) base).symm
  have hlt : val * 10 + base - 1 < base * (val * 10 / base + 2) := by
    have : base * (val * 10 / base + 2) = base * (val * 10 / base) + base + base := by
      rw [Nat.mul_add]
      omega
    omega
  have hlt2 : (val * 10 + base - 1) / base < val * 10 / base + 2 :=
    (Nat.div_lt_iff_lt_mul hbase).2 (by simpa [Nat.mul_comm] using hlt)
  omega

end RustboxCore.CksumNumfmt
