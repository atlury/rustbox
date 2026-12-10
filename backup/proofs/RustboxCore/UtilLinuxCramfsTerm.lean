import Std.Tactic.BVDecide

namespace RustboxCore.UtilLinuxCramfsTerm

/-- Pack cramfs inode word2 (`namelen:6, offset:26` in little-endian layout). -/
def cramfsPackWord2 (namelen offset : BitVec 32) : BitVec 32 :=
  (namelen &&& 0x3f#32) ||| ((offset &&& 0x03ffffff#32) <<< 6)

/-- Unpack 6-bit `namelen` (`word2 & 0x3f`). -/
def cramfsUnpackNamelen (word2 : BitVec 32) : BitVec 32 :=
  word2 &&& 0x3f#32

/-- Unpack 26-bit `offset` (`word2 >>> 6`). -/
def cramfsUnpackOffset (word2 : BitVec 32) : BitVec 32 :=
  word2 >>> 6

/-- Round byte count up to a 4-byte boundary (`(len + 3) & ~3`). -/
def cramfsAlign4 (len : BitVec 32) : BitVec 32 :=
  (len + 3#32) &&& ~~~3#32

/-- Pack RFC 1950 Adler-32 checksum from `(s1, s2)` (`(s2 << 16) | s1`). -/
def adler32Pack (s1 s2 : BitVec 32) : BitVec 32 :=
  (s1 &&& 0xffff#32) ||| ((s2 &&& 0xffff#32) <<< 16)

/-- Extract low 16-bit Adler-32 sum `s1`. -/
def adler32S1 (adler : BitVec 32) : BitVec 32 :=
  adler &&& 0xffff#32

/-- Extract high 16-bit Adler-32 sum `s2`. -/
def adler32S2 (adler : BitVec 32) : BitVec 32 :=
  adler >>> 16

theorem cramfs_roundtrip_namelen (namelen offset : BitVec 32)
    (h : namelen <= 0x3f#32) :
    cramfsUnpackNamelen (cramfsPackWord2 namelen offset) = namelen := by
  unfold cramfsUnpackNamelen cramfsPackWord2 at *
  bv_decide

theorem cramfs_roundtrip_offset (namelen offset : BitVec 32)
    (h : offset <= 0x03ffffff#32) :
    cramfsUnpackOffset (cramfsPackWord2 namelen offset) = offset := by
  unfold cramfsUnpackOffset cramfsPackWord2 at *
  bv_decide

theorem cramfs_namelen_lt_64 (w : BitVec 32) :
    (cramfsUnpackNamelen w).toNat < 64 := by
  have h : cramfsUnpackNamelen w < 64#32 := by
    unfold cramfsUnpackNamelen
    bv_decide
  simpa using (BitVec.lt_def.mp h)

theorem cramfsAlign4_aligned (len : BitVec 32) :
    (cramfsAlign4 len &&& 3#32) = 0#32 := by
  unfold cramfsAlign4
  bv_decide

theorem cramfsAlign4_idempotent (len : BitVec 32) :
    cramfsAlign4 (cramfsAlign4 len) = cramfsAlign4 len := by
  unfold cramfsAlign4
  bv_decide

theorem adler32_roundtrip_s1 (s1 s2 : BitVec 32)
    (h : s1 <= 0xffff#32) :
    adler32S1 (adler32Pack s1 s2) = s1 := by
  unfold adler32S1 adler32Pack at *
  bv_decide

theorem adler32_roundtrip_s2 (s1 s2 : BitVec 32)
    (h : s2 <= 0xffff#32) :
    adler32S2 (adler32Pack s1 s2) = s2 := by
  unfold adler32S2 adler32Pack at *
  bv_decide

end RustboxCore.UtilLinuxCramfsTerm
