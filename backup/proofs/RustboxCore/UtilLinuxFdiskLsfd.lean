import Std.Tactic.BVDecide

namespace RustboxCore.UtilLinuxFdiskLsfd

/-- A GPT scan reads whole slots. The last block can be smaller than the buffer. -/
theorem gpt_chunk_bounds (stride first count : Nat)
    (hs : 128 ≤ stride) (hu : stride ≤ 512) (hf : first < count) :
    let slots := min (count - first) (4096 / stride)
    first < first + slots ∧ first + slots ≤ count ∧ slots * stride ≤ 4096 := by
  dsimp
  have cap : 0 < 4096 / stride := Nat.div_pos (by omega) (by omega)
  have bytes := Nat.mul_le_mul_right stride (Nat.min_le_right (count - first) (4096 / stride))
  have fit := Nat.div_mul_le_self 4096 stride
  omega

theorem gpt_chunk_slot (slot capacity count : Nat) (hs : slot < count) (hc : 0 < capacity) :
    let first := capacity * (slot / capacity)
    let index := slot % capacity
    first + index = slot ∧ index < min (count - first) capacity := by
  dsimp
  have rebuild := Nat.div_add_mod slot capacity
  have within := Nat.mod_lt slot hc
  omega

/-- Extract major device number from a 64-bit Linux `dev_t`. -/
def linuxMajor (dev : BitVec 64) : BitVec 32 :=
  (((dev >>> 8) &&& 0xfff#64) ||| ((dev >>> 32) &&& 0xfffff000#64)).truncate 32

/-- Extract minor device number from a 64-bit Linux `dev_t`. -/
def linuxMinor (dev : BitVec 64) : BitVec 32 :=
  ((dev &&& 0xff#64) ||| ((dev >>> 12) &&& 0xffffff00#64)).truncate 32

/-- Combine major and minor device numbers into a 64-bit Linux `dev_t`. -/
def linuxMakedev (maj min : BitVec 32) : BitVec 64 :=
  ((maj.zeroExtend 64 &&& 0xfffff000#64) <<< 32) |||
  ((maj.zeroExtend 64 &&& 0xfff#64) <<< 8) |||
  ((min.zeroExtend 64 &&& 0xffffff00#64) <<< 12) |||
  (min.zeroExtend 64 &&& 0xff#64)

/-- Extract `S_IFMT` (`0xf000`) file type bits for `lsfd` classification. -/
def lsfdFileTypeBits (mode : BitVec 32) : BitVec 32 :=
  mode &&& 0xf000#32

/-- Return whether an MBR partition status byte has boot flag `0x80` set. -/
def mbrPartBootable (status : BitVec 8) : Bool :=
  (status &&& 0x80#8) != 0#8

/-- Set or clear MBR partition boot flag `0x80` while preserving lower 7 bits. -/
def mbrSetBootable (status : BitVec 8) (boot : Bool) : BitVec 8 :=
  if boot then status ||| 0x80#8 else status &&& 0x7f#8

theorem linux_makedev_roundtrip (maj min : BitVec 32) :
    linuxMajor (linuxMakedev maj min) = maj ∧ linuxMinor (linuxMakedev maj min) = min := by
  unfold linuxMajor linuxMinor linuxMakedev
  bv_decide

theorem linux_dev_bijection (dev : BitVec 64) :
    linuxMakedev (linuxMajor dev) (linuxMinor dev) = dev := by
  unfold linuxMakedev linuxMajor linuxMinor
  bv_decide

theorem lsfd_filetype_idemp (mode : BitVec 32) :
    lsfdFileTypeBits (lsfdFileTypeBits mode) = lsfdFileTypeBits mode := by
  unfold lsfdFileTypeBits
  bv_decide

theorem mbr_bootable_roundtrip (s : BitVec 8) (b : Bool) :
    mbrPartBootable (mbrSetBootable s b) = b ∧
      (mbrSetBootable s b &&& 0x7f#8) = (s &&& 0x7f#8) := by
  unfold mbrPartBootable mbrSetBootable
  bv_decide

end RustboxCore.UtilLinuxFdiskLsfd
