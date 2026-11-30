import Std.Tactic.BVDecide

namespace RustboxCore.UtilLinuxCalMount

/-- Leading spaces for centering a calendar header of length `len` within `width`. -/
def calCenterLead (width len : BitVec 32) : BitVec 32 :=
  (width - len + 1#32) >>> 1

/-- Trailing spaces for centering a calendar header of length `len` within `width`. -/
def calCenterTrail (width len : BitVec 32) : BitVec 32 :=
  (width - len) >>> 1

/-- Pack facility and priority into `/dev/kmsg` faclev prefix `(fac << 3) | (pri & 7)`. -/
def dmesgKmsgPack (fac pri : BitVec 32) : BitVec 32 :=
  (fac <<< 3) ||| (pri &&& 7#32)

/-- Extract facility from `/dev/kmsg` faclev prefix (`faclev >>> 3`). -/
def dmesgKmsgFac (faclev : BitVec 32) : BitVec 32 :=
  faclev >>> 3

/-- Extract priority from `/dev/kmsg` faclev prefix (`faclev &&& 7`). -/
def dmesgKmsgPri (faclev : BitVec 32) : BitVec 32 :=
  faclev &&& 7#32

/-- Combine two fsck bitmask exit codes (`s1 ||| s2`). -/
def fsckMergeStatus (s1 s2 : BitVec 32) : BitVec 32 :=
  s1 ||| s2

/-- Strip `MS_MGC_VAL` (`0xc0ed0000`) from the upper 16 bits of mount flags if present. -/
def mountStripMagic (flags : BitVec 32) : BitVec 32 :=
  if (flags &&& 0xffff0000#32) == 0xc0ed0000#32 then flags &&& 0x0000ffff#32 else flags

theorem cal_center_partition (width len : BitVec 32)
    (h1 : len <= width) (h2 : width <= 0x7fffffff#32) :
    calCenterLead width len + len + calCenterTrail width len = width := by
  unfold calCenterLead calCenterTrail at *
  bv_decide

theorem cal_center_balance (width len : BitVec 32)
    (h1 : len <= width) (h2 : width <= 0x7fffffff#32) :
    calCenterTrail width len <= calCenterLead width len ∧
      calCenterLead width len - calCenterTrail width len <= 1#32 := by
  unfold calCenterLead calCenterTrail at *
  bv_decide

theorem dmesg_kmsg_roundtrip (fac pri : BitVec 32)
    (h : fac <= 0x1fffffff#32) :
    dmesgKmsgFac (dmesgKmsgPack fac pri) = fac ∧
      dmesgKmsgPri (dmesgKmsgPack fac pri) = (pri &&& 7#32) := by
  unfold dmesgKmsgFac dmesgKmsgPri dmesgKmsgPack at *
  bv_decide

theorem fsck_merge_monotone_idemp (s1 s2 : BitVec 32) :
    fsckMergeStatus s1 s1 = s1 ∧
      fsckMergeStatus s1 s2 = fsckMergeStatus s2 s1 ∧
      (fsckMergeStatus s1 s2 &&& s1) = s1 := by
  unfold fsckMergeStatus
  bv_decide

theorem mount_strip_magic_idemp (flags : BitVec 32) :
    mountStripMagic (mountStripMagic flags) = mountStripMagic flags := by
  unfold mountStripMagic
  bv_decide

theorem mount_strip_magic_low16 (low : BitVec 32) :
    mountStripMagic (0xc0ed0000#32 ||| (low &&& 0x0000ffff#32)) = (low &&& 0x0000ffff#32) := by
  unfold mountStripMagic
  bv_decide

end RustboxCore.UtilLinuxCalMount
