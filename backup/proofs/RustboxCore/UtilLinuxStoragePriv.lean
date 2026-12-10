import Std.Tactic.BVDecide

namespace RustboxCore.UtilLinuxStoragePriv

/-- Build a syslog PRI value (`((facility & 0x3ff) << 3) | (level & 7)`). -/
def syslogMakePri (facility level : BitVec 32) : BitVec 32 :=
  ((facility &&& 0x03ff#32) <<< 3) ||| (level &&& 7#32)

/-- Extract the syslog facility code from a PRI value (`pri >>> 3`). -/
def syslogPriFacility (pri : BitVec 32) : BitVec 32 :=
  pri >>> 3

/-- Extract the syslog severity level from a PRI value (`pri &&& 7`). -/
def syslogPriLevel (pri : BitVec 32) : BitVec 32 :=
  pri &&& 7#32

/-- Next 8-column tab stop strictly after `col` (`(col + 8) & ~7`). -/
def columnNextTabStop (col : BitVec 32) : BitVec 32 :=
  (col + 8#32) &&& 0xfffffff8#32

/-- 32-bit word index in `capget`/`capset` v3 payload for capability `cap`. -/
def capWordIndex (cap : BitVec 32) : BitVec 32 :=
  cap >>> 5

/-- Bitmask within its 32-bit word for capability `cap`. -/
def capBitMask (cap : BitVec 32) : BitVec 32 :=
  1#32 <<< (cap &&& 31#32)

theorem syslog_pri_facility_roundtrip (fac lvl : BitVec 32)
    (hf : fac <= 0x03ff#32) :
    syslogPriFacility (syslogMakePri fac lvl) = fac := by
  unfold syslogPriFacility syslogMakePri at *
  bv_decide

theorem syslog_pri_level_roundtrip (fac lvl : BitVec 32)
    (hl : lvl <= 7#32) :
    syslogPriLevel (syslogMakePri fac lvl) = lvl := by
  unfold syslogPriLevel syslogMakePri at *
  bv_decide

theorem columnNextTabStop_aligned (col : BitVec 32) :
    (columnNextTabStop col &&& 7#32) = 0#32 := by
  unfold columnNextTabStop
  bv_decide

theorem columnNextTabStop_gt (col : BitVec 32)
    (h : col <= 0x7ffffff0#32) :
    columnNextTabStop col > col := by
  unfold columnNextTabStop at *
  bv_decide

theorem capBitMask_nonzero (cap : BitVec 32) :
    capBitMask cap != 0#32 := by
  unfold capBitMask
  bv_decide

theorem capWordIndex_v3_bound (cap : BitVec 32)
    (h : cap <= 63#32) :
    capWordIndex cap <= 1#32 := by
  unfold capWordIndex at *
  bv_decide

end RustboxCore.UtilLinuxStoragePriv
