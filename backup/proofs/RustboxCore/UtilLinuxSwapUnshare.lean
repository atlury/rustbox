import Std.Tactic.BVDecide

namespace RustboxCore.UtilLinuxSwapUnshare

/-- Encode `swapon(2)` priority (`SWAP_FLAG_PREFER | (prio & 0x7fff)`) and discard policy bits (`0x70000`). -/
def swapMakeFlags (prio discard : BitVec 32) : BitVec 32 :=
  0x8000#32 ||| (prio &&& 0x7fff#32) ||| (discard &&& 0x70000#32)

/-- Extract priority bits (`0x7fff`) from packed `swapon(2)` flags. -/
def swapExtractPrio (flags : BitVec 32) : BitVec 32 :=
  flags &&& 0x7fff#32

/-- Check whether `SWAP_FLAG_PREFER` (`0x8000`) is set in `swapon(2)` flags. -/
def swapHasPrefer (flags : BitVec 32) : Bool :=
  (flags &&& 0x8000#32) != 0#32

/-- Map `/etc/login.defs` `CHFN_RESTRICT` ASCII byte `'f'|'r'|'w'|'h'` to its bitmask. -/
def chfnRestrictBit (code : BitVec 8) : BitVec 32 :=
  if code == 102#8 then 1#32
  else if code == 114#8 then 2#32
  else if code == 119#8 then 4#32
  else if code == 104#8 then 8#32
  else 0#32

/-- Combine `unshare(2)` clone flags via bitwise OR. -/
def unshareMergeClone (acc flag : BitVec 32) : BitVec 32 :=
  acc ||| flag

theorem swap_extract_prio_roundtrip (prio discard : BitVec 32)
    (h : prio <= 0x7fff#32) :
    swapExtractPrio (swapMakeFlags prio discard) = prio := by
  unfold swapExtractPrio swapMakeFlags at *
  bv_decide

theorem swap_make_flags_has_prefer (prio discard : BitVec 32) :
    swapHasPrefer (swapMakeFlags prio discard) = true := by
  unfold swapHasPrefer swapMakeFlags
  bv_decide

theorem swap_discard_preserved (prio discard : BitVec 32)
    (h : (discard &&& 0xfff8ffff#32) = 0#32) :
    (swapMakeFlags prio discard &&& 0x70000#32) = discard := by
  unfold swapMakeFlags at *
  bv_decide

theorem chfn_restrict_bits_bounded (code : BitVec 8) :
    chfnRestrictBit code <= 8#32 := by
  unfold chfnRestrictBit
  bv_decide

theorem unshare_merge_idempotent (acc flag : BitVec 32) :
    unshareMergeClone (unshareMergeClone acc flag) flag = unshareMergeClone acc flag := by
  unfold unshareMergeClone
  bv_decide

theorem unshare_merge_preserves (acc flag : BitVec 32) :
    (unshareMergeClone acc flag &&& flag) = flag := by
  unfold unshareMergeClone
  bv_decide

end RustboxCore.UtilLinuxSwapUnshare
