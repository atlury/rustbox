import Std.Tactic.BVDecide

namespace RustboxCore.PosixAclKmod

/-- Pack a POSIX ACL version-2 xattr entry `(tag, perm, uid/gid)` into 64 bits (little-endian word). -/
def aclPackEntry (tag perm : BitVec 16) (uid : BitVec 32) : BitVec 64 :=
  (uid.zeroExtend 64 <<< 32) ||| ((perm.zeroExtend 64 &&& 7#64) <<< 16) ||| tag.zeroExtend 64

/-- Unpack the 16-bit ACL entry tag (`ACL_USER_OBJ`, `ACL_USER`, etc.). -/
def aclUnpackTag (w : BitVec 64) : BitVec 16 :=
  (w &&& 0xffff#64).truncate 16

/-- Unpack the 3-bit RWX permission mask (`0..7`). -/
def aclUnpackPerm (w : BitVec 64) : BitVec 16 :=
  ((w >>> 16) &&& 7#64).truncate 16

/-- Unpack the 32-bit UID/GID qualifier (or `0xffffffff` when undefined). -/
def aclUnpackId (w : BitVec 64) : BitVec 32 :=
  (w >>> 32).truncate 32

/-- Compute effective POSIX ACL permission bits (`perm & mask & 7`). -/
def aclEffectivePerm (perm mask : BitVec 8) : BitVec 8 :=
  (perm &&& 7#8) &&& (mask &&& 7#8)

/-- Merge an entry's permission bits into an accumulated `ACL_MASK`. -/
def aclMergeMask (acc perm : BitVec 8) : BitVec 8 :=
  (acc &&& 7#8) ||| (perm &&& 7#8)

/-- Normalize ASCII `'-'` (45) to `'_'` (95) in kernel module names. -/
def kmodNormByte (b : BitVec 8) : BitVec 8 :=
  if b == 45#8 then 95#8 else b

theorem acl_unpack_tag_pack (tag perm : BitVec 16) (uid : BitVec 32) :
    aclUnpackTag (aclPackEntry tag perm uid) = tag := by
  unfold aclUnpackTag aclPackEntry
  bv_decide

theorem acl_unpack_perm_pack (tag perm : BitVec 16) (uid : BitVec 32) :
    aclUnpackPerm (aclPackEntry tag perm uid) = perm &&& 7#16 := by
  unfold aclUnpackPerm aclPackEntry
  bv_decide

theorem acl_unpack_id_pack (tag perm : BitVec 16) (uid : BitVec 32) :
    aclUnpackId (aclPackEntry tag perm uid) = uid := by
  unfold aclUnpackId aclPackEntry
  bv_decide

theorem acl_unpack_perm_le_7 (w : BitVec 64) :
    aclUnpackPerm w ≤ 7#16 := by
  unfold aclUnpackPerm
  bv_decide

theorem acl_effective_le_perm (p m : BitVec 8) :
    aclEffectivePerm p m ≤ (p &&& 7#8) := by
  unfold aclEffectivePerm
  bv_decide

theorem acl_effective_le_mask (p m : BitVec 8) :
    aclEffectivePerm p m ≤ (m &&& 7#8) := by
  unfold aclEffectivePerm
  bv_decide

theorem acl_merge_mask_idem (a p : BitVec 8) :
    aclMergeMask (aclMergeMask a p) p = aclMergeMask a p := by
  unfold aclMergeMask
  bv_decide

theorem acl_effective_after_merge (a p : BitVec 8) :
    aclEffectivePerm p (aclMergeMask a p) = p &&& 7#8 := by
  unfold aclEffectivePerm aclMergeMask
  bv_decide

theorem kmod_norm_idem (b : BitVec 8) :
    kmodNormByte (kmodNormByte b) = kmodNormByte b := by
  unfold kmodNormByte
  bv_decide

theorem kmod_norm_no_dash (b : BitVec 8) :
    kmodNormByte b ≠ 45#8 := by
  unfold kmodNormByte
  bv_decide

end RustboxCore.PosixAclKmod
