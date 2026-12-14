//! XZ container CRCs delegated to `rustbox_primitive_core::crc` to share
//! `.rodata` slice-by-8 tables across the workspace.

pub(super) use rustbox_primitive_core::crc::{Crc32Ieee as Crc32, Crc64Xz as Crc64};

#[inline]
pub(super) fn crc32(data: &[u8]) -> u32 {
    rustbox_primitive_core::crc::crc32_ieee(data)
}
