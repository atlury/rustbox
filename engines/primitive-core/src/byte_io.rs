// SPDX-License-Identifier: GPL-3.0-or-later

//! Zero-copy binary byte-order readers.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Endian {
    Little,
    Big,
}

impl Endian {
    #[inline]
    pub const fn is_little(self) -> bool {
        matches!(self, Self::Little)
    }
}

#[inline]
pub fn get_u16(b: &[u8], off: usize, endian: Endian) -> Option<u16> {
    let bytes = *b.get(off..)?.first_chunk()?;
    Some(if endian.is_little() { u16::from_le_bytes(bytes) } else { u16::from_be_bytes(bytes) })
}

#[inline]
pub fn get_u32(b: &[u8], off: usize, endian: Endian) -> Option<u32> {
    let bytes = *b.get(off..)?.first_chunk()?;
    Some(if endian.is_little() { u32::from_le_bytes(bytes) } else { u32::from_be_bytes(bytes) })
}

#[inline]
pub fn get_u64(b: &[u8], off: usize, endian: Endian) -> Option<u64> {
    let bytes = *b.get(off..)?.first_chunk()?;
    Some(if endian.is_little() { u64::from_le_bytes(bytes) } else { u64::from_be_bytes(bytes) })
}

#[inline]
pub fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline]
pub fn read_u16_be(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

#[inline]
pub fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
pub fn read_u32_be(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
pub fn read_u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

#[inline]
pub fn read_u64_be(b: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}
