// SPDX-License-Identifier: GPL-3.0-or-later

//! Zero-copy binary byte-order readers, writers, and `ByteCursor<'a>` primitives.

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
    let s = b.get(off..off.checked_add(2)?)?;
    Some(match endian {
        Endian::Little => u16::from_le_bytes([s[0], s[1]]),
        Endian::Big => u16::from_be_bytes([s[0], s[1]]),
    })
}

#[inline]
pub fn get_u32(b: &[u8], off: usize, endian: Endian) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(match endian {
        Endian::Little => u32::from_le_bytes([s[0], s[1], s[2], s[3]]),
        Endian::Big => u32::from_be_bytes([s[0], s[1], s[2], s[3]]),
    })
}

#[inline]
pub fn get_u64(b: &[u8], off: usize, endian: Endian) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    Some(match endian {
        Endian::Little => u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]),
        Endian::Big => u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]),
    })
}

#[inline]
pub fn put_u16(buf: &mut [u8], off: usize, val: u16, endian: Endian) -> Option<()> {
    let dst = buf.get_mut(off..off.checked_add(2)?)?;
    dst.copy_from_slice(&match endian {
        Endian::Little => val.to_le_bytes(),
        Endian::Big => val.to_be_bytes(),
    });
    Some(())
}

#[inline]
pub fn put_u32(buf: &mut [u8], off: usize, val: u32, endian: Endian) -> Option<()> {
    let dst = buf.get_mut(off..off.checked_add(4)?)?;
    dst.copy_from_slice(&match endian {
        Endian::Little => val.to_le_bytes(),
        Endian::Big => val.to_be_bytes(),
    });
    Some(())
}

#[inline]
pub fn put_u64(buf: &mut [u8], off: usize, val: u64, endian: Endian) -> Option<()> {
    let dst = buf.get_mut(off..off.checked_add(8)?)?;
    dst.copy_from_slice(&match endian {
        Endian::Little => val.to_le_bytes(),
        Endian::Big => val.to_be_bytes(),
    });
    Some(())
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
pub fn read_u24_le(b: &[u8], off: usize) -> u32 {
    u32::from(b[off]) | (u32::from(b[off + 1]) << 8) | (u32::from(b[off + 2]) << 16)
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
pub fn read_i32_le(b: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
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

#[inline]
pub fn write_u16_le(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

#[inline]
pub fn write_u16_be(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_be_bytes());
}

#[inline]
pub fn write_u32_le(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

#[inline]
pub fn write_u32_be(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_be_bytes());
}

#[inline]
pub fn write_u64_le(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[inline]
pub fn write_u64_be(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_be_bytes());
}

#[inline]
pub fn cstr_at(table: &[u8], offset: usize) -> &[u8] {
    let Some(tail) = table.get(offset..) else {
        return b"";
    };
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    &tail[..end]
}

/// Bounds-checked sequential cursor over a byte slice.
#[derive(Clone, Copy, Debug)]
pub struct ByteCursor<'a> {
    pub data: &'a [u8],
    pub pos: usize,
    pub endian: Endian,
}

impl<'a> ByteCursor<'a> {
    #[inline]
    pub const fn new(data: &'a [u8], endian: Endian) -> Self {
        Self { data, pos: 0, endian }
    }

    #[inline]
    pub fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let s = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }

    #[inline]
    pub fn u8(&mut self) -> Option<u8> {
        let b = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    #[inline]
    pub fn u16(&mut self) -> Option<u16> {
        let v = get_u16(self.data, self.pos, self.endian)?;
        self.pos += 2;
        Some(v)
    }

    #[inline]
    pub fn u32(&mut self) -> Option<u32> {
        let v = get_u32(self.data, self.pos, self.endian)?;
        self.pos += 4;
        Some(v)
    }

    #[inline]
    pub fn u64(&mut self) -> Option<u64> {
        let v = get_u64(self.data, self.pos, self.endian)?;
        self.pos += 8;
        Some(v)
    }
}
