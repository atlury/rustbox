// SPDX-License-Identifier: GPL-3.0-or-later

#[inline]
pub fn bsd_step(checksum: u16, byte: u8) -> u16 {
    let rot = (checksum >> 1) | ((checksum & 1) << 15);
    rot.wrapping_add(u16::from(byte))
}

/// Compute `(checksum, total_bytes)` using the BSD 16-bit rotating sum.
pub fn bsd_sum(data: &[u8]) -> (u16, u64) {
    let mut checksum = 0u16;
    for &b in data {
        checksum = bsd_step(checksum, b);
    }
    (checksum, data.len() as u64)
}

#[inline]
pub fn sysv_fold(s: u32) -> u16 {
    let r = (s & 0xffff) + (s >> 16);
    ((r & 0xffff) + (r >> 16)) as u16
}

/// Compute `(checksum, total_bytes)` using the SysV 16-bit folded sum.
pub fn sysv_sum(data: &[u8]) -> (u16, u64) {
    let mut s = 0u32;
    for &b in data {
        s = s.wrapping_add(u32::from(b));
    }
    (sysv_fold(s), data.len() as u64)
}
