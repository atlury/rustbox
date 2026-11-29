// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::format;
use alloc::vec::Vec;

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

pub fn format_bsd_line(checksum: u16, total_bytes: u64, file: Option<&[u8]>) -> Vec<u8> {
    let blocks = total_bytes.div_ceil(1024);
    let mut out = format!("{checksum:05} {blocks:5}").into_bytes();
    if let Some(name) = file {
        out.push(b' ');
        out.extend_from_slice(name);
    }
    out.push(b'\n');
    out
}

pub fn format_sysv_line(checksum: u16, total_bytes: u64, file: Option<&[u8]>) -> Vec<u8> {
    let blocks = total_bytes.div_ceil(512);
    let mut out = format!("{checksum} {blocks}").into_bytes();
    if let Some(name) = file {
        out.push(b' ');
        out.extend_from_slice(name);
    }
    out.push(b'\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_gnu_sum_vectors() {
        assert_eq!(bsd_sum(b""), (0, 0));
        assert_eq!(bsd_sum(b"abc\n"), (8288, 4));
        assert_eq!(sysv_sum(b"abc\n"), (304, 4));
        assert_eq!(sysv_sum(b"\x00\xffdata"), (665, 6));
        assert_eq!(format_bsd_line(8288, 4, None), b"08288     1\n");
        assert_eq!(format_sysv_line(304, 4, Some(b"abc")), b"304 1 abc\n");
    }
}
