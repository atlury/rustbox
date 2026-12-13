// SPDX-License-Identifier: GPL-3.0-or-later

#[inline]
pub fn bsd_step(checksum: u16, byte: u8) -> u16 {
    let rot = (checksum >> 1) | ((checksum & 1) << 15);
    rot.wrapping_add(u16::from(byte))
}

#[inline]
pub fn sysv_fold(s: u32) -> u16 {
    let r = (s & 0xffff) + (s >> 16);
    ((r & 0xffff) + (r >> 16)) as u16
}
