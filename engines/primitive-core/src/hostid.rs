// SPDX-License-Identifier: GPL-3.0-or-later

/// Parse glibc `/etc/hostid` (first 4 bytes little-endian).
pub fn hostid_from_file(bytes: &[u8]) -> Option<u32> {
    if bytes.len() < 4 {
        return None;
    }
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

pub fn format_hostid(id: u32) -> [u8; 9] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [b'\n'; 9];
    let mut i = 0;
    while i < 8 {
        let shift = (7 - i) * 4;
        out[i] = HEX[((id >> shift) & 0xf) as usize];
        i += 1;
    }
    out
}
