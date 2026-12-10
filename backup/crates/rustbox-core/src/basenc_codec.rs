// SPDX-License-Identifier: GPL-3.0-or-later

#[inline]
pub const fn b16_enc_nibble(n: u8) -> u8 {
    let v = n & 0x0f;
    if v < 10 { v + b'0' } else { (v - 10) + b'A' }
}

pub fn cut_range_contains(lo: usize, hi: usize, pos: usize) -> bool {
    pos >= 1 && pos >= lo && (hi == 0 || pos <= hi)
}
