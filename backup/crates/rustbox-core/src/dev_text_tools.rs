// SPDX-License-Identifier: GPL-3.0-or-later

//! Lean-verified helpers for LOCATE02 delta encoding, terminfo framing, and bc multiplication scale.

/// Returns `true` when a LOCATE02 prefix-length delta fits in one signed byte without colliding with `0x80` (`-128`).
pub const fn locate02_is_single_byte(delta: i16) -> bool {
    delta >= -127 && delta <= 127
}

/// High byte of a big-endian 16-bit LOCATE02 escape delta.
pub const fn locate02_escape_hi(delta: i16) -> u8 {
    ((delta as u16) >> 8) as u8
}

/// Low byte of a big-endian 16-bit LOCATE02 escape delta.
pub const fn locate02_escape_lo(delta: i16) -> u8 {
    (delta as u16) as u8
}

/// Decodes a big-endian 16-bit LOCATE02 escape delta back to signed 16-bit integer.
pub const fn locate02_escape_unpack(hi: u8, lo: u8) -> i16 {
    (((hi as u16) << 8) | (lo as u16)) as i16
}

/// Number of padding bytes (`0` or `1`) needed after terminfo booleans to align numbers on a 2-byte boundary.
pub const fn terminfo_pad_bytes(name_bytes: u32, bool_count: u32) -> u32 {
    name_bytes.wrapping_add(bool_count) & 1
}

/// Selects legacy 16-bit terminfo magic (`0x011A`) or ncurses extended 32-bit magic (`0x021E`).
pub const fn terminfo_magic(max_num: u32) -> u16 {
    if max_num > 32767 {
        0x021E
    } else {
        0x011A
    }
}

/// GNU `bc` multiplication scale rule: `min(a + b, max(scale, a, b))`.
pub const fn bc_mul_scale(a_scale: usize, b_scale: usize, cur_scale: usize) -> usize {
    let ab_max = if a_scale >= b_scale { a_scale } else { b_scale };
    let cap = if cur_scale >= ab_max { cur_scale } else { ab_max };
    let sum = a_scale + b_scale;
    if sum <= cap {
        sum
    } else {
        cap
    }
}
