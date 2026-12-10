// SPDX-License-Identifier: GPL-3.0-or-later

//! Verified framing and offset arithmetic shared by compression streams (`lz4`, `gzip`, `zstd`, `xz`).

pub fn lz4_pack_token(lit_len: usize, match_base: usize) -> u8 {
    let ln = lit_len.min(15) as u8;
    let mn = match_base.min(15) as u8;
    (ln << 4) | mn
}

pub fn lz4_varint_bytes(rem: usize) -> usize {
    if rem < 15 {
        0
    } else {
        (rem - 15) / 255 + 1
    }
}

pub fn gzip_isize(total: u64) -> u32 {
    (total & 0xffff_ffff) as u32
}

pub fn zstd_window_size(desc: u8) -> u64 {
    let exp = (desc >> 3) as u32;
    let mant = (desc & 7) as u64;
    let win_base = 1u64 << (10 + exp);
    win_base + mant * (win_base / 8)
}

pub fn xz_pad_len(n: usize) -> usize {
    (4 - (n % 4)) % 4
}

/// Return maximum representable LZW dictionary code for `bits` clamped to `[9, 16]`.
#[inline]
pub const fn lzw_max_code(bits: u32) -> u32 {
    let b = if bits < 9 {
        9
    } else if bits > 16 {
        16
    } else {
        bits
    };
    (1u32 << b) - 1
}

/// Advance LZW bit width cleanly when `next_code` crosses `(1 << cur) - 1`, staying within `[9, max_bits]`.
#[inline]
pub const fn lzw_step_bits(cur_bits: u32, next_code: u32, max_bits: u32) -> u32 {
    let max_b = if max_bits < 9 {
        9
    } else if max_bits > 16 {
        16
    } else {
        max_bits
    };
    let cur = if cur_bits < 9 {
        9
    } else if cur_bits > max_b {
        max_b
    } else {
        cur_bits
    };
    let limit = (1u32 << cur) - 1;
    if next_code > limit && cur < max_b {
        cur + 1
    } else {
        cur
    }
}

/// Validate POSIX BRE/ERE interval repetition bounds (`RE_DUP_MAX == 255`).
#[inline]
pub const fn bre_interval_valid(min_rep: usize, max_rep: Option<usize>) -> bool {
    match max_rep {
        None => min_rep <= 255,
        Some(m) => min_rep <= m && m <= 255,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_compression_stream_bounds() {
        assert_eq!(lz4_pack_token(0, 0), 0);
        assert_eq!(lz4_pack_token(14, 14), 238);
        assert_eq!(lz4_pack_token(300, 19), 255);
        assert_eq!(lz4_varint_bytes(14), 0);
        assert_eq!(lz4_varint_bytes(15), 1);
        assert_eq!(lz4_varint_bytes(300), 2);
        assert_eq!(gzip_isize(0x1_0000_0005), 5);
        assert_eq!(zstd_window_size(0), 1024);
        assert_eq!(zstd_window_size(67), 360_448);
        assert_eq!(zstd_window_size(255), 4_123_168_604_160);
        assert_eq!(xz_pad_len(0), 0);
        assert_eq!(xz_pad_len(1), 3);
        assert_eq!(xz_pad_len(13), 3);
    }
}
