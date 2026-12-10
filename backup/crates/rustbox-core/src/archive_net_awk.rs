// SPDX-License-Identifier: GPL-3.0-or-later
//! Core helpers proved in `proofs/RustboxCore/ArchiveNetAwk.lean`.

#[inline]
pub const fn ustar_pad_blocks(n: usize) -> usize {
    n.saturating_add(511) / 512 * 512
}

#[inline]
pub const fn http_range_end(start: u64, stop: u64, len: u64) -> u64 {
    if len == 0 || start >= len {
        0
    } else if stop < len - 1 {
        stop
    } else {
        len - 1
    }
}

#[inline]
pub const fn awk_substr_span(pos: usize, req_len: usize, str_len: usize) -> (usize, usize) {
    let off = if pos <= 1 {
        0
    } else if pos - 1 < str_len {
        pos - 1
    } else {
        str_len
    };
    let avail = str_len - off;
    let take = if req_len < avail { req_len } else { avail };
    (off, take)
}

/// Verified unsigned USTAR 512-byte header checksum with 8 space bytes (`0x20`).
#[inline]
pub const fn ustar_checksum_with_spaces(non_chk_sum: u32) -> u32 {
    let capped = if non_chk_sum > 504 * 255 {
        504 * 255
    } else {
        non_chk_sum
    };
    capped + 8 * 32
}

/// Return true if a USTAR/GNU numeric field starts with base-256 tag byte `0x80` or `0xff`.
#[inline]
pub const fn tar_is_base256_tag(first_byte: u8) -> bool {
    first_byte == 0x80 || first_byte == 0xff
}

/// Return the number of 512-byte tar blocks needed to hold `payload_bytes`.
#[inline]
pub const fn tar_record_blocks(payload_bytes: usize) -> usize {
    payload_bytes.div_ceil(512)
}
