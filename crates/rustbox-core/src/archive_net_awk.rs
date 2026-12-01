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
