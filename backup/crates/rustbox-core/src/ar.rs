// SPDX-License-Identifier: GPL-3.0-or-later

pub const AR_HEADER_BYTES: usize = 60;

/// Offset of the next regular archive header, including the even-byte padding.
pub fn next_member_offset(header: usize, payload: usize) -> Option<usize> {
    header
        .checked_add(AR_HEADER_BYTES)?
        .checked_add(payload)?
        .checked_add(payload % 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_offsets_include_headers_padding_and_check_overflow() {
        assert_eq!(next_member_offset(8, 4), Some(72));
        assert_eq!(next_member_offset(8, 5), Some(74));
        assert_eq!(next_member_offset(0, usize::MAX - 61), Some(usize::MAX - 1));
        assert_eq!(next_member_offset(0, usize::MAX - 60), None);
        assert_eq!(next_member_offset(usize::MAX, 0), None);
    }
}
