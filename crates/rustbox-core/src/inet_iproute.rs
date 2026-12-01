use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

/// Compute a clamped RFC 3164/5424 syslog priority (`facility * 8 + severity`).
pub const fn inet_syslog_pri(fac: usize, sev: usize) -> usize {
    let f = if fac > 23 { 23 } else { fac };
    let s = if sev > 7 { 7 } else { sev };
    f * 8 + s
}

/// Clamp an IP prefix length to the family maximum (`32` for IPv4, `128` for IPv6).
pub const fn clamp_prefix_len(is_v6: bool, pfx: usize) -> usize {
    let limit = if is_v6 { 128 } else { 32 };
    if pfx > limit {
        limit
    } else {
        pfx
    }
}

/// Return the number of trailing padding spaces needed for a `routel` column.
pub const fn routel_field_pad(len: usize, col_width: usize) -> usize {
    if len < col_width {
        col_width - len
    } else {
        0
    }
}

/// Format an IPv4 address from 4 big-endian bytes.
pub fn format_ipv4(bytes: [u8; 4]) -> Vec<u8> {
    let mut s = String::new();
    let _ = write!(s, "{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3]);
    s.into_bytes()
}

/// Format an IPv6 address from 16 big-endian bytes following RFC 5952 canonical compression.
pub fn format_ipv6(bytes: [u8; 16]) -> Vec<u8> {
    let mut words = [0u16; 8];
    for i in 0..8 {
        words[i] = u16::from_be_bytes([bytes[i * 2], bytes[i * 2 + 1]]);
    }

    // Find the longest run of consecutive zero hextets with length >= 2 (leftmost tie-break).
    let mut best_start = usize::MAX;
    let mut best_len = 0usize;
    let mut cur_start = 0usize;
    let mut cur_len = 0usize;
    for (i, &w) in words.iter().enumerate() {
        if w == 0 {
            if cur_len == 0 {
                cur_start = i;
            }
            cur_len += 1;
            if cur_len > best_len {
                best_len = cur_len;
                best_start = cur_start;
            }
        } else {
            cur_len = 0;
        }
    }
    if best_len < 2 {
        best_start = usize::MAX;
        best_len = 0;
    }

    let mut out = String::new();
    let mut i = 0usize;
    while i < 8 {
        if i == best_start {
            out.push_str("::");
            i += best_len;
            continue;
        }
        if i > 0 && !(best_start != usize::MAX && i == best_start + best_len) {
            out.push(':');
        }
        let _ = write!(out, "{:x}", words[i]);
        i += 1;
    }
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_ipv4_and_rfc5952_ipv6() {
        assert_eq!(format_ipv4([172, 17, 0, 3]), b"172.17.0.3");
        assert_eq!(format_ipv6([0; 16]), b"::");
        assert_eq!(
            format_ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            b"::1"
        );
        assert_eq!(
            format_ipv6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            b"fe80::1"
        );
        assert_eq!(
            format_ipv6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2]),
            b"2001:db8:0:1::2"
        );
    }
}
