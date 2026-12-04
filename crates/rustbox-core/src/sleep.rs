// SPDX-License-Identifier: GPL-3.0-or-later

use crate::extfloat80::{ExtFloat80, parse_f80};

pub fn suffix_multiplier(suffix: Option<u8>) -> Option<u64> {
    match suffix {
        None | Some(b's') => Some(1),
        Some(b'm') => Some(60),
        Some(b'h') => Some(3600),
        Some(b'd') => Some(86400),
        Some(_) => None,
    }
}

fn try_parse_sleep_with_sep(arg: &[u8], dec_pt: u8) -> Option<(u64, u32)> {
    let trimmed_end = arg.trim_ascii_end();
    if trimmed_end.len() != arg.len() || trimmed_end.is_empty() {
        return None;
    }
    let pf = parse_f80(arg, dec_pt)?;
    let rem = &arg[pf.consumed..];
    let suffix = match rem.len() {
        0 => None,
        1 => {
            if suffix_multiplier(Some(rem[0])).is_some() {
                Some(rem[0])
            } else {
                return None;
            }
        }
        _ => return None,
    };
    let mult = suffix_multiplier(suffix)?;
    match pf.value {
        ExtFloat80::Nan { .. } => None,
        ExtFloat80::Zero { neg: true } => {
            if pf.range_error {
                None
            } else {
                Some((0, 0))
            }
        }
        ExtFloat80::Zero { neg: false } => {
            if pf.range_error {
                Some((0, 1))
            } else {
                Some((0, 0))
            }
        }
        ExtFloat80::Inf { neg: true } => None,
        ExtFloat80::Inf { neg: false } => Some((u64::MAX, 999_999_999)),
        ExtFloat80::Finite { neg: true, .. } => None,
        ExtFloat80::Finite { neg: false, exp2, sig } => {
            if exp2 >= 64 {
                return Some((u64::MAX, 999_999_999));
            }
            let prod = u128::from(sig) * u128::from(mult);
            if exp2 >= 0 {
                let rshift = (63 - exp2) as u32;
                let secs = prod >> rshift;
                if secs >= u128::from(u64::MAX) {
                    return Some((u64::MAX, 999_999_999));
                }
                let mask = if rshift == 0 { 0 } else { (1u128 << rshift) - 1 };
                let rem_scaled = prod & mask;
                let mut rem_ns = if rshift == 0 {
                    0u32
                } else {
                    let num = rem_scaled * 1_000_000_000u128 + (1u128 << (rshift - 1));
                    (num >> rshift) as u32
                };
                let mut total_secs = secs as u64;
                if rem_ns >= 1_000_000_000 {
                    rem_ns -= 1_000_000_000;
                    if let Some(s) = total_secs.checked_add(1) {
                        total_secs = s;
                    } else {
                        return Some((u64::MAX, 999_999_999));
                    }
                }
                Some((total_secs, rem_ns))
            } else {
                let rshift = 63u32.saturating_add((-exp2) as u32);
                if rshift >= 128 {
                    return Some((0, 1));
                }
                let scaled_ns = prod * 1_000_000_000u128;
                let whole_ns = scaled_ns >> rshift;
                let frac = scaled_ns & ((1u128 << rshift) - 1);
                let mut total_ns = if whole_ns == 0 && frac > 0 {
                    1u128
                } else if frac >= (1u128 << (rshift - 1)) {
                    whole_ns + 1
                } else {
                    whole_ns
                };
                let secs = total_ns / 1_000_000_000;
                total_ns %= 1_000_000_000;
                if secs >= u128::from(u64::MAX) {
                    Some((u64::MAX, 999_999_999))
                } else {
                    Some((secs as u64, total_ns as u32))
                }
            }
        }
    }
}

/// Parse a non-negative `sleep` interval with optional `[smhd]` suffix into `(secs, nsecs)`.
/// Mirrors GNU `cl_strtod` (trying locale radix first, falling back to `'.'`) + `apply_suffix`.
pub fn parse_sleep_duration_locale(arg: &[u8], dec_pt: u8) -> Option<(u64, u32)> {
    try_parse_sleep_with_sep(arg, dec_pt)
        .or_else(|| if dec_pt != b'.' { try_parse_sleep_with_sep(arg, b'.') } else { None })
}

pub fn parse_sleep_duration(arg: &[u8]) -> Option<(u64, u32)> {
    parse_sleep_duration_locale(arg, b'.')
}

pub fn add_sleep_durations(a: (u64, u32), b: (u64, u32)) -> (u64, u32) {
    let ns_sum = a.1 + b.1;
    let carry = (ns_sum / 1_000_000_000) as u64;
    let rem_ns = ns_sum % 1_000_000_000;
    match a.0.checked_add(b.0).and_then(|s| s.checked_add(carry)) {
        Some(secs) => (secs, rem_ns),
        None => (u64::MAX, 999_999_999),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sleep_intervals() {
        assert_eq!(parse_sleep_duration(b"0"), Some((0, 0)));
        assert_eq!(parse_sleep_duration(b"0s"), Some((0, 0)));
        assert_eq!(parse_sleep_duration(b"0.001"), Some((0, 1_000_000)));
        assert_eq!(parse_sleep_duration(b"2m"), Some((120, 0)));
        assert_eq!(parse_sleep_duration(b"1.5h"), Some((5400, 0)));
        assert_eq!(parse_sleep_duration(b"1e-3"), Some((0, 1_000_000)));
        assert_eq!(parse_sleep_duration(b"-1"), None);
        assert_eq!(parse_sleep_duration(b"bad"), None);
        assert_eq!(parse_sleep_duration(b"1x"), None);
        assert_eq!(parse_sleep_duration(b" -1e-10000"), None);
        assert_eq!(parse_sleep_duration(b"1e-10000"), Some((0, 1)));
        assert_eq!(parse_sleep_duration(b"-0"), Some((0, 0)));
    }
}
