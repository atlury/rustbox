// SPDX-License-Identifier: GPL-3.0-or-later

use crate::extfloat80::parse_f80;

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
    if arg.is_empty() || arg.trim_ascii_end().len() != arg.len() {
        return None;
    }
    let pf = parse_f80(arg, dec_pt)?;
    let rem = &arg[pf.consumed..];
    let suffix = match rem {
        [] => None,
        [s] => Some(*s),
        _ => return None,
    };
    let mult = suffix_multiplier(suffix)?;
    let v = pf.value.to_f64();
    if v.is_nan() || v < 0.0 {
        return None;
    }
    if v == 0.0 {
        return if v.is_sign_negative() && pf.range_error {
            None
        } else if pf.range_error {
            Some((0, 1))
        } else {
            Some((0, 0))
        };
    }
    if v.is_infinite() {
        return Some((u64::MAX, 999_999_999));
    }
    let total = v * (mult as f64);
    if !total.is_finite() || total >= 18_446_744_073_709_551_616.0 {
        return Some((u64::MAX, 999_999_999));
    }
    let mut secs = total as u64;
    let frac = total - (secs as f64);
    let mut ns = (frac * 1_000_000_000.0 + 0.5) as u64;
    if secs == 0 && ns == 0 && total > 0.0 {
        ns = 1;
    }
    if ns >= 1_000_000_000 {
        ns -= 1_000_000_000;
        let Some(next) = secs.checked_add(1) else {
            return Some((u64::MAX, 999_999_999));
        };
        secs = next;
    }
    Some((secs, ns as u32))
}

pub fn parse_sleep_duration_locale(arg: &[u8], dec_pt: u8) -> Option<(u64, u32)> {
    try_parse_sleep_with_sep(arg, dec_pt)
        .or_else(|| if dec_pt != b'.' { try_parse_sleep_with_sep(arg, b'.') } else { None })
}

pub fn parse_sleep_duration(arg: &[u8]) -> Option<(u64, u32)> {
    parse_sleep_duration_locale(arg, b'.')
}

pub fn add_sleep_durations(a: (u64, u32), b: (u64, u32)) -> (u64, u32) {
    let ns_sum = a.1 + b.1;
    let carry = u64::from(ns_sum / 1_000_000_000);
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
