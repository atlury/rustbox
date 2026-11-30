// SPDX-License-Identifier: GPL-3.0-or-later

pub fn suffix_multiplier(suffix: Option<u8>) -> Option<u64> {
    match suffix {
        None | Some(b's') => Some(1),
        Some(b'm') => Some(60),
        Some(b'h') => Some(3600),
        Some(b'd') => Some(86400),
        Some(_) => None,
    }
}

fn eq_ascii_ignore_case(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i].to_ascii_lowercase() != b[i].to_ascii_lowercase() {
            return false;
        }
        i += 1;
    }
    true
}

/// Parse a non-negative `sleep` interval with optional `[smhd]` suffix into `(secs, nsecs)`.
/// Mirrors `cl_strtod` + `dtimespec_bound` + `apply_suffix` for decimal, exponent, and `inf`.
pub fn parse_sleep_duration(arg: &[u8]) -> Option<(u64, u32)> {
    let mut start = 0;
    while start < arg.len() && arg[start].is_ascii_whitespace() {
        start += 1;
    }
    if start >= arg.len() {
        return None;
    }
    let mut rest = &arg[start..];

    // Check optional single suffix at the very end if the last byte is alphabetic.
    let mut suffix: Option<u8> = None;
    if let Some(&last) = rest.last() {
        if last.is_ascii_alphabetic() {
            // Careful: "inf" or "infinity" must not have its 'f'/'y' stripped as a suffix
            // unless it's e.g. "infs"/"infd"/"infm"/"infh" or "infinitys".
            let without_last = &rest[..rest.len() - 1];
            let is_inf_word = eq_ascii_ignore_case(rest, b"inf")
                || eq_ascii_ignore_case(rest, b"infinity")
                || (rest.len() > 1
                    && (rest[0] == b'+')
                    && (eq_ascii_ignore_case(&rest[1..], b"inf")
                        || eq_ascii_ignore_case(&rest[1..], b"infinity")));
            if !is_inf_word {
                if suffix_multiplier(Some(last)).is_some() && !without_last.is_empty() {
                    suffix = Some(last);
                    rest = without_last;
                } else {
                    return None;
                }
            }
        }
    }

    let mult = suffix_multiplier(suffix)?;
    if rest.is_empty() {
        return None;
    }
    let mut is_neg = false;
    if rest[0] == b'+' {
        rest = &rest[1..];
        if rest.is_empty() {
            return None;
        }
    } else if rest[0] == b'-' {
        is_neg = true;
        rest = &rest[1..];
        if rest.is_empty() {
            return None;
        }
    }

    if eq_ascii_ignore_case(rest, b"inf") || eq_ascii_ignore_case(rest, b"infinity") {
        return if is_neg { None } else { Some((u64::MAX, 999_999_999)) };
    }

    // Parse [digits][.digits][e[+-]digits]
    let mut i = 0;
    let mut int_digits = 0usize;
    let mut frac_digits = 0usize;
    let mut mant_digits: [u8; 32] = [0; 32];
    let mut mant_len = 0usize;
    let mut decimal_shift: i32 = 0;

    while i < rest.len() && rest[i].is_ascii_digit() {
        let d = rest[i] - b'0';
        int_digits += 1;
        if mant_len > 0 || d != 0 {
            if mant_len < mant_digits.len() {
                mant_digits[mant_len] = d;
                mant_len += 1;
            }
            decimal_shift = decimal_shift.saturating_add(1);
        }
        i += 1;
    }
    if i < rest.len() && rest[i] == b'.' {
        i += 1;
        while i < rest.len() && rest[i].is_ascii_digit() {
            let d = rest[i] - b'0';
            frac_digits += 1;
            if mant_len > 0 || d != 0 {
                if mant_len < mant_digits.len() {
                    mant_digits[mant_len] = d;
                    mant_len += 1;
                }
            } else {
                decimal_shift = decimal_shift.saturating_sub(1);
            }
            i += 1;
        }
    }
    if int_digits == 0 && frac_digits == 0 {
        return None;
    }

    let mut exp: i32 = 0;
    if i < rest.len() && (rest[i] == b'e' || rest[i] == b'E') {
        i += 1;
        let mut exp_neg = false;
        if i < rest.len() && (rest[i] == b'+' || rest[i] == b'-') {
            exp_neg = rest[i] == b'-';
            i += 1;
        }
        let mut exp_digits = 0usize;
        while i < rest.len() && rest[i].is_ascii_digit() {
            exp = exp.saturating_mul(10).saturating_add((rest[i] - b'0') as i32);
            exp_digits += 1;
            i += 1;
        }
        if exp_digits == 0 {
            return None;
        }
        if exp_neg {
            exp = -exp;
        }
    }

    if i != rest.len() {
        return None;
    }

    if mant_len == 0 {
        return Some((0, 0));
    }
    if is_neg {
        return None;
    }

    // Value = 0.(mant_digits[0..mant_len]) * 10^(decimal_shift + exp) seconds.
    // Convert to nanoseconds = Value * mult * 10^9, rounding strictly positive sub-ns to 1 ns.
    let total_exp = decimal_shift.saturating_add(exp).saturating_add(9);
    if total_exp <= 0 {
        return Some((0, 1));
    }
    let scale_pow = total_exp as usize;
    if scale_pow > 30 {
        return Some((u64::MAX, 999_999_999));
    }

    let mut ns: u128 = 0;
    let mut k = 0;
    while k < scale_pow {
        let digit = if k < mant_len { mant_digits[k] as u128 } else { 0 };
        ns = ns.saturating_mul(10).saturating_add(digit);
        k += 1;
    }
    // Round up or down? Wait: xnanosleep rounds sub-ns up/nearest or truncates.
    // For standard ms/us/s intervals it's exact.
    ns = ns.saturating_mul(mult as u128);
    let secs_128 = ns / 1_000_000_000;
    let rem_ns = (ns % 1_000_000_000) as u32;
    if secs_128 >= u64::MAX as u128 {
        Some((u64::MAX, 999_999_999))
    } else {
        Some((secs_128 as u64, rem_ns))
    }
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
    }
}
