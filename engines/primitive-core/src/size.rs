// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::{format, vec::Vec};

pub fn grouped_decimal(value: u128, separator: &[u8]) -> Vec<u8> {
    let digits = format!("{value}").into_bytes();
    if separator.is_empty() || digits.len() <= 3 {
        return digits;
    }
    let mut out = Vec::new();
    for (i, digit) in digits.iter().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.extend_from_slice(separator);
        }
        out.push(*digit);
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RoundedUnit {
    Keep,
    Promote,
}

/// Format a byte count rounded upward. At a unit boundary ls promotes a rounded
/// result to the next unit, while df and du retain the original unit.
pub fn autoscaled_size(
    value: u128,
    decimal: bool,
    rounding: RoundedUnit,
    separator: &[u8],
) -> Vec<u8> {
    let base: u128 = if decimal { 1000 } else { 1024 };
    if value < base {
        return grouped_decimal(value, separator);
    }
    let suffixes = if decimal {
        b"kMGTPEZYRQ"
    } else {
        b"KMGTPEZYRQ"
    };
    let mut unit = base;
    let mut idx = 0;
    while idx + 1 < suffixes.len() && value / unit >= base {
        unit *= base;
        idx += 1;
    }
    let whole = value.div_ceil(unit);
    if value / unit < 10 {
        let tenth = ((value % unit) * 10).div_ceil(unit);
        let tenths = (value / unit) * 10 + tenth;
        if tenths < 100 {
            return format!(
                "{}.{}{}",
                tenths / 10,
                tenths % 10,
                char::from(suffixes[idx])
            )
            .into_bytes();
        }
    }
    if rounding == RoundedUnit::Promote && whole == base && idx + 1 < suffixes.len() {
        return format!("1.0{}", char::from(suffixes[idx + 1])).into_bytes();
    }
    let mut out = grouped_decimal(whole, separator);
    out.push(suffixes[idx]);
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SizeError {
    Invalid,
    Overflow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TruncateRelMode {
    Abs,
    Rel,
    Min,
    Max,
    RoundDown,
    RoundUp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TruncateParseError {
    MultipleRelativeModifiers,
    InvalidNumber,
    Overflow,
    DivisionByZero,
}

fn mul_base(suffix: u8, si: bool) -> Option<(u128, u32)> {
    let base: u128 = if si { 1000 } else { 1024 };
    let exp: u32 = match suffix {
        b'K' | b'k' => 1,
        b'M' | b'm' => 2,
        b'G' | b'g' => 3,
        b'T' | b't' => 4,
        b'P' | b'p' => 5,
        b'E' | b'e' => 6,
        b'Z' | b'z' => 7,
        b'Y' | b'y' => 8,
        b'R' | b'r' => 9,
        b'Q' | b'q' => 10,
        _ => return None,
    };
    Some((base, exp))
}

/// Parse an unsigned 128-bit integer with GNU base-10 integer + unit suffix rules (`EGkKMPQRTYZ`, `0` suffix rule).
pub fn parse_unsigned_with_suffix(
    bytes: &[u8],
    valid_suffixes: &[u8],
    radix_zero_suffix: bool,
) -> Result<u128, SizeError> {
    parse_unsigned_with_suffix_gnu(bytes, valid_suffixes, radix_zero_suffix, false)
}

/// Like `parse_unsigned_with_suffix`, optionally accepting GNU `xstrtol` bare-suffix shorthand (`K` -> `1K`).
pub fn parse_unsigned_with_suffix_gnu(
    bytes: &[u8],
    valid_suffixes: &[u8],
    radix_zero_suffix: bool,
    allow_implicit_one: bool,
) -> Result<u128, SizeError> {
    parse_unsigned_with_radix_and_suffix(
        bytes,
        10,
        valid_suffixes,
        radix_zero_suffix,
        allow_implicit_one,
    )
}

/// Like `parse_unsigned_with_suffix_gnu`, with configurable numeric `base` (`0` = C auto-detect decimal/octal/hex).
pub fn parse_unsigned_with_radix_and_suffix(
    bytes: &[u8],
    radix: u32,
    valid_suffixes: &[u8],
    radix_zero_suffix: bool,
    allow_implicit_one: bool,
) -> Result<u128, SizeError> {
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let rest = &bytes[i..];
    if rest.is_empty() || rest[0] == b'-' {
        return Err(SizeError::Invalid);
    }
    let rest = rest.strip_prefix(b"+").unwrap_or(rest);
    if rest.is_empty() {
        return Err(SizeError::Invalid);
    }

    let (base, digits_slice): (u128, &[u8]) = if radix == 0 {
        if (rest.starts_with(b"0x") || rest.starts_with(b"0X"))
            && rest.get(2).is_some_and(|b| b.is_ascii_hexdigit())
        {
            (16, &rest[2..])
        } else if rest.starts_with(b"0") {
            (8, rest)
        } else {
            (10, rest)
        }
    } else {
        (u128::from(radix), rest)
    };

    let digit_val = |b: u8, b_base: u128| -> Option<u128> {
        let v = match b {
            b'0'..=b'9' => u128::from(b - b'0'),
            b'a'..=b'f' if b_base == 16 => u128::from(b - b'a' + 10),
            b'A'..=b'F' if b_base == 16 => u128::from(b - b'A' + 10),
            _ => return None,
        };
        if v < b_base { Some(v) } else { None }
    };

    let mut idx = 0usize;
    let mut overflow = false;
    let mut val: u128 = 0;
    if digit_val(digits_slice[0], base).is_none() {
        if !(allow_implicit_one
            && valid_suffixes.contains(&digits_slice[0])
            && digits_slice[0] != b'0')
        {
            return Err(SizeError::Invalid);
        }
        val = 1;
    }
    while idx < digits_slice.len() {
        let Some(d) = digit_val(digits_slice[idx], base) else {
            break;
        };
        match val.checked_mul(base).and_then(|v| v.checked_add(d)) {
            Some(next) => val = next,
            None => overflow = true,
        }
        idx += 1;
    }

    let tail = &digits_slice[idx..];
    if tail.is_empty() {
        return if overflow {
            Err(SizeError::Overflow)
        } else {
            Ok(val)
        };
    }

    let sfx = tail[0];
    if !valid_suffixes.contains(&sfx) {
        return Err(SizeError::Invalid);
    }

    if radix_zero_suffix {
        if tail.len() == 1 {
            let mult: u128 = match sfx {
                b'b' => 512,
                b'c' => 1,
                b'w' => 2,
                _ => {
                    let (base, exp) = mul_base(sfx, false).ok_or(SizeError::Invalid)?;
                    base.checked_pow(exp).ok_or(SizeError::Overflow)?
                }
            };
            if overflow {
                return Err(SizeError::Overflow);
            }
            return val.checked_mul(mult).ok_or(SizeError::Overflow);
        }
    }

    let (_base, exp) =
        mul_base(sfx, tail.len() == 2 && tail[1] == b'B').ok_or(SizeError::Invalid)?;
    let allowed = if tail.len() == 1 {
        true
    } else if tail.len() == 2 && (tail[1] == b'B' || tail[1] == b'D') {
        true
    } else {
        tail.len() == 3 && tail[1] == b'i' && tail[2] == b'B'
    };
    if !allowed {
        return Err(SizeError::Invalid);
    }
    if overflow {
        return Err(SizeError::Overflow);
    }
    let si = tail.len() == 2;
    let base: u128 = if si { 1000 } else { 1024 };
    let factor = base.checked_pow(exp).ok_or(SizeError::Overflow)?;
    let _ = base;
    val.checked_mul(factor).ok_or(SizeError::Overflow)
}

/// Parse `stdbuf` buffering size (`EGkKMPQRTYZ`, bounded to `usize::MAX`, matching `'0'` and implicit `1` suffix rules).
pub fn parse_stdbuf_size(bytes: &[u8]) -> Result<usize, SizeError> {
    let val = parse_unsigned_with_suffix_gnu(bytes, b"EGkKMPQRTYZ", true, true)?;
    usize::try_from(val).map_err(|_| SizeError::Overflow)
}

/// Parse a `truncate --size` argument (`< > / %` + signed integer + `EgGkKmMPQRtTYZ0`).
pub fn parse_truncate_size(bytes: &[u8]) -> Result<(i64, TruncateRelMode), TruncateParseError> {
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let mut rel_mode = TruncateRelMode::Abs;
    match bytes.get(i).copied() {
        Some(b'<') => {
            rel_mode = TruncateRelMode::Max;
            i += 1;
        }
        Some(b'>') => {
            rel_mode = TruncateRelMode::Min;
            i += 1;
        }
        Some(b'/') => {
            rel_mode = TruncateRelMode::RoundDown;
            i += 1;
        }
        Some(b'%') => {
            rel_mode = TruncateRelMode::RoundUp;
            i += 1;
        }
        _ => {}
    }
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let rest = &bytes[i..];
    if matches!(rest.first(), Some(b'+') | Some(b'-')) {
        if rel_mode != TruncateRelMode::Abs {
            return Err(TruncateParseError::MultipleRelativeModifiers);
        }
        rel_mode = TruncateRelMode::Rel;
    }
    let neg = rest.first() == Some(&b'-');
    let unsigned_part = rest.strip_prefix(b"-").unwrap_or(rest);
    if neg
        && (unsigned_part.is_empty()
            || unsigned_part.starts_with(b"+")
            || unsigned_part.starts_with(b"-"))
    {
        return Err(TruncateParseError::InvalidNumber);
    }
    let mag =
        parse_unsigned_with_suffix(unsigned_part, b"EgGkKmMPQRtTYZ", true).map_err(
            |e| match e {
                SizeError::Invalid => TruncateParseError::InvalidNumber,
                SizeError::Overflow => TruncateParseError::Overflow,
            },
        )?;
    let signed: i64 = if neg {
        if mag == (i64::MAX as u128) + 1 {
            i64::MIN
        } else if mag <= i64::MAX as u128 {
            -(mag as i64)
        } else {
            return Err(TruncateParseError::Overflow);
        }
    } else if mag <= i64::MAX as u128 {
        mag as i64
    } else {
        return Err(TruncateParseError::Overflow);
    };
    if matches!(
        rel_mode,
        TruncateRelMode::RoundUp | TruncateRelMode::RoundDown
    ) && signed == 0
    {
        return Err(TruncateParseError::DivisionByZero);
    }
    Ok((signed, rel_mode))
}

/// Compute the final regular-file size after GNU truncate's unit conversion.
pub fn truncate_length(base: i64, size: i64, mode: TruncateRelMode) -> Option<i64> {
    use TruncateRelMode::*;
    let n = match mode {
        Abs => size,
        Min => base.max(size),
        Max => base.min(size),
        Rel => base.checked_add(size)?,
        RoundDown | RoundUp => {
            if size <= 0 {
                return None;
            }
            let rem = base % size;
            if mode == RoundDown {
                base - rem
            } else if rem == 0 {
                base
            } else {
                base.checked_add(size - rem)?
            }
        }
    };
    Some(n.max(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_alignment_and_overflow() {
        for base in (0..=255).chain([i64::MAX - 1, i64::MAX]) {
            for block in 1..=127 {
                let n = base as u64;
                let b = block as u64;
                assert_eq!(
                    truncate_length(base, block, TruncateRelMode::RoundDown),
                    Some((n / b * b) as i64)
                );
                assert_eq!(
                    truncate_length(base, block, TruncateRelMode::RoundUp),
                    i64::try_from(n.div_ceil(b) * b).ok()
                );
            }
        }
        assert_eq!(truncate_length(i64::MAX, 1, TruncateRelMode::Rel), None);
        assert_eq!(truncate_length(0, i64::MIN, TruncateRelMode::Rel), Some(0));
    }

    #[test]
    fn autoscaling_preserves_unit_boundaries_and_large_counts() {
        use RoundedUnit::{Keep, Promote};
        assert_eq!(autoscaled_size(999, true, Keep, b","), b"999");
        assert_eq!(autoscaled_size(1000, true, Keep, b""), b"1.0k");
        assert_eq!(autoscaled_size(1023, false, Keep, b","), b"1,023");
        assert_eq!(autoscaled_size(1024, false, Keep, b""), b"1.0K");
        assert_eq!(autoscaled_size(9_901, true, Keep, b""), b"10k");
        assert_eq!(autoscaled_size(999_999, true, Keep, b","), b"1,000k");
        assert_eq!(autoscaled_size(999_999, true, Promote, b""), b"1.0M");
        assert_eq!(autoscaled_size(u128::MAX, true, Keep, b""), b"340282367Q");
    }

    #[test]
    fn parses_stdbuf_and_truncate_sizes() {
        assert_eq!(parse_stdbuf_size(b"0"), Ok(0));
        assert_eq!(parse_stdbuf_size(b"K"), Ok(1024));
        assert_eq!(parse_stdbuf_size(b"KB"), Ok(1000));
        assert_eq!(parse_stdbuf_size(b"4K"), Ok(4096));
        assert_eq!(parse_stdbuf_size(b"4k"), Ok(4096));
        assert_eq!(parse_stdbuf_size(b"2KB"), Ok(2000));
        assert_eq!(parse_stdbuf_size(b"2MiB"), Ok(2 * 1024 * 1024));
        assert_eq!(parse_stdbuf_size(b"BAD"), Err(SizeError::Invalid));

        assert_eq!(parse_truncate_size(b"+5"), Ok((5, TruncateRelMode::Rel)));
        assert_eq!(parse_truncate_size(b"-10"), Ok((-10, TruncateRelMode::Rel)));
        assert_eq!(parse_truncate_size(b"4K"), Ok((4096, TruncateRelMode::Abs)));
        assert_eq!(
            parse_truncate_size(b"<3m"),
            Ok((3 * 1024 * 1024, TruncateRelMode::Max))
        );
        assert_eq!(
            parse_truncate_size(b"/0"),
            Err(TruncateParseError::DivisionByZero)
        );
        assert_eq!(
            parse_truncate_size(b">+5"),
            Err(TruncateParseError::MultipleRelativeModifiers)
        );
    }
}
