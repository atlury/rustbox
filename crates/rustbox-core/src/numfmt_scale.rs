// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use crate::locale::{LocaleKind, detect_locale};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScaleKind {
    None,
    Auto,
    Si,
    Iec,
    IecI,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoundMethod {
    Up,
    Down,
    FromZero,
    TowardsZero,
    Nearest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidMode {
    Abort,
    Fail,
    Warn,
    Ignore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NumericLocale {
    pub kind: LocaleKind,
    pub decimal_point: &'static [u8],
    pub thousands_sep: &'static [u8],
    pub grouping: bool,
}

fn contains_ci(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    hay.windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

impl NumericLocale {
    pub fn from_env_vars(
        lc_all: Option<&[u8]>,
        lc_numeric: Option<&[u8]>,
        lang: Option<&[u8]>,
        ctype_locale: LocaleKind,
    ) -> Self {
        let eff = lc_all
            .filter(|v| !v.is_empty())
            .or_else(|| lc_numeric.filter(|v| !v.is_empty()))
            .or_else(|| lang.filter(|v| !v.is_empty()));
        let num_kind = detect_locale(lc_all, lc_numeric, lang);
        let Some(name) = eff else {
            return Self::from_kind(ctype_locale, false);
        };
        if name == b"C" || name == b"POSIX" {
            return Self::from_kind(LocaleKind::Posix, false);
        }
        if contains_ci(name, b"tr_tr") {
            return Self {
                kind: num_kind,
                decimal_point: b",",
                thousands_sep: b".",
                grouping: true,
            };
        }
        Self::from_kind(num_kind, false)
    }

    fn from_kind(kind: LocaleKind, tr_tr: bool) -> Self {
        if tr_tr {
            return Self {
                kind,
                decimal_point: b",",
                thousands_sep: b".",
                grouping: true,
            };
        }
        match kind {
            LocaleKind::Posix => Self {
                kind,
                decimal_point: b".",
                thousands_sep: b"",
                grouping: false,
            },
            LocaleKind::Utf8 | LocaleKind::EucJp | LocaleKind::Gb18030 => Self {
                kind,
                decimal_point: b".",
                thousands_sep: b",",
                grouping: true,
            },
            LocaleKind::Iso88591 => Self {
                kind,
                decimal_point: b",",
                thousands_sep: b"\xa0",
                grouping: true,
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedFormat {
    pub prefix: Vec<u8>,
    pub suffix: Vec<u8>,
    pub grouping: bool,
    pub zero_pad: bool,
    pub left_align: bool,
    pub width: usize,
    pub precision: Option<usize>,
}

pub fn parse_numfmt_format(raw: &[u8]) -> Result<ParsedFormat, Vec<u8>> {
    let mut prefix = Vec::new();
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'%' {
            if i + 1 < raw.len() && raw[i + 1] == b'%' {
                prefix.push(b'%');
                i += 2;
                continue;
            }
            break;
        }
        prefix.push(raw[i]);
        i += 1;
    }
    if i >= raw.len() {
        return Err(b"format has no % directive".to_vec());
    }
    i += 1; // skip '%'

    let mut grouping = false;
    let mut zero_pad = false;
    let mut left_align = false;
    let mut pad_char_seen = false;
    while i < raw.len() {
        match raw[i] {
            b'\'' => grouping = true,
            b'0' => zero_pad = true,
            b'-' => left_align = true,
            b' ' => {
                if !pad_char_seen && prefix.is_empty() {
                    pad_char_seen = true;
                }
            }
            b'+' => {}
            _ => break,
        }
        i += 1;
    }

    let mut width = 0usize;
    while i < raw.len() && raw[i].is_ascii_digit() {
        width = width.saturating_mul(10).saturating_add(usize::from(raw[i] - b'0'));
        i += 1;
    }
    let mut precision: Option<usize> = None;
    if i < raw.len() && raw[i] == b'.' {
        i += 1;
        let mut p = 0usize;
        while i < raw.len() && raw[i].is_ascii_digit() {
            p = p.saturating_mul(10).saturating_add(usize::from(raw[i] - b'0'));
            i += 1;
        }
        precision = Some(p);
    }
    if i >= raw.len() || raw[i] != b'f' {
        return Err(b"invalid format specification".to_vec());
    }
    i += 1;

    let mut suffix = Vec::new();
    while i < raw.len() {
        if raw[i] == b'%' {
            if i + 1 < raw.len() && raw[i + 1] == b'%' {
                suffix.push(b'%');
                i += 2;
                continue;
            }
            return Err(b"format has too many % directives".to_vec());
        }
        suffix.push(raw[i]);
        i += 1;
    }

    Ok(ParsedFormat {
        prefix,
        suffix,
        grouping,
        zero_pad: zero_pad && !left_align,
        left_align,
        width,
        precision,
    })
}

pub fn parse_unit_size(raw: &[u8]) -> Option<u128> {
    if raw.is_empty() {
        return None;
    }
    let split = raw
        .iter()
        .position(|&b| !b.is_ascii_digit())
        .unwrap_or(raw.len());
    let num_part = &raw[..split];
    let suf_part = &raw[split..];
    let n: u128 = if num_part.is_empty() {
        1
    } else {
        let mut acc = 0u128;
        for &b in num_part {
            acc = acc.checked_mul(10)?.checked_add(u128::from(b - b'0'))?;
        }
        acc
    };
    if n == 0 {
        return None;
    }
    let mult = if suf_part.is_empty() {
        1u128
    } else {
        let (power, is_si) = match suf_part[0] {
            b'k' => (1u32, suf_part.len() == 1 || suf_part == b"kB"),
            b'K' => (1u32, suf_part == b"KB"),
            b'M' => (2u32, suf_part == b"MB"),
            b'G' => (3u32, suf_part == b"GB"),
            b'T' => (4u32, suf_part == b"TB"),
            b'P' => (5u32, suf_part == b"PB"),
            b'E' => (6u32, suf_part == b"EB"),
            b'Z' => (7u32, suf_part == b"ZB"),
            b'Y' => (8u32, suf_part == b"YB"),
            _ => return None,
        };
        if !(suf_part.len() == 1 || suf_part == b"Ki" && suf_part.len() == 2 || suf_part.ends_with(b"i") || suf_part.ends_with(b"B")) {
            return None;
        }
        if suf_part.len() == 2 && suf_part[1] != b'i' && suf_part[1] != b'B' {
            return None;
        }
        if suf_part.len() > 2 {
            return None;
        }
        let base: u128 = if is_si { 1000 } else { 1024 };
        base.checked_pow(power)?
    };
    n.checked_mul(mult)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NumParseError {
    InvalidNumber,
    InvalidSuffix,
    MissingISuffix,
    ValidButForbiddenSuffix,
    Overflow,
}

fn suffix_power(ch: u8) -> Option<u32> {
    match ch {
        b'k' | b'K' => Some(1),
        b'M' => Some(2),
        b'G' => Some(3),
        b'T' => Some(4),
        b'P' => Some(5),
        b'E' => Some(6),
        b'Z' => Some(7),
        b'Y' => Some(8),
        b'R' => Some(9),
        b'Q' => Some(10),
        _ => None,
    }
}

fn pow10(exp: usize) -> Option<u128> {
    10u128.checked_pow(exp as u32)
}

fn pow_base(base: u128, power: u32) -> Option<u128> {
    base.checked_pow(power)
}

#[derive(Clone, Copy, Debug)]
struct ParsedValue {
    negative: bool,
    /// Exact value = num / 10^dec_places (when in_power == 0, unit_mult == 1).
    int_mag: u128,
    frac_mag: u128,
    frac_digits: usize,
    scale_mult: u128,
}

fn parse_uint_with_locale(
    s: &[u8],
    loc: &NumericLocale,
) -> Result<(u128, usize, bool), NumParseError> {
    let mut i = 0usize;
    let mut val = 0u128;
    let mut found = false;
    while i < s.len() && s[i].is_ascii_digit() {
        found = true;
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add(u128::from(s[i] - b'0')))
            .ok_or(NumParseError::Overflow)?;
        i += 1;
        if !loc.thousands_sep.is_empty()
            && s[i..].starts_with(loc.thousands_sep)
            && s.get(i + loc.thousands_sep.len())
                .is_some_and(|b| b.is_ascii_digit())
        {
            i += loc.thousands_sep.len();
        }
    }
    Ok((val, i, found))
}

fn parse_human_number(
    raw: &[u8],
    from_scale: ScaleKind,
    from_unit: u128,
    unit_sep: Option<&[u8]>,
    loc: &NumericLocale,
) -> Result<ParsedValue, NumParseError> {
    if raw.is_empty() {
        return Err(NumParseError::InvalidNumber);
    }
    let (negative, rest) = if raw[0] == b'-' {
        (true, &raw[1..])
    } else {
        (false, raw)
    };

    let (int_val, int_end, found_int) = parse_uint_with_locale(rest, loc)?;
    let mut pos = int_end;
    let mut frac_val = 0u128;
    let mut frac_digits = 0usize;
    if rest[pos..].starts_with(loc.decimal_point) {
        pos += loc.decimal_point.len();
        while pos < rest.len() && rest[pos].is_ascii_digit() {
            if frac_digits < 18 {
                frac_val = frac_val * 10 + u128::from(rest[pos] - b'0');
                frac_digits += 1;
            }
            pos += 1;
        }
        if !found_int && frac_digits == 0 {
            return Err(NumParseError::InvalidNumber);
        }
    } else if !found_int {
        return Err(NumParseError::InvalidNumber);
    }

    let mut suf = &rest[pos..];
    if let Some(sep) = unit_sep {
        if !sep.is_empty() && suf.starts_with(sep) && suf.len() > sep.len() {
            suf = &suf[sep.len()..];
        } else if !suf.is_empty() && !sep.is_empty() {
            // Optional separator: allow missing separator before valid suffix too.
        }
    }

    let scale_mult = if suf.is_empty() {
        1u128
    } else {
        if from_scale == ScaleKind::None {
            return Err(NumParseError::InvalidSuffix);
        }
        let Some(power) = suffix_power(suf[0]) else {
            return Err(NumParseError::InvalidSuffix);
        };
        let rest_suf = &suf[1..];
        match from_scale {
            ScaleKind::Si => {
                if !rest_suf.is_empty() {
                    return Err(NumParseError::InvalidSuffix);
                }
                if suf[0] == b'k' && rest_suf.is_empty() {
                    // Valid in SI
                }
                pow_base(1000, power).ok_or(NumParseError::Overflow)?
            }
            ScaleKind::Iec => {
                if !rest_suf.is_empty() {
                    return Err(NumParseError::InvalidSuffix);
                }
                pow_base(1024, power).ok_or(NumParseError::Overflow)?
            }
            ScaleKind::IecI => {
                if rest_suf.is_empty() {
                    return Err(NumParseError::MissingISuffix);
                }
                if rest_suf != b"i" {
                    return Err(NumParseError::InvalidSuffix);
                }
                pow_base(1024, power).ok_or(NumParseError::Overflow)?
            }
            ScaleKind::Auto => {
                if rest_suf.is_empty() {
                    pow_base(1000, power).ok_or(NumParseError::Overflow)?
                } else if rest_suf == b"i" {
                    pow_base(1024, power).ok_or(NumParseError::Overflow)?
                } else {
                    return Err(NumParseError::InvalidSuffix);
                }
            }
            ScaleKind::None => unreachable!(),
        }
    };

    let scale_total = scale_mult.checked_mul(from_unit).ok_or(NumParseError::Overflow)?;
    Ok(ParsedValue {
        negative,
        int_mag: int_val,
        frac_mag: frac_val,
        frac_digits,
        scale_mult: scale_total,
    })
}

fn round_div_u128(num: u128, den: u128, negative: bool, method: RoundMethod) -> u128 {
    let q = num / den;
    let r = num % den;
    if r == 0 {
        return q;
    }
    let inc = match method {
        RoundMethod::Up => !negative,
        RoundMethod::Down => negative,
        RoundMethod::FromZero => true,
        RoundMethod::TowardsZero => false,
        RoundMethod::Nearest => r.saturating_mul(2) >= den,
    };
    if inc { q + 1 } else { q }
}

fn power_suffix_char(power: u32, scale: ScaleKind) -> Option<&'static [u8]> {
    let sym: &[u8] = match power {
        0 => return None,
        1 => {
            if scale == ScaleKind::Si {
                b"k"
            } else {
                b"K"
            }
        }
        2 => b"M",
        3 => b"G",
        4 => b"T",
        5 => b"P",
        6 => b"E",
        7 => b"Z",
        8 => b"Y",
        9 => b"R",
        10 => b"Q",
        _ => return None,
    };
    Some(sym)
}

fn append_grouped_digits(out: &mut Vec<u8>, digits: &[u8], loc: &NumericLocale) {
    if !loc.grouping || loc.thousands_sep.is_empty() || digits.len() <= 3 {
        out.extend_from_slice(digits);
        return;
    }
    let first = digits.len() % 3;
    let mut idx = if first == 0 { 3 } else { first };
    out.extend_from_slice(&digits[..idx]);
    while idx < digits.len() {
        out.extend_from_slice(loc.thousands_sep);
        out.extend_from_slice(&digits[idx..idx + 3]);
        idx += 3;
    }
}

fn format_scaled_decimal(
    int_part: u128,
    frac_part: u128,
    prec: usize,
    negative: bool,
    use_grouping: bool,
    zero_pad_width: usize,
    loc: &NumericLocale,
) -> Vec<u8> {
    let int_digits = format!("{int_part}").into_bytes();
    let mut grouped_int = Vec::new();
    if use_grouping {
        append_grouped_digits(&mut grouped_int, &int_digits, loc);
    } else {
        grouped_int.extend_from_slice(&int_digits);
    }

    let mut body = Vec::new();
    if negative && (int_part != 0 || frac_part != 0) {
        body.push(b'-');
    }
    let mut frac_buf = Vec::new();
    if prec > 0 {
        frac_buf.extend_from_slice(loc.decimal_point);
        let fstr = format!("{frac_part:0prec$}", prec = prec);
        frac_buf.extend_from_slice(fstr.as_bytes());
    }
    let total_raw = body.len() + grouped_int.len() + frac_buf.len();
    if zero_pad_width > total_raw {
        body.resize(body.len() + (zero_pad_width - total_raw), b'0');
    }
    body.extend_from_slice(&grouped_int);
    body.extend_from_slice(&frac_buf);
    body
}

#[derive(Clone)]
pub struct NumfmtConfig {
    pub from_scale: ScaleKind,
    pub from_unit: u128,
    pub to_scale: ScaleKind,
    pub to_unit: u128,
    pub round: RoundMethod,
    pub suffix: Option<Vec<u8>>,
    pub unit_sep: Option<Vec<u8>>,
    pub grouping: bool,
    pub padding: isize,
    pub format: Option<ParsedFormat>,
    pub invalid: InvalidMode,
    pub locale: NumericLocale,
}

pub fn format_one_number(raw: &[u8], cfg: &NumfmtConfig) -> Result<Vec<u8>, NumParseError> {
    let mut token = raw;
    if let Some(suf) = &cfg.suffix {
        if let Some(stripped) = token.strip_suffix(suf.as_slice()) {
            if !stripped.is_empty() {
                token = stripped;
            }
        }
    }

    let pv = parse_human_number(
        token,
        cfg.from_scale,
        cfg.from_unit,
        cfg.unit_sep.as_deref(),
        &cfg.locale,
    )?;

    let user_prec = cfg.format.as_ref().and_then(|f| f.precision);
    let zero_pad_width = cfg
        .format
        .as_ref()
        .filter(|f| f.zero_pad)
        .map(|f| f.width)
        .unwrap_or(0);
    let use_grouping = cfg.grouping || cfg.format.as_ref().is_some_and(|f| f.grouping);

    // Exact numerator / denominator before to_unit/to_scale:
    // value = (int_mag * 10^frac_digits + frac_mag) * scale_mult / (10^frac_digits * to_unit)
    let fpow = pow10(pv.frac_digits).ok_or(NumParseError::Overflow)?;
    let num0 = pv
        .int_mag
        .checked_mul(fpow)
        .and_then(|v| v.checked_add(pv.frac_mag))
        .and_then(|v| v.checked_mul(pv.scale_mult))
        .ok_or(NumParseError::Overflow)?;
    let den0 = fpow.checked_mul(cfg.to_unit).ok_or(NumParseError::Overflow)?;

    let mut formatted_num: Vec<u8> = if cfg.to_scale == ScaleKind::None {
        let prec = user_prec.unwrap_or(pv.frac_digits);
        let mul10 = pow10(prec).ok_or(NumParseError::Overflow)?;
        let scaled = num0.checked_mul(mul10).ok_or(NumParseError::Overflow)?;
        let rounded = round_div_u128(scaled, den0, pv.negative, cfg.round);
        let int_part = rounded / mul10;
        let frac_part = rounded % mul10;
        let zero_pad_for_num = zero_pad_width.saturating_sub(
            cfg.suffix.as_ref().map_or(0, |s| s.len()),
        );
        let mut out = format_scaled_decimal(
            int_part,
            frac_part,
            prec,
            pv.negative,
            use_grouping,
            zero_pad_for_num,
            &cfg.locale,
        );
        if let Some(suf) = &cfg.suffix {
            out.extend_from_slice(suf);
        }
        out
    } else {
        let scale_base: u128 = match cfg.to_scale {
            ScaleKind::Si => 1000,
            ScaleKind::Iec | ScaleKind::IecI => 1024,
            ScaleKind::Auto | ScaleKind::None => unreachable!(),
        };
        let mut power = 0u32;
        let mut cur_den = den0;
        while num0 / cur_den >= scale_base && power < 10 {
            if let Some(next_den) = cur_den.checked_mul(scale_base) {
                cur_den = next_den;
                power += 1;
            } else {
                break;
            }
        }
        let int_tentative = num0 / cur_den;
        let power_adjust = if let Some(up) = user_prec {
            (power as usize * 3).min(up)
        } else if int_tentative < 10 {
            1
        } else {
            0
        };
        let adj_mul = pow10(power_adjust).ok_or(NumParseError::Overflow)?;
        let scaled = num0.checked_mul(adj_mul).ok_or(NumParseError::Overflow)?;
        let mut rounded = round_div_u128(scaled, cur_den, pv.negative, cfg.round);
        if rounded / adj_mul >= scale_base && power < 10 {
            if let Some(next_den) = cur_den.checked_mul(scale_base) {
                cur_den = next_den;
                power += 1;
                let int_tent2 = num0 / cur_den;
                let pa2 = if let Some(up) = user_prec {
                    (power as usize * 3).min(up)
                } else if int_tent2 < 10 {
                    1
                } else {
                    0
                };
                let adj2 = pow10(pa2).ok_or(NumParseError::Overflow)?;
                rounded = round_div_u128(num0.checked_mul(adj2).ok_or(NumParseError::Overflow)?, cur_den, pv.negative, cfg.round);
                let int_part = rounded / adj2;
                let frac_part = rounded % adj2;
                let show_dec = (rounded != 0) && (int_part < 10) && (power > 0);
                let display_prec = user_prec.unwrap_or(usize::from(show_dec));
                let mut out = format_scaled_decimal(
                    int_part,
                    frac_part * pow10(display_prec.saturating_sub(pa2)).unwrap_or(1),
                    display_prec,
                    pv.negative,
                    use_grouping,
                    0,
                    &cfg.locale,
                );
                if power > 0 {
                    if let Some(sep) = &cfg.unit_sep {
                        out.extend_from_slice(sep);
                    }
                    if let Some(ch) = power_suffix_char(power, cfg.to_scale) {
                        out.extend_from_slice(ch);
                    }
                    if cfg.to_scale == ScaleKind::IecI {
                        out.push(b'i');
                    }
                }
                if let Some(suf) = &cfg.suffix {
                    out.extend_from_slice(suf);
                }
                return apply_format_and_padding(out, cfg);
            }
        }
        let int_part = rounded / adj_mul;
        let frac_part = rounded % adj_mul;
        let show_dec = (rounded != 0) && (int_part < 10) && (power > 0);
        let display_prec = user_prec.unwrap_or(usize::from(show_dec));
        let final_frac = if display_prec > power_adjust {
            frac_part * pow10(display_prec - power_adjust).unwrap_or(1)
        } else {
            frac_part / pow10(power_adjust - display_prec).unwrap_or(1)
        };
        let mut out = format_scaled_decimal(
            int_part,
            final_frac,
            display_prec,
            pv.negative,
            use_grouping,
            0,
            &cfg.locale,
        );
        if power > 0 {
            if let Some(sep) = &cfg.unit_sep {
                out.extend_from_slice(sep);
            }
            if let Some(ch) = power_suffix_char(power, cfg.to_scale) {
                out.extend_from_slice(ch);
            }
            if cfg.to_scale == ScaleKind::IecI {
                out.push(b'i');
            }
        }
        if let Some(suf) = &cfg.suffix {
            out.extend_from_slice(suf);
        }
        out
    };

    if cfg.format.is_some() {
        formatted_num = apply_format_and_padding(formatted_num, cfg)?;
        return Ok(formatted_num);
    }
    if cfg.padding != 0 {
        let abs_pad = cfg.padding.unsigned_abs();
        if formatted_num.len() < abs_pad {
            let spaces = abs_pad - formatted_num.len();
            if cfg.padding > 0 {
                let mut padded = vec![b' '; spaces];
                padded.extend_from_slice(&formatted_num);
                return Ok(padded);
            } else {
                formatted_num.resize(abs_pad, b' ');
            }
        }
    }
    Ok(formatted_num)
}

fn apply_format_and_padding(inner: Vec<u8>, cfg: &NumfmtConfig) -> Result<Vec<u8>, NumParseError> {
    let Some(fmt) = &cfg.format else {
        return Ok(inner);
    };
    let mut res = fmt.prefix.clone();
    if !fmt.zero_pad && fmt.width > inner.len() {
        let spaces = fmt.width - inner.len();
        if fmt.left_align {
            res.extend_from_slice(&inner);
            res.resize(res.len() + spaces, b' ');
        } else {
            res.resize(res.len() + spaces, b' ');
            res.extend_from_slice(&inner);
        }
    } else {
        res.extend_from_slice(&inner);
    }
    res.extend_from_slice(&fmt.suffix);
    if cfg.padding != 0 {
        let abs_pad = cfg.padding.unsigned_abs();
        if res.len() < abs_pad {
            let spaces = abs_pad - res.len();
            if cfg.padding > 0 {
                let mut padded = vec![b' '; spaces];
                padded.extend_from_slice(&res);
                return Ok(padded);
            } else {
                res.resize(abs_pad, b' ');
            }
        }
    }
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scales_and_rounds_gnu_cases() {
        let cfg = NumfmtConfig {
            from_scale: ScaleKind::None,
            from_unit: 1,
            to_scale: ScaleKind::Si,
            to_unit: 1,
            round: RoundMethod::Nearest,
            suffix: None,
            unit_sep: None,
            grouping: false,
            padding: 0,
            format: None,
            invalid: InvalidMode::Abort,
            locale: NumericLocale::from_env_vars(Some(b"C"), None, None, LocaleKind::Posix),
        };
        assert_eq!(format_one_number(b"1499", &cfg).unwrap(), b"1.5k");
        assert_eq!(format_one_number(b"999500", &cfg).unwrap(), b"1.0M");

        let mut cfg_iec_i = cfg.clone();
        cfg_iec_i.to_scale = ScaleKind::IecI;
        assert_eq!(format_one_number(b"1024", &cfg_iec_i).unwrap(), b"1.0Ki");
        assert_eq!(format_one_number(b"1048576", &cfg_iec_i).unwrap(), b"1.0Mi");

        let mut cfg_fmt = cfg.clone();
        cfg_fmt.to_scale = ScaleKind::None;
        cfg_fmt.format = Some(parse_numfmt_format(b"prefix:%010.2f:suffix").unwrap());
        assert_eq!(
            format_one_number(b"1234.567", &cfg_fmt).unwrap(),
            b"prefix:0001234.57:suffix"
        );
    }
}
