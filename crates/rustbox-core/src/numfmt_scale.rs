// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::format;
use alloc::vec::Vec;

use crate::locale::{LocaleKind, detect_locale};
use crate::mcel::scan_mcel;
use crate::quote::quote_locale;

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
    pub pad: i64,
    pub precision: Option<usize>,
}

fn fmt_quote_err(msg_pre: &[u8], raw: &[u8], msg_post: &[u8], locale: LocaleKind) -> Vec<u8> {
    let mut out = Vec::from(msg_pre);
    out.extend_from_slice(&quote_locale(raw, locale));
    out.extend_from_slice(msg_post);
    out
}

pub fn parse_numfmt_format(raw: &[u8], locale: LocaleKind) -> Result<ParsedFormat, Vec<u8>> {
    let mut i = 0usize;
    let mut prefix_len = 0usize;
    while !(i < raw.len() && raw[i] == b'%' && raw.get(i + 1) != Some(&b'%')) {
        if i >= raw.len() {
            return Err(fmt_quote_err(b"format ", raw, b" has no % directive", locale));
        }
        i += if raw[i] == b'%' { 2 } else { 1 };
        prefix_len += 1;
    }
    let prefix = raw[..prefix_len].to_vec();
    i += 1; // skip '%'

    let mut grouping = false;
    let mut zero_pad = false;
    loop {
        let skip_start = i;
        while i < raw.len() && raw[i] == b' ' {
            i += 1;
        }
        let skip = i - skip_start;
        if i < raw.len() && raw[i] == b'\'' {
            grouping = true;
            i += 1;
        } else if i < raw.len() && raw[i] == b'0' {
            zero_pad = true;
            i += 1;
        } else if skip == 0 {
            break;
        }
    }

    // strtoimax skips leading C whitespace and only consumes a sign if followed by a digit.
    let pad = {
        let mut p_idx = i;
        while p_idx < raw.len() && raw[p_idx].is_ascii_whitespace() {
            p_idx += 1;
        }
        let neg = if p_idx < raw.len() && (raw[p_idx] == b'-' || raw[p_idx] == b'+') {
            let is_neg = raw[p_idx] == b'-';
            p_idx += 1;
            is_neg
        } else {
            false
        };
        if p_idx < raw.len() && raw[p_idx].is_ascii_digit() {
            let mut acc: u64 = 0;
            let limit = if neg { (i64::MAX as u64) + 1 } else { i64::MAX as u64 };
            let mut ovf = false;
            while p_idx < raw.len() && raw[p_idx].is_ascii_digit() {
                let d = u64::from(raw[p_idx] - b'0');
                match acc.checked_mul(10).and_then(|v| v.checked_add(d)) {
                    Some(v) if v <= limit => acc = v,
                    _ => ovf = true,
                }
                p_idx += 1;
            }
            i = p_idx;
            if ovf {
                if neg { i64::MIN } else { i64::MAX }
            } else if neg {
                if acc > i64::MAX as u64 { i64::MIN } else { -(acc as i64) }
            } else {
                acc as i64
            }
        } else {
            0
        }
    };

    if i >= raw.len() {
        return Err(fmt_quote_err(b"format ", raw, b" ends in %", locale));
    }

    let mut precision: Option<usize> = None;
    if raw[i] == b'.' {
        i += 1;
        if i < raw.len() && matches!(raw[i], b' ' | b'\t' | b'+' | b'-') {
            return Err(fmt_quote_err(b"invalid precision in format ", raw, b"", locale));
        }
        let mut p: u64 = 0;
        let mut ovf = false;
        while i < raw.len() && raw[i].is_ascii_digit() {
            let d = u64::from(raw[i] - b'0');
            match p.checked_mul(10).and_then(|v| v.checked_add(d)) {
                Some(v) if v <= isize::MAX as u64 => p = v,
                _ => ovf = true,
            }
            i += 1;
        }
        if ovf {
            return Err(fmt_quote_err(b"invalid precision in format ", raw, b"", locale));
        }
        precision = Some(p as usize);
    }

    if i >= raw.len() || raw[i] != b'f' {
        return Err(fmt_quote_err(
            b"invalid format ",
            raw,
            b", directive must be %[0]['][-][N][.][N]f",
            locale,
        ));
    }
    i += 1;
    let suffix_pos = i;

    let mut j = suffix_pos;
    while j < raw.len() {
        if raw[j] == b'%' {
            if raw.get(j + 1) != Some(&b'%') {
                return Err(fmt_quote_err(b"format ", raw, b" has too many % directives", locale));
            }
            j += 2;
        } else {
            j += 1;
        }
    }
    let suffix = raw[suffix_pos..].to_vec();

    Ok(ParsedFormat {
        prefix,
        suffix,
        grouping,
        zero_pad,
        pad,
        precision,
    })
}

pub fn parse_unit_size(raw: &[u8]) -> Option<u128> {
    let mut s = raw;
    while let Some(&b) = s.first() {
        if b.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    if s.starts_with(b"+") {
        s = &s[1..];
    }
    if s.is_empty() {
        return None;
    }
    let split = s
        .iter()
        .position(|&b| !b.is_ascii_digit())
        .unwrap_or(s.len());
    let num_part = &s[..split];
    let suf_part = &s[split..];
    let n: u64 = if num_part.is_empty() {
        1
    } else {
        let mut acc = 0u64;
        for &b in num_part {
            acc = acc.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
        }
        acc
    };
    if n == 0 {
        return None;
    }
    let mult: u64 = if suf_part.is_empty() {
        1
    } else {
        if num_part.is_empty() && suf_part == b"i" {
            return None;
        }
        let (base, power) = match suf_part {
            [c] => {
                let p = match c {
                    b'K' => 1u32,
                    b'M' => 2u32,
                    b'G' => 3u32,
                    b'T' => 4u32,
                    b'P' => 5u32,
                    b'E' => 6u32,
                    b'Z' => 7u32,
                    b'Y' => 8u32,
                    b'R' => 9u32,
                    b'Q' => 10u32,
                    _ => return None,
                };
                (1000u64, p)
            }
            [c, b'i'] => {
                let p = match c {
                    b'K' => 1u32,
                    b'M' => 2u32,
                    b'G' => 3u32,
                    b'T' => 4u32,
                    b'P' => 5u32,
                    b'E' => 6u32,
                    b'Z' => 7u32,
                    b'Y' => 8u32,
                    b'R' => 9u32,
                    b'Q' => 10u32,
                    _ => return None,
                };
                (1024u64, p)
            }
            _ => return None,
        };
        base.checked_pow(power)?
    };
    n.checked_mul(mult).map(u128::from)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NumParseError {
    InvalidNumber,
    InvalidSuffix,
    MissingISuffix,
    ValidButForbiddenSuffix,
    TrailingSuffix(usize),
    Overflow,
}

#[inline]
pub fn is_blank_or_nbsp(s: &[u8], locale: LocaleKind) -> Option<usize> {
    if s.is_empty() {
        return None;
    }
    let g = scan_mcel(s, locale);
    if g.is_sep || g.ch == Some('\u{00a0}') || (locale == LocaleKind::Iso88591 && s[0] == 0xa0) {
        Some(g.len)
    } else {
        None
    }
}

pub fn skip_newline_or_blank(s: &[u8], mut pos: usize, locale: LocaleKind) -> usize {
    while pos < s.len() {
        if s[pos] == b'\n' {
            pos += 1;
        } else if let Some(len) = is_blank_or_nbsp(&s[pos..], locale) {
            pos += len.max(1);
        } else {
            break;
        }
    }
    pos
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
    /// Exact value = (int_mag * 10^frac_digits + frac_mag) * scale_mult / 10^frac_digits.
    int_mag: u128,
    frac_mag: u128,
    frac_digits: usize,
    output_prec: usize,
    scale_mult: u128,
}

fn simple_strtod_int(
    s: &[u8],
    loc: &NumericLocale,
    cap_digits: Option<usize>,
) -> Result<(u128, usize, bool, usize), NumParseError> {
    if s.is_empty() {
        return Err(NumParseError::InvalidNumber);
    }
    let mut i = 0usize;
    let negative = if s[0] == b'-' {
        i = 1;
        true
    } else {
        false
    };
    let mut val = 0u128;
    let mut digits = 0usize;
    while i < s.len() && s[i].is_ascii_digit() {
        let d = u128::from(s[i] - b'0');
        match cap_digits {
            Some(max_d) => {
                if digits < max_d {
                    val = val * 10 + d;
                    digits += 1;
                }
            }
            None => {
                val = val
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(d))
                    .ok_or(NumParseError::Overflow)?;
                digits += 1;
            }
        }
        i += 1;
        if !loc.thousands_sep.is_empty()
            && s[i..].starts_with(loc.thousands_sep)
            && s.get(i + loc.thousands_sep.len())
                .is_some_and(|b| b.is_ascii_digit())
        {
            i += loc.thousands_sep.len();
        }
    }
    if digits == 0 && !s[i..].starts_with(loc.decimal_point) {
        return Err(NumParseError::InvalidNumber);
    }
    Ok((val, i, negative, digits))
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
    let (int_val, mut pos, negative, _int_digits) = simple_strtod_int(raw, loc, None)?;
    let mut frac_val = 0u128;
    let mut frac_digits = 0usize;
    if raw[pos..].starts_with(loc.decimal_point) {
        pos += loc.decimal_point.len();
        let (fv, f_end, neg_frac, fd) = simple_strtod_int(&raw[pos..], loc, Some(18))?;
        if neg_frac {
            return Err(NumParseError::InvalidNumber);
        }
        frac_val = fv;
        frac_digits = fd;
        pos += f_end;
    }
    let mut output_prec = frac_digits;

    let mut scale_mult = 1u128;
    if pos < raw.len() {
        let mut matched_unit_sep = false;
        if let Some(sep) = unit_sep {
            if raw[pos..].starts_with(sep) {
                matched_unit_sep = true;
                pos += sep.len();
            }
        }
        if !matched_unit_sep {
            if let Some(blen) = is_blank_or_nbsp(&raw[pos..], loc.kind) {
                pos += blen;
            }
        }

        if pos < raw.len() {
            if let Some(power) = suffix_power(raw[pos]) {
                if from_scale == ScaleKind::None {
                    return Err(NumParseError::ValidButForbiddenSuffix);
                }
                pos += 1;
                scale_mult = match from_scale {
                    ScaleKind::Si => pow_base(1000, power).ok_or(NumParseError::Overflow)?,
                    ScaleKind::Iec => pow_base(1024, power).ok_or(NumParseError::Overflow)?,
                    ScaleKind::IecI => {
                        if raw.get(pos) == Some(&b'i') {
                            pos += 1;
                            pow_base(1024, power).ok_or(NumParseError::Overflow)?
                        } else {
                            return Err(NumParseError::MissingISuffix);
                        }
                    }
                    ScaleKind::Auto => {
                        if raw.get(pos) == Some(&b'i') {
                            pos += 1;
                            pow_base(1024, power).ok_or(NumParseError::Overflow)?
                        } else {
                            pow_base(1000, power).ok_or(NumParseError::Overflow)?
                        }
                    }
                    ScaleKind::None => unreachable!(),
                };
                output_prec = 0;
                pos = skip_newline_or_blank(raw, pos, loc.kind);
                if pos < raw.len() {
                    return Err(NumParseError::TrailingSuffix(pos));
                }
            } else {
                let end_ws = skip_newline_or_blank(raw, pos, loc.kind);
                if end_ws < raw.len() {
                    return Err(NumParseError::InvalidSuffix);
                }
            }
        }
    }

    let scale_total = scale_mult.checked_mul(from_unit).ok_or(NumParseError::Overflow)?;
    Ok(ParsedValue {
        negative,
        int_mag: int_val,
        frac_mag: frac_val,
        frac_digits,
        output_prec,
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

pub fn display_width(s: &[u8], locale: LocaleKind) -> Option<usize> {
    let mut i = 0usize;
    let mut total = 0usize;
    while i < s.len() {
        let g = scan_mcel(&s[i..], locale);
        total += g.width;
        i += g.len.max(1);
    }
    Some(total)
}

pub fn format_one_number(raw: &[u8], cfg: &NumfmtConfig) -> Result<Vec<u8>, NumParseError> {
    let pv = parse_human_number(
        raw,
        cfg.from_scale,
        cfg.from_unit,
        cfg.unit_sep.as_deref(),
        &cfg.locale,
    )?;

    let user_prec = cfg.format.as_ref().and_then(|f| f.precision);
    let zero_pad_width = cfg
        .format
        .as_ref()
        .filter(|f| f.zero_pad && f.pad > 0)
        .map(|f| usize::try_from(f.pad).unwrap_or(0).min(i32::MAX as usize))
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

    let formatted_num: Vec<u8> = if cfg.to_scale == ScaleKind::None {
        let prec = user_prec.unwrap_or(pv.output_prec);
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
        let (final_power, final_rounded, final_adj_mul, final_power_adjust) =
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
                    let r2 = round_div_u128(
                        num0.checked_mul(adj2).ok_or(NumParseError::Overflow)?,
                        cur_den,
                        pv.negative,
                        cfg.round,
                    );
                    (power, r2, adj2, pa2)
                } else {
                    (power, rounded, adj_mul, power_adjust)
                }
            } else {
                (power, rounded, adj_mul, power_adjust)
            };
        rounded = final_rounded;
        let int_part = rounded / final_adj_mul;
        let frac_part = rounded % final_adj_mul;
        let show_dec = (rounded != 0) && (int_part < 10) && (final_power > 0);
        let display_prec = user_prec.unwrap_or(usize::from(show_dec));
        let final_frac = if display_prec > final_power_adjust {
            frac_part * pow10(display_prec - final_power_adjust).unwrap_or(1)
        } else {
            frac_part / pow10(final_power_adjust - display_prec).unwrap_or(1)
        };
        let extra_len = if final_power > 0 {
            cfg.unit_sep.as_ref().map_or(0, |s| s.len())
                + power_suffix_char(final_power, cfg.to_scale).map_or(0, |s| s.len())
                + usize::from(cfg.to_scale == ScaleKind::IecI)
        } else {
            0
        } + cfg.suffix.as_ref().map_or(0, |s| s.len());
        let mut out = format_scaled_decimal(
            int_part,
            final_frac,
            display_prec,
            pv.negative,
            use_grouping,
            zero_pad_width.saturating_sub(extra_len),
            &cfg.locale,
        );
        if final_power > 0 {
            if let Some(sep) = &cfg.unit_sep {
                out.extend_from_slice(sep);
            }
            if let Some(ch) = power_suffix_char(final_power, cfg.to_scale) {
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

    apply_format_and_padding(formatted_num, cfg)
}

fn apply_format_and_padding(inner: Vec<u8>, cfg: &NumfmtConfig) -> Result<Vec<u8>, NumParseError> {
    let width = display_width(&inner, cfg.locale.kind).unwrap_or(inner.len());
    let pad = if let Some(fmt) = &cfg.format {
        if fmt.pad != 0 && (fmt.pad < 0 || !fmt.zero_pad) {
            isize::try_from(fmt.pad).unwrap_or(if fmt.pad < 0 { isize::MIN } else { isize::MAX })
        } else {
            cfg.padding
        }
    } else {
        cfg.padding
    };
    let mut res = Vec::new();
    if let Some(fmt) = &cfg.format {
        res.extend_from_slice(&fmt.prefix);
    }
    if pad > 0 {
        let up = pad as usize;
        if up > width {
            res.resize(res.len() + (up - width), b' ');
        }
        res.extend_from_slice(&inner);
    } else if pad < 0 {
        let up = pad.unsigned_abs();
        res.extend_from_slice(&inner);
        if up > width {
            res.resize(res.len() + (up - width), b' ');
        }
    } else {
        res.extend_from_slice(&inner);
    }
    if let Some(fmt) = &cfg.format {
        res.extend_from_slice(&fmt.suffix);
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
        cfg_fmt.format = Some(parse_numfmt_format(b"prefix:%010.2f:suffix", LocaleKind::Posix).unwrap());
        assert_eq!(
            format_one_number(b"1234.567", &cfg_fmt).unwrap(),
            b"prefix:0001234.57:suffix"
        );

        let mut cfg_frac = cfg.clone();
        cfg_frac.from_scale = ScaleKind::Iec;
        cfg_frac.from_unit = 959;
        cfg_frac.to_scale = ScaleKind::None;
        assert_eq!(
            format_one_number(b"-615484.454", &cfg_frac).unwrap(),
            b"-590249591.386"
        );
    }
}
