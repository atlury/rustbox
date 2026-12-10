// SPDX-License-Identifier: GPL-3.0-or-later

//! First-principles POSIX + build-essential GNU `awk` (`gawk`) engine.
//! Supports Linux kernel, glibc, GCC (`opt*.awk`), and binutils build scripts.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

use rustbox_core::archive_net_awk::awk_substr_span;
use rustbox_core::extfloat80::{ExtFloat80, FloatConv, FloatFormatSpec, format_extfloat, parse_f80};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mcel::decode_utf8_char;
use rustbox_core::posixtm::days_from_civil;
use rustbox_core::regex_bre::{CompiledRegex, RegexSyntax, compile_regex_locale};
use rustbox_core::utmp::{MONTH_ABBR, unix_to_ymd_hms_utc};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_out, emit_stderr, finish_stdout, read_all_stdin};

const GAWK_VERSION: &[u8] = b"GNU Awk 5.4.0 (rustbox)\n";
const GAWK_HELP: &[u8] = b"Usage: awk [POSIX or GNU style options] -f progfile [--] file ...\n       awk [POSIX or GNU style options] [--] 'program' file ...\n";

// --- Minimal #![no_std] IEEE-754 f64 math ---

fn floor_f64(x: f64) -> f64 {
    if !x.is_finite() || x.abs() >= 4_503_599_627_370_496.0 {
        return x;
    }
    let t = (x as i64) as f64;
    if t > x { t - 1.0 } else { t }
}

fn trunc_f64(x: f64) -> f64 {
    if !x.is_finite() || x.abs() >= 4_503_599_627_370_496.0 {
        return x;
    }
    (x as i64) as f64
}

fn sqrt_f64(x: f64) -> f64 {
    if x < 0.0 || x.is_nan() {
        return f64::NAN;
    }
    if x == 0.0 || x.is_infinite() {
        return x;
    }
    let exp = ((x.to_bits() >> 52) & 0x7ff) as i64 - 1023;
    let mut g = f64::from_bits((((exp / 2) + 1023) as u64) << 52);
    if !(g > 0.0 && g.is_finite()) {
        g = 1.0;
    }
    for _ in 0..32 {
        let next = 0.5 * (g + x / g);
        if next == g {
            break;
        }
        g = next;
    }
    g
}

fn exp_f64(x: f64) -> f64 {
    if x.is_nan() {
        return f64::NAN;
    }
    if x > 709.78 {
        return f64::INFINITY;
    }
    if x < -745.0 {
        return 0.0;
    }
    let ln2 = core::f64::consts::LN_2;
    let k = floor_f64(x / ln2 + 0.5) as i32;
    let r = x - (k as f64) * ln2;
    let mut term = 1.0;
    let mut sum = 1.0;
    for n in 1..40 {
        term *= r / (n as f64);
        sum += term;
        if term.abs() < 1e-17 * sum.abs() {
            break;
        }
    }
    let k1 = k.clamp(-1022, 1023);
    let rem_k = k - k1;
    let mut res = sum * f64::from_bits(((k1 + 1023) as u64) << 52);
    if rem_k != 0 {
        res *= f64::from_bits(((rem_k.clamp(-1022, 1023) + 1023) as u64) << 52);
    }
    res
}

fn ln_f64(x: f64) -> f64 {
    if x.is_nan() || x < 0.0 {
        return f64::NAN;
    }
    if x == 0.0 {
        return f64::NEG_INFINITY;
    }
    if x.is_infinite() {
        return f64::INFINITY;
    }
    let bits = x.to_bits();
    let k = ((bits >> 52) & 0x7ff) as i64 - 1023;
    let m = f64::from_bits((bits & 0x000f_ffff_ffff_ffff) | (1023u64 << 52));
    let (m_adj, k_adj) = if m > core::f64::consts::SQRT_2 { (m * 0.5, k + 1) } else { (m, k) };
    let y = (m_adj - 1.0) / (m_adj + 1.0);
    let y2 = y * y;
    let mut term = y;
    let mut sum = 0.0;
    for n in 0..40 {
        sum += term / ((2 * n + 1) as f64);
        term *= y2;
        if term.abs() < 1e-18 {
            break;
        }
    }
    2.0 * sum + (k_adj as f64) * core::f64::consts::LN_2
}

fn sin_cos_f64(x: f64, is_cos: bool) -> f64 {
    if !x.is_finite() {
        return f64::NAN;
    }
    const PIO2_HI: f64 = 1.570_796_326_794_896_6;
    const PIO2_LO: f64 = 6.123_233_995_736_766e-17;
    let q = floor_f64(x * core::f64::consts::FRAC_2_PI + 0.5);
    let r = (x - q * PIO2_HI) - q * PIO2_LO;
    let sin_p = |u: f64| {
        let u2 = u * u;
        let (mut t, mut s) = (u, u);
        for n in 1..14 {
            t *= -u2 / (((2 * n) * (2 * n + 1)) as f64);
            s += t;
        }
        s
    };
    let cos_p = |u: f64| {
        let u2 = u * u;
        let (mut t, mut s) = (1.0, 1.0);
        for n in 1..14 {
            t *= -u2 / (((2 * n - 1) * (2 * n)) as f64);
            s += t;
        }
        s
    };
    let quad = ((q as i64) + if is_cos { 1 } else { 0 }).rem_euclid(4);
    match quad {
        0 => sin_p(r),
        1 => cos_p(r),
        2 => -sin_p(r),
        _ => -cos_p(r),
    }
}

fn atan2_f64(y: f64, x: f64) -> f64 {
    if y.is_nan() || x.is_nan() {
        return f64::NAN;
    }
    let atan_u = |z: f64| {
        let z2 = z * z;
        let (mut t, mut s) = (z, z);
        for n in 1..40 {
            t *= -z2;
            let a = t / ((2 * n + 1) as f64);
            s += a;
            if a.abs() < 1e-17 {
                break;
            }
        }
        s
    };
    let atan = |z: f64| {
        if z.is_infinite() {
            return if z > 0.0 { core::f64::consts::FRAC_PI_2 } else { -core::f64::consts::FRAC_PI_2 };
        }
        let neg = z < 0.0;
        let a = z.abs();
        let v = if a > 2.414_213_562_373_095 {
            core::f64::consts::FRAC_PI_2 - atan_u(1.0 / a)
        } else if a > 0.414_213_562_373_095_1 {
            core::f64::consts::FRAC_PI_4 + atan_u((a - 1.0) / (a + 1.0))
        } else {
            atan_u(a)
        };
        if neg { -v } else { v }
    };
    if x == 0.0 && y == 0.0 {
        return if x.is_sign_negative() {
            if y.is_sign_negative() { -core::f64::consts::PI } else { core::f64::consts::PI }
        } else if y.is_sign_negative() {
            -0.0
        } else {
            0.0
        };
    }
    if x > 0.0 {
        atan(y / x)
    } else if x < 0.0 {
        if y.is_sign_negative() {
            atan(y / x) - core::f64::consts::PI
        } else {
            atan(y / x) + core::f64::consts::PI
        }
    } else if y > 0.0 {
        core::f64::consts::FRAC_PI_2
    } else {
        -core::f64::consts::FRAC_PI_2
    }
}

fn pow_f64(a: f64, b: f64) -> f64 {
    if b == 0.0 {
        return 1.0;
    }
    if a == 0.0 {
        return if b < 0.0 { f64::INFINITY } else { 0.0 };
    }
    if b == floor_f64(b) && b.abs() <= 1e9 {
        let mut e = b.abs() as u64;
        let (mut base, mut res) = (a, 1.0);
        while e > 0 {
            if (e & 1) != 0 {
                res *= base;
            }
            e >>= 1;
            if e > 0 {
                base *= base;
            }
        }
        return if b < 0.0 { 1.0 / res } else { res };
    }
    exp_f64(b * ln_f64(a))
}

// --- Values & Arrays ---

#[derive(Clone, Debug)]
enum Val {
    Uninit,
    Num(f64),
    Str(Vec<u8>),
    StrNum(Vec<u8>, f64),
    Regex(Vec<u8>),
}

#[derive(Clone, Debug)]
enum ArrayElem {
    Scalar(Val),
    SubArray(usize),
}

#[derive(Clone, Copy, Default)]
struct NumberSyntax {
    posix: bool,
    non_decimal: bool,
}

fn numeric_space(b: &u8) -> bool {
    matches!(b, b' ' | b'\t'..=b'\r')
}

fn parse_awk_number(bytes: &[u8], syntax: NumberSyntax) -> Option<(f64, usize)> {
    let mut i = 0usize;
    while i < bytes.len() && numeric_space(&bytes[i]) {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    let start_sign = i;
    let mut neg = false;
    if bytes[i] == b'+' || bytes[i] == b'-' {
        neg = bytes[i] == b'-';
        i += 1;
    }
    let rem = &bytes[i..];
    // GNU mode accepts signed inf and nan only as complete three-letter tokens.
    if !syntax.posix && rem.first().is_some_and(u8::is_ascii_alphabetic)
        && (i == start_sign || rem.iter().rposition(|b| !numeric_space(b)) != Some(2))
    {
        return None;
    }
    if syntax.non_decimal && rem.len() >= 2 && rem[0] == b'0' && matches!(rem[1], b'x' | b'X') {
        let mut k = 2usize;
        let mut acc = 0.0f64;
        let mut saw = false;
        while k < rem.len() && rem[k].is_ascii_hexdigit() {
            saw = true;
            let d = match rem[k] {
                b'0'..=b'9' => rem[k] - b'0',
                b'a'..=b'f' => rem[k] - b'a' + 10,
                _ => rem[k] - b'A' + 10,
            };
            acc = acc * 16.0 + f64::from(d);
            k += 1;
        }
        if saw {
            return Some((if neg { -acc } else { acc }, i + k));
        }
    }
    if syntax.non_decimal && !rem.is_empty() && rem[0] == b'0' && rem.get(1).is_some_and(|b| (b'0'..=b'7').contains(b))
        && !rem.iter().take_while(|b| b.is_ascii_digit() || **b == b'.' || matches!(**b, b'e' | b'E')).any(|&b| b == b'.' || b >= b'8')
    {
        let mut k = 0usize;
        let mut acc = 0.0f64;
        while k < rem.len() && (b'0'..=b'7').contains(&rem[k]) {
            acc = acc * 8.0 + f64::from(rem[k] - b'0');
            k += 1;
        }
        return Some((if neg { -acc } else { acc }, i + k));
    }
    // Disallow hex floats unless non-decimal mode is active
    if !syntax.non_decimal && rem.len() >= 2 && rem[0] == b'0' && matches!(rem[1], b'x' | b'X') {
        return Some((if neg { -0.0 } else { 0.0 }, i + 1));
    }
    let pf = parse_f80(&bytes[start_sign..], b'.')?;
    Some((pf.value.to_f64(), start_sign + pf.consumed))
}

fn make_strnum(raw: Vec<u8>, syntax: NumberSyntax) -> Val {
    if let Some((n, consumed)) = parse_awk_number(&raw, syntax)
        && raw[consumed..].iter().all(numeric_space)
    {
        return Val::StrNum(raw, n);
    }
    Val::Str(raw)
}

impl Val {
    fn to_f64(&self, syntax: NumberSyntax) -> f64 {
        match self {
            Val::Uninit => 0.0,
            Val::Num(n) | Val::StrNum(_, n) => *n,
            Val::Str(s) | Val::Regex(s) => parse_awk_number(s, syntax).map_or(0.0, |(n, _)| n),
        }
    }

    fn is_truthy(&self) -> bool {
        match self {
            Val::Uninit => false,
            Val::Num(n) | Val::StrNum(_, n) => *n != 0.0,
            Val::Str(s) | Val::Regex(s) => !s.is_empty(),
        }
    }

    fn comparison_number(&self) -> Option<f64> {
        match self {
            Val::Uninit => Some(0.0),
            Val::Num(n) | Val::StrNum(_, n) => Some(*n),
            _ => None,
        }
    }

    fn to_bytes(&self, convfmt: &[u8]) -> Vec<u8> {
        match self {
            Val::Uninit => Vec::new(),
            Val::Str(s) | Val::StrNum(s, _) | Val::Regex(s) => s.clone(),
            Val::Num(n) => format_num_with_fmt(*n, convfmt),
        }
    }
}

fn format_num_with_fmt(n: f64, fmt_bytes: &[u8]) -> Vec<u8> {
    if n.is_nan() {
        return if n.is_sign_negative() { b"-nan".to_vec() } else { b"+nan".to_vec() };
    }
    if n.is_infinite() {
        return if n.is_sign_negative() { b"-inf".to_vec() } else { b"+inf".to_vec() };
    }
    if n == 0.0 {
        return b"0".to_vec();
    }
    if n.abs() < 9_007_199_254_740_992.0 && n == trunc_f64(n) {
        return format!("{}", n as i64).into_bytes();
    }
    format_awk_printf(fmt_bytes, &[Val::Num(n)], NumberSyntax::default(), false, 65536)
        .unwrap_or_else(|_| format!("{n}").into_bytes())
}

fn cmp_vals(a: &Val, b: &Val, convfmt: &[u8]) -> Option<Ordering> {
    if let (Some(na), Some(nb)) = (a.comparison_number(), b.comparison_number()) {
        na.partial_cmp(&nb).or_else(|| match (a, b) {
            (Val::Uninit, _) => Some(Ordering::Less),
            (_, Val::Uninit) => Some(Ordering::Greater),
            _ => None,
        })
    } else {
        Some(a.to_bytes(convfmt).cmp(&b.to_bytes(convfmt)))
    }
}

// GNU array sorting groups NaNs above other numbers and treats signed zeros as equal.
fn sort_numbers(a: f64, b: f64) -> Ordering {
    a.partial_cmp(&b).unwrap_or_else(|| a.is_nan().cmp(&b.is_nan()))
}

enum ValueOrder { Type, Number, String }

fn sort_values(a: &ArrayElem, b: &ArrayElem, order: &ValueOrder, conv: &[u8], syntax: NumberSyntax) -> Ordering {
    let (a, b) = match (a, b) {
        (ArrayElem::Scalar(a), ArrayElem::Scalar(b)) => (a, b),
        _ => return matches!(a, ArrayElem::SubArray(_)).cmp(&matches!(b, ArrayElem::SubArray(_))),
    };
    let bytes = || a.to_bytes(conv).cmp(&b.to_bytes(conv));
    match order {
        ValueOrder::String => bytes(),
        ValueOrder::Number => sort_numbers(a.to_f64(syntax), b.to_f64(syntax)).then_with(bytes),
        ValueOrder::Type => {
            match (a.comparison_number(), b.comparison_number()) {
                (Some(x), Some(y)) => sort_numbers(x, y),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => bytes(),
            }
        }
    }
}

// --- AWK sprintf / printf engine ---

fn utf8_char_count(bytes: &[u8], byte_mode: bool) -> usize {
    if byte_mode {
        return bytes.len();
    }
    let (mut pos, mut count) = (0usize, 0usize);
    while pos < bytes.len() {
        if let Some((_, len)) = decode_utf8_char(&bytes[pos..]) {
            pos += len;
        } else {
            pos += 1;
        }
        count += 1;
    }
    count
}

fn utf8_char_byte_span(bytes: &[u8], start_1based: usize, max_chars: usize, byte_mode: bool) -> &[u8] {
    if byte_mode {
        let (off, take) = awk_substr_span(start_1based, max_chars, bytes.len());
        return &bytes[off..off + take];
    }
    let mut offsets = Vec::with_capacity(bytes.len() + 1);
    let mut pos = 0usize;
    while pos < bytes.len() {
        offsets.push(pos);
        pos += decode_utf8_char(&bytes[pos..]).map_or(1, |(_, l)| l);
    }
    let total_chars = offsets.len();
    offsets.push(bytes.len());
    let (off_c, take_c) = awk_substr_span(start_1based, max_chars, total_chars);
    &bytes[offsets[off_c]..offsets[off_c + take_c]]
}

fn format_awk_printf(
    fmt: &[u8],
    args: &[Val],
    syntax: NumberSyntax,
    byte_mode: bool,
    max_bytes: usize,
) -> Result<Vec<u8>, &'static str> {
    if fmt.len() > max_bytes {
        return Err("printf format exceeds resource budget");
    }
    let mut out = Vec::with_capacity(fmt.len().min(4096) + 16);
    let mut i = 0usize;
    let mut arg_idx = 0usize;
    let get_arg = |idx: usize| -> Val { args.get(idx).cloned().unwrap_or(Val::Uninit) };

    while i < fmt.len() {
        if fmt[i] != b'%' {
            if out.len() >= max_bytes {
                return Err("printf output exceeds resource budget");
            }
            out.push(fmt[i]);
            i += 1;
            continue;
        }
        if fmt.get(i + 1) == Some(&b'%') {
            if out.len() >= max_bytes {
                return Err("printf output exceeds resource budget");
            }
            out.push(b'%');
            i += 2;
            continue;
        }
        i += 1;
        let mut pos_arg: Option<usize> = None;
        {
            let mut k = i;
            while k < fmt.len() && fmt[k].is_ascii_digit() && (k > i || fmt[k] != b'0') {
                k += 1;
            }
            if k > i && fmt.get(k) == Some(&b'$') {
                if let Ok(s) = core::str::from_utf8(&fmt[i..k])
                    && let Ok(n) = s.parse::<usize>()
                    && n >= 1
                {
                    pos_arg = Some(n - 1);
                }
                i = k + 1;
            }
        }
        let (mut left, mut plus, mut space, mut alt, mut zero, mut group) =
            (false, false, false, false, false, false);
        while i < fmt.len() {
            match fmt[i] {
                b'-' => left = true,
                b'+' => plus = true,
                b' ' => space = true,
                b'#' => alt = true,
                b'0' => zero = true,
                b'\'' => group = true,
                _ => break,
            }
            i += 1;
        }
        let mut width: Option<usize> = None;
        if fmt.get(i) == Some(&b'*') {
            i += 1;
            let mut k = i;
            while k < fmt.len() && fmt[k].is_ascii_digit() {
                k += 1;
            }
            let w_val = if k > i && fmt.get(k) == Some(&b'$') {
                let idx = core::str::from_utf8(&fmt[i..k]).ok().and_then(|s| s.parse::<usize>().ok()).unwrap_or(1);
                i = k + 1;
                get_arg(idx.saturating_sub(1)).to_f64(syntax) as i64
            } else {
                let v = get_arg(arg_idx).to_f64(syntax) as i64;
                arg_idx += 1;
                v
            };
            if w_val < 0 {
                left = true;
                width = Some(w_val.unsigned_abs() as usize);
            } else {
                width = Some(w_val as usize);
            }
        } else {
            let s = i;
            while i < fmt.len() && fmt[i].is_ascii_digit() {
                i += 1;
            }
            if i > s && let Ok(st) = core::str::from_utf8(&fmt[s..i]) {
                width = st.parse::<usize>().ok();
            }
        }
        let mut prec: Option<usize> = None;
        if fmt.get(i) == Some(&b'.') {
            i += 1;
            if fmt.get(i) == Some(&b'*') {
                i += 1;
                let mut k = i;
                while k < fmt.len() && fmt[k].is_ascii_digit() {
                    k += 1;
                }
                let p_val = if k > i && fmt.get(k) == Some(&b'$') {
                    let idx = core::str::from_utf8(&fmt[i..k]).ok().and_then(|s| s.parse::<usize>().ok()).unwrap_or(1);
                    i = k + 1;
                    get_arg(idx.saturating_sub(1)).to_f64(syntax) as i64
                } else {
                    let v = get_arg(arg_idx).to_f64(syntax) as i64;
                    arg_idx += 1;
                    v
                };
                if p_val >= 0 {
                    prec = Some(p_val as usize);
                }
            } else {
                let s = i;
                while i < fmt.len() && fmt[i].is_ascii_digit() {
                    i += 1;
                }
                prec = Some(if i > s {
                    core::str::from_utf8(&fmt[s..i]).ok().and_then(|st| st.parse().ok()).unwrap_or(0)
                } else {
                    0
                });
            }
        }
        while i < fmt.len() && matches!(fmt[i], b'l' | b'h' | b'L' | b'z' | b'j' | b't' | b'P') {
            i += 1;
        }
        if i >= fmt.len() {
            break;
        }
        let spec_ch = fmt[i];
        i += 1;
        if width.is_some_and(|w| w > max_bytes) || prec.is_some_and(|p| p > max_bytes) {
            return Err("printf field width/precision exceeds resource budget");
        }
        let val = if let Some(pa) = pos_arg {
            get_arg(pa)
        } else {
            let v = get_arg(arg_idx);
            arg_idx += 1;
            v
        };

        let pad_field = |out: &mut Vec<u8>, prefix: &[u8], body: &[u8], zero_ok: bool, body_chars: usize| -> Result<(), &'static str> {
            let total = prefix.len().saturating_add(body_chars);
            let pad = width.unwrap_or(0).saturating_sub(total);
            let add_bytes = prefix
                .len()
                .checked_add(body.len())
                .and_then(|n| n.checked_add(pad))
                .ok_or("printf output exceeds resource budget")?;
            if out.len().saturating_add(add_bytes) > max_bytes {
                return Err("printf output exceeds resource budget");
            }
            if left {
                out.extend_from_slice(prefix);
                out.extend_from_slice(body);
                out.resize(out.len() + pad, b' ');
            } else if zero && zero_ok && !left {
                out.extend_from_slice(prefix);
                out.resize(out.len() + pad, b'0');
                out.extend_from_slice(body);
            } else {
                out.resize(out.len() + pad, b' ');
                out.extend_from_slice(prefix);
                out.extend_from_slice(body);
            }
            Ok(())
        };

        match spec_ch {
            b'd' | b'i' => {
                let n = trunc_f64(val.to_f64(syntax)) as i128;
                let neg = n < 0;
                let mut digits = if n == 0 && prec == Some(0) {
                    Vec::new()
                } else {
                    format!("{}", n.unsigned_abs()).into_bytes()
                };
                if group && !byte_mode && digits.len() > 3 {
                    let mut g = Vec::with_capacity(digits.len() + digits.len() / 3);
                    for (idx, &b) in digits.iter().enumerate() {
                        if idx > 0 && (digits.len() - idx) % 3 == 0 {
                            g.push(b',');
                        }
                        g.push(b);
                    }
                    digits = g;
                }
                if let Some(p) = prec && digits.len() < p {
                    let mut z = vec![b'0'; p - digits.len()];
                    z.extend_from_slice(&digits);
                    digits = z;
                }
                let pfx: &[u8] = if neg { b"-" } else if plus { b"+" } else if space { b" " } else { b"" };
                pad_field(&mut out, pfx, &digits, prec.is_none(), digits.len())?;
            }
            b'u' | b'o' | b'x' | b'X' => {
                let f = trunc_f64(val.to_f64(syntax));
                let u = if f < 0.0 { (f as i64) as u64 } else { f as u64 };
                let mut digits = if u == 0 && prec == Some(0) {
                    if spec_ch == b'o' && alt { b"0".to_vec() } else { Vec::new() }
                } else {
                    match spec_ch {
                        b'u' => format!("{u}").into_bytes(),
                        b'o' => format!("{u:o}").into_bytes(),
                        b'x' => format!("{u:x}").into_bytes(),
                        _ => format!("{u:X}").into_bytes(),
                    }
                };
                if let Some(p) = prec && digits.len() < p {
                    let mut z = vec![b'0'; p - digits.len()];
                    z.extend_from_slice(&digits);
                    digits = z;
                }
                let pfx: &[u8] = if alt && u != 0 {
                    match spec_ch {
                        b'o' if digits.first() != Some(&b'0') => b"0",
                        b'x' => b"0x",
                        b'X' => b"0X",
                        _ => b"",
                    }
                } else {
                    b""
                };
                pad_field(&mut out, pfx, &digits, prec.is_none(), digits.len())?;
            }
            b'f' | b'F' | b'e' | b'E' | b'g' | b'G' | b'a' | b'A' => {
                let conv = match spec_ch {
                    b'f' | b'F' => FloatConv::F,
                    b'e' | b'E' => FloatConv::E,
                    b'g' | b'G' => FloatConv::G,
                    _ => FloatConv::A,
                };
                let fspec = FloatFormatSpec {
                    conv,
                    upper: spec_ch.is_ascii_uppercase(),
                    left_justify: left,
                    plus,
                    space,
                    alt_form: alt,
                    zero_pad: zero,
                    width,
                    prec,
                    dec_pt: b'.',
                };
                let formatted = format_extfloat(ExtFloat80::from_f64(val.to_f64(syntax)), &fspec);
                if out.len().saturating_add(formatted.len()) > max_bytes {
                    return Err("printf output exceeds resource budget");
                }
                out.extend_from_slice(&formatted);
            }
            b'c' => {
                let mut ch_bytes = Vec::with_capacity(4);
                match val {
                    Val::Num(n) | Val::StrNum(_, n) => {
                        let code = trunc_f64(n) as u32;
                        if !byte_mode && let Some(ch) = char::from_u32(code) {
                            let mut b4 = [0u8; 4];
                            ch_bytes.extend_from_slice(ch.encode_utf8(&mut b4).as_bytes());
                        } else {
                            ch_bytes.push((code & 0xff) as u8);
                        }
                    }
                    Val::Str(s) | Val::Regex(s) => {
                        if s.is_empty() {
                            ch_bytes.push(0);
                        } else if !byte_mode && let Some((_, l)) = decode_utf8_char(&s) {
                            ch_bytes.extend_from_slice(&s[..l]);
                        } else {
                            ch_bytes.push(s[0]);
                        }
                    }
                    Val::Uninit => ch_bytes.push(0),
                }
                pad_field(&mut out, b"", &ch_bytes, false, 1)?;
            }
            b's' => {
                let s = val.to_bytes(b"%.6g");
                let sliced = match prec {
                    Some(p) => utf8_char_byte_span(&s, 1, p, byte_mode),
                    None => &s,
                };
                let nchars = utf8_char_count(sliced, byte_mode);
                pad_field(&mut out, b"", sliced, false, nchars)?;
            }
            other => {
                if out.len().saturating_add(2) > max_bytes {
                    return Err("printf output exceeds resource budget");
                }
                out.push(b'%');
                out.push(other);
            }
        }
    }
    Ok(out)
}

// --- Escape processing & Regex compilation ---

fn unescape_awk_bytes(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] != b'\\' || i + 1 >= raw.len() {
            out.push(raw[i]);
            i += 1;
            continue;
        }
        i += 1;
        match raw[i] {
            b'a' => { out.push(0x07); i += 1; }
            b'b' => { out.push(0x08); i += 1; }
            b'f' => { out.push(0x0c); i += 1; }
            b'n' => { out.push(b'\n'); i += 1; }
            b'r' => { out.push(b'\r'); i += 1; }
            b't' => { out.push(b'\t'); i += 1; }
            b'v' => { out.push(0x0b); i += 1; }
            b'\\' => { out.push(b'\\'); i += 1; }
            b'"' => { out.push(b'"'); i += 1; }
            b'/' => { out.push(b'/'); i += 1; }
            b'x' => {
                i += 1;
                let (mut v, mut cnt) = (0u8, 0);
                while i < raw.len() && cnt < 2 && raw[i].is_ascii_hexdigit() {
                    let d = match raw[i] {
                        b'0'..=b'9' => raw[i] - b'0',
                        b'a'..=b'f' => raw[i] - b'a' + 10,
                        _ => raw[i] - b'A' + 10,
                    };
                    v = (v << 4) | d;
                    i += 1;
                    cnt += 1;
                }
                if cnt > 0 { out.push(v); } else { out.push(b'x'); }
            }
            b'0'..=b'7' => {
                let (mut v, mut cnt) = (0u32, 0);
                while i < raw.len() && cnt < 3 && (b'0'..=b'7').contains(&raw[i]) {
                    v = v * 8 + u32::from(raw[i] - b'0');
                    i += 1;
                    cnt += 1;
                }
                out.push((v & 0xff) as u8);
            }
            c => { out.push(c); i += 1; }
        }
    }
    out
}

fn preprocess_awk_ere(pat: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(pat.len());
    let mut i = 0usize;
    while i < pat.len() {
        if pat[i] != b'\\' || i + 1 >= pat.len() {
            out.push(pat[i]);
            i += 1;
            continue;
        }
        match pat[i + 1] {
            b'a' => { out.push(0x07); i += 2; }
            b'b' => { out.push(0x08); i += 2; }
            b'f' => { out.push(0x0c); i += 2; }
            b'n' => { out.push(b'\n'); i += 2; }
            b'r' => { out.push(b'\r'); i += 2; }
            b't' => { out.push(b'\t'); i += 2; }
            b'v' => { out.push(0x0b); i += 2; }
            b'/' => { out.push(b'/'); i += 2; }
            b'y' => { out.extend_from_slice(b"\\b"); i += 2; }
            b'x' => {
                i += 2;
                let (mut v, mut cnt) = (0u8, 0);
                while i < pat.len() && cnt < 2 && pat[i].is_ascii_hexdigit() {
                    let d = match pat[i] {
                        b'0'..=b'9' => pat[i] - b'0',
                        b'a'..=b'f' => pat[i] - b'a' + 10,
                        _ => pat[i] - b'A' + 10,
                    };
                    v = (v << 4) | d;
                    i += 1;
                    cnt += 1;
                }
                if matches!(v, b'.' | b'*' | b'+' | b'?' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'^' | b'$' | b'|' | b'\\') {
                    out.push(b'\\');
                }
                out.push(v);
            }
            b'0'..=b'7' => {
                i += 1;
                let (mut v, mut cnt) = (0u32, 0);
                while i < pat.len() && cnt < 3 && (b'0'..=b'7').contains(&pat[i]) {
                    v = v * 8 + u32::from(pat[i] - b'0');
                    i += 1;
                    cnt += 1;
                }
                let vb = (v & 0xff) as u8;
                if matches!(vb, b'.' | b'*' | b'+' | b'?' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'^' | b'$' | b'|' | b'\\') {
                    out.push(b'\\');
                }
                out.push(vb);
            }
            other => {
                out.push(b'\\');
                out.push(other);
                i += 2;
            }
        }
    }
    out
}

// --- Lexer & AST ---

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Num(f64),
    Str(Vec<u8>),
    Regex(Vec<u8>),
    TypedRegex(Vec<u8>),
    Ident(String),
    Newline,
    Semi,
    Comma,
    Colon,
    Question,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBrack,
    RBrack,
    Dollar,
    Assign,
    OpAssign(u8),
    PlusPlus,
    MinusMinus,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Caret,
    Bang,
    Tilde,
    NotTilde,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Append,
    Pipe,
    TwoWayPipe,
    AndAnd,
    OrOr,
    Kw(&'static str),
}

fn lex_awk(src: &[u8]) -> Result<Vec<(Tok, usize)>, String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut can_div = false;

    while i < src.len() {
        let b = src[i];
        if b == 0 {
            return Err("syntax error: invalid NUL byte in source".to_string());
        }
        if matches!(b, b' ' | b'\t' | b'\r') {
            i += 1;
            continue;
        }
        if b == b'\\' && src.get(i + 1) == Some(&b'\n') {
            line += 1;
            i += 2;
            continue;
        }
        if b == b'\\' && src.get(i + 1) == Some(&b'\r') && src.get(i + 2) == Some(&b'\n') {
            line += 1;
            i += 3;
            continue;
        }
        if b == b'#' {
            while i < src.len() && src[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'\n' {
            out.push((Tok::Newline, line));
            line += 1;
            i += 1;
            can_div = false;
            continue;
        }
        if b == b'@' && src.get(i + 1) == Some(&b'/') {
            i += 2;
            let (pat, next_i) = scan_regex_lit(src, i, line)?;
            i = next_i;
            out.push((Tok::TypedRegex(pat), line));
            can_div = true;
            continue;
        }
        if b == b'@' {
            i += 1;
            let s = i;
            while i < src.len() && (src[i].is_ascii_alphanumeric() || src[i] == b'_') {
                i += 1;
            }
            let dir = core::str::from_utf8(&src[s..i]).unwrap_or("");
            if dir == "include" {
                out.push((Tok::Kw("@include"), line));
                can_div = false;
                continue;
            } else if dir == "namespace" {
                out.push((Tok::Kw("@namespace"), line));
                can_div = false;
                continue;
            }
            return Err(format!("line {line}: syntax error near '@'"));
        }
        if b == b'/' && !can_div {
            i += 1;
            let (pat, next_i) = scan_regex_lit(src, i, line)?;
            i = next_i;
            out.push((Tok::Regex(pat), line));
            can_div = true;
            continue;
        }
        if b == b'"' {
            i += 1;
            let mut raw = Vec::new();
            let mut closed = false;
            while i < src.len() {
                if src[i] == b'"' {
                    i += 1;
                    closed = true;
                    break;
                }
                if src[i] == b'\n' {
                    return Err(format!("line {line}: unterminated string"));
                }
                if src[i] == b'\\' && i + 1 < src.len() {
                    if src[i + 1] == b'\n' {
                        line += 1;
                        i += 2;
                        continue;
                    }
                    raw.push(b'\\');
                    raw.push(src[i + 1]);
                    i += 2;
                } else {
                    raw.push(src[i]);
                    i += 1;
                }
            }
            if !closed {
                return Err(format!("line {line}: unterminated string"));
            }
            out.push((Tok::Str(unescape_awk_bytes(&raw)), line));
            can_div = true;
            continue;
        }
        if b.is_ascii_digit() || (b == b'.' && src.get(i + 1).is_some_and(u8::is_ascii_digit)) {
            if b == b'0' && src.get(i + 1).is_some_and(|c| matches!(*c, b'x' | b'X'))
                && src.get(i + 2).is_some_and(u8::is_ascii_hexdigit)
            {
                let mut k = i + 2;
                let mut acc = 0.0f64;
                while k < src.len() && src[k].is_ascii_hexdigit() {
                    let d = match src[k] {
                        b'0'..=b'9' => src[k] - b'0',
                        b'a'..=b'f' => src[k] - b'a' + 10,
                        _ => src[k] - b'A' + 10,
                    };
                    acc = acc * 16.0 + f64::from(d);
                    k += 1;
                }
                i = k;
                out.push((Tok::Num(acc), line));
                can_div = true;
                continue;
            }
            let Some(pf) = parse_f80(&src[i..], b'.') else {
                return Err(format!("line {line}: invalid numeric literal"));
            };
            i += pf.consumed;
            out.push((Tok::Num(pf.value.to_f64()), line));
            can_div = true;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let s = i;
            while i < src.len() && (src[i].is_ascii_alphanumeric() || src[i] == b'_') {
                if src.get(i..i + 2) == Some(b"::") {
                    i += 2;
                    continue;
                }
                i += 1;
            }
            if src.get(i..i + 2) == Some(b"::") {
                i += 2;
                while i < src.len() && (src[i].is_ascii_alphanumeric() || src[i] == b'_') {
                    i += 1;
                }
            }
            let word = core::str::from_utf8(&src[s..i]).unwrap_or("");
            let (tok, div_after) = match word {
                "BEGIN" => (Tok::Kw("BEGIN"), false),
                "END" => (Tok::Kw("END"), false),
                "BEGINFILE" => (Tok::Kw("BEGINFILE"), false),
                "ENDFILE" => (Tok::Kw("ENDFILE"), false),
                "if" => (Tok::Kw("if"), false),
                "else" => (Tok::Kw("else"), false),
                "while" => (Tok::Kw("while"), false),
                "do" => (Tok::Kw("do"), false),
                "for" => (Tok::Kw("for"), false),
                "in" => (Tok::Kw("in"), false),
                "break" => (Tok::Kw("break"), false),
                "continue" => (Tok::Kw("continue"), false),
                "next" => (Tok::Kw("next"), false),
                "nextfile" => (Tok::Kw("nextfile"), false),
                "exit" => (Tok::Kw("exit"), false),
                "return" => (Tok::Kw("return"), false),
                "delete" => (Tok::Kw("delete"), false),
                "function" | "func" => (Tok::Kw("function"), false),
                "print" => (Tok::Kw("print"), false),
                "printf" => (Tok::Kw("printf"), false),
                "getline" => (Tok::Kw("getline"), true),
                "switch" => (Tok::Kw("switch"), false),
                "case" => (Tok::Kw("case"), false),
                "default" => (Tok::Kw("default"), false),
                _ => {
                    let clean = word.strip_prefix("awk::").unwrap_or(word);
                    (Tok::Ident(clean.to_string()), true)
                }
            };
            out.push((tok, line));
            can_div = div_after;
            continue;
        }

        if src.get(i..i + 3) == Some(b"**=") {
            i += 3;
            out.push((Tok::OpAssign(b'^'), line));
            can_div = false;
            continue;
        }
        let (tok, div_after) = match src.get(i..i + 2) {
            Some(b"++") => { i += 2; (Tok::PlusPlus, true) }
            Some(b"--") => { i += 2; (Tok::MinusMinus, true) }
            Some(b"**") => { i += 2; (Tok::Caret, false) }
            Some(b"+=") => { i += 2; (Tok::OpAssign(b'+'), false) }
            Some(b"-=") => { i += 2; (Tok::OpAssign(b'-'), false) }
            Some(b"*=") => { i += 2; (Tok::OpAssign(b'*'), false) }
            Some(b"/=") => { i += 2; (Tok::OpAssign(b'/'), false) }
            Some(b"%=") => { i += 2; (Tok::OpAssign(b'%'), false) }
            Some(b"^=") => { i += 2; (Tok::OpAssign(b'^'), false) }
            Some(b"==") => { i += 2; (Tok::Eq, false) }
            Some(b"!=") => { i += 2; (Tok::Ne, false) }
            Some(b"<=") => { i += 2; (Tok::Le, false) }
            Some(b">=") => { i += 2; (Tok::Ge, false) }
            Some(b">>") => { i += 2; (Tok::Append, false) }
            Some(b"!~") => { i += 2; (Tok::NotTilde, false) }
            Some(b"&&") => { i += 2; (Tok::AndAnd, false) }
            Some(b"||") => { i += 2; (Tok::OrOr, false) }
            Some(b"|&") => { i += 2; (Tok::TwoWayPipe, false) }
            _ => {
                i += 1;
                match b {
                    b';' => (Tok::Semi, false),
                    b',' => (Tok::Comma, false),
                    b':' => (Tok::Colon, false),
                    b'?' => (Tok::Question, false),
                    b'(' => (Tok::LParen, false),
                    b')' => (Tok::RParen, true),
                    b'{' => (Tok::LBrace, false),
                    b'}' => (Tok::RBrace, false),
                    b'[' => (Tok::LBrack, false),
                    b']' => (Tok::RBrack, true),
                    b'$' => (Tok::Dollar, false),
                    b'=' => (Tok::Assign, false),
                    b'+' => (Tok::Plus, false),
                    b'-' => (Tok::Minus, false),
                    b'*' => (Tok::Star, false),
                    b'/' => (Tok::Slash, false),
                    b'%' => (Tok::Percent, false),
                    b'^' => (Tok::Caret, false),
                    b'!' => (Tok::Bang, false),
                    b'~' => (Tok::Tilde, false),
                    b'<' => (Tok::Lt, false),
                    b'>' => (Tok::Gt, false),
                    b'|' => (Tok::Pipe, false),
                    _ => return Err(format!("line {line}: unexpected character '{}'", b as char)),
                }
            }
        };
        out.push((tok, line));
        can_div = div_after;
    }
    Ok(out)
}

fn scan_regex_lit(src: &[u8], mut i: usize, line: usize) -> Result<(Vec<u8>, usize), String> {
    let mut pat = Vec::new();
    let mut in_brack = false;
    let mut brack_start = 0usize;
    while i < src.len() {
        let b = src[i];
        if b == 0 {
            return Err(format!("line {line}: invalid character '\\000' in regex"));
        }
        if b == b'\n' {
            return Err(format!("line {line}: unterminated regexp"));
        }
        if b == b'\\' && i + 1 < src.len() {
            if src[i + 1] == b'/' && !in_brack {
                pat.push(b'/');
            } else {
                pat.push(b'\\');
                pat.push(src[i + 1]);
            }
            i += 2;
            continue;
        }
        if !in_brack && b == b'[' {
            in_brack = true;
            brack_start = pat.len();
            pat.push(b'[');
            i += 1;
            if src.get(i) == Some(&b'^') {
                pat.push(b'^');
                i += 1;
            }
            if src.get(i) == Some(&b']') {
                pat.push(b']');
                i += 1;
            }
            continue;
        }
        if in_brack && b == b'[' && matches!(src.get(i + 1), Some(b':' | b'.' | b'=')) {
            let kind = src[i + 1];
            pat.push(b'[');
            pat.push(kind);
            i += 2;
            while i < src.len() {
                pat.push(src[i]);
                if src[i] == kind && src.get(i + 1) == Some(&b']') {
                    pat.push(b']');
                    i += 2;
                    break;
                }
                i += 1;
            }
            let _ = brack_start;
            continue;
        }
        if in_brack && b == b']' {
            in_brack = false;
            pat.push(b']');
            i += 1;
            continue;
        }
        if !in_brack && b == b'/' {
            return Ok((pat, i + 1));
        }
        pat.push(b);
        i += 1;
    }
    Err(format!("line {line}: unterminated regexp"))
}

#[derive(Clone, Debug)]
enum Lval {
    Var(String),
    Field(Box<Expr>),
    Arr(String, Vec<Vec<Expr>>),
}

#[derive(Clone, Debug)]
enum Redir {
    Trunc(Box<Expr>),
    Append(Box<Expr>),
    Pipe(Box<Expr>),
}

#[derive(Clone, Debug)]
enum Expr {
    Num(f64),
    Str(Vec<u8>),
    RegexLit(Vec<u8>),
    TypedRegex(Vec<u8>),
    Lval(Lval),
    Assign(Lval, Option<u8>, Box<Expr>),
    IncDec { lval: Lval, inc: bool, post: bool },
    Unary(u8, Box<Expr>),
    Bin(u8, Box<Expr>, Box<Expr>),
    Match { expr: Box<Expr>, pat: Box<Expr>, negated: bool },
    InArray { keys: Vec<Expr>, arr_lval: Lval },
    Cond(Box<Expr>, Box<Expr>, Box<Expr>),
    Concat(Vec<Expr>),
    Call(String, Vec<Expr>),
    Getline { target: Option<Lval>, source: GetlineSrc },
}

#[derive(Clone, Debug)]
enum GetlineSrc {
    Current,
    File(Box<Expr>),
    Pipe(Box<Expr>),
}

#[derive(Clone, Debug)]
enum SwitchCase {
    Val(Expr),
    Default,
}

#[derive(Clone, Debug)]
enum Stmt {
    Empty,
    Block(Vec<Stmt>),
    Expr(Expr),
    Print { is_printf: bool, args: Vec<Expr>, redir: Option<Redir> },
    If(Expr, Box<Stmt>, Option<Box<Stmt>>),
    While(Expr, Box<Stmt>),
    DoWhile(Box<Stmt>, Expr),
    For(Option<Box<Stmt>>, Option<Expr>, Option<Box<Stmt>>, Box<Stmt>),
    ForIn { var: String, arr: Lval, body: Box<Stmt> },
    Switch { expr: Expr, arms: Vec<(Vec<SwitchCase>, Vec<Stmt>)> },
    Delete { name: String, indices: Vec<Vec<Expr>> },
    Break,
    Continue,
    Next,
    Nextfile,
    Exit(Option<Expr>),
    Return(Option<Expr>),
}

#[derive(Clone, Debug)]
enum RulePat {
    Begin,
    End,
    BeginFile,
    EndFile,
    Always,
    Single(Expr),
    Range(Expr, Expr),
}

#[derive(Clone, Debug)]
struct Rule {
    pat: RulePat,
    action: Option<Stmt>,
}

#[derive(Clone, Debug)]
struct FuncDef {
    params: Vec<String>,
    body: Stmt,
}

struct Program {
    rules: Vec<Rule>,
    funcs: BTreeMap<String, FuncDef>,
}

struct Parser<'a> {
    toks: &'a [(Tok, usize)],
    pos: usize,
    depth: usize,
    max_depth: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos).map(|(t, _)| t)
    }
    fn peek_at(&self, off: usize) -> Option<&Tok> {
        self.toks.get(self.pos + off).map(|(t, _)| t)
    }
    fn line(&self) -> usize {
        self.toks.get(self.pos).or_else(|| self.toks.last()).map_or(1, |(_, l)| *l)
    }
    fn skip_nls(&mut self) {
        while self.peek() == Some(&Tok::Newline) {
            self.pos += 1;
        }
    }
    fn skip_seps(&mut self) {
        while matches!(self.peek(), Some(Tok::Newline | Tok::Semi)) {
            self.pos += 1;
        }
    }
    fn eat_term(&mut self) {
        if matches!(self.peek(), Some(Tok::Newline | Tok::Semi)) {
            self.pos += 1;
        }
        self.skip_nls();
    }
    fn expect(&mut self, expected: &Tok) -> Result<(), String> {
        if self.peek() == Some(expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("line {}: syntax error", self.line()))
        }
    }

    fn parse_program(&mut self) -> Result<Program, String> {
        let mut rules = Vec::new();
        let mut funcs = BTreeMap::new();
        loop {
            self.skip_seps();
            let Some(t) = self.peek().cloned() else { break };
            match t {
                Tok::Kw("@namespace") => {
                    self.pos += 1;
                    if matches!(self.peek(), Some(Tok::Str(_))) {
                        self.pos += 1;
                    }
                    self.eat_term();
                }
                Tok::Kw("function") => {
                    self.pos += 1;
                    let Some(Tok::Ident(fname)) = self.peek().cloned() else {
                        return Err(format!("line {}: syntax error in function header", self.line()));
                    };
                    self.pos += 1;
                    self.expect(&Tok::LParen)?;
                    let mut params = Vec::new();
                    self.skip_nls();
                    if self.peek() != Some(&Tok::RParen) {
                        loop {
                            self.skip_nls();
                            let Some(Tok::Ident(p)) = self.peek().cloned() else {
                                return Err(format!("line {}: syntax error in parameter list", self.line()));
                            };
                            if is_builtin_special_var(&p) {
                                return Err(format!("line {}: cannot use special variable `{p}' as a function parameter", self.line()));
                            }
                            if let Some(dup_idx) = params.iter().position(|x| x == &p) {
                                return Err(format!("line {}: `{p}' duplicates parameter #{}", self.line(), dup_idx + 1));
                            }
                            self.pos += 1;
                            params.push(p);
                            self.skip_nls();
                            if self.peek() == Some(&Tok::Comma) {
                                self.pos += 1;
                            } else {
                                break;
                            }
                        }
                    }
                    self.expect(&Tok::RParen)?;
                    self.skip_nls();
                    let body = self.parse_block()?;
                    funcs.insert(fname, FuncDef { params, body });
                }
                Tok::Kw("BEGIN") => {
                    self.pos += 1;
                    self.skip_nls();
                    rules.push(Rule { pat: RulePat::Begin, action: Some(self.parse_block()?) });
                }
                Tok::Kw("END") => {
                    self.pos += 1;
                    self.skip_nls();
                    rules.push(Rule { pat: RulePat::End, action: Some(self.parse_block()?) });
                }
                Tok::Kw("BEGINFILE") => {
                    self.pos += 1;
                    self.skip_nls();
                    rules.push(Rule { pat: RulePat::BeginFile, action: Some(self.parse_block()?) });
                }
                Tok::Kw("ENDFILE") => {
                    self.pos += 1;
                    self.skip_nls();
                    rules.push(Rule { pat: RulePat::EndFile, action: Some(self.parse_block()?) });
                }
                Tok::LBrace => {
                    rules.push(Rule { pat: RulePat::Always, action: Some(self.parse_block()?) });
                }
                _ => {
                    let e1 = self.parse_expr(true, true)?;
                    let pat = if self.peek() == Some(&Tok::Comma) {
                        self.pos += 1;
                        self.skip_nls();
                        RulePat::Range(e1, self.parse_expr(true, true)?)
                    } else {
                        RulePat::Single(e1)
                    };
                    let action = if self.peek() == Some(&Tok::LBrace) {
                        Some(self.parse_block()?)
                    } else {
                        self.eat_term();
                        None
                    };
                    rules.push(Rule { pat, action });
                }
            }
        }
        // Cross-check parameter vs function name collision
        for (fname, fdef) in &funcs {
            for p in &fdef.params {
                if funcs.contains_key(p) {
                    return Err(format!("cannot use function `{p}' as a parameter name in `{fname}'"));
                }
            }
        }
        Ok(Program { rules, funcs })
    }

    fn parse_block(&mut self) -> Result<Stmt, String> {
        self.expect(&Tok::LBrace)?;
        let mut stmts = Vec::new();
        loop {
            self.skip_seps();
            if self.peek() == Some(&Tok::RBrace) {
                self.pos += 1;
                break;
            }
            if self.peek().is_none() {
                return Err(format!("line {}: unexpected EOF inside block", self.line()));
            }
            stmts.push(self.parse_stmt()?);
        }
        Ok(Stmt::Block(stmts))
    }

    fn parse_stmt(&mut self) -> Result<Stmt, String> {
        if self.depth >= self.max_depth {
            return Err(format!("line {}: statement nesting limit exceeded", self.line()));
        }
        self.depth += 1;
        let res = self.parse_stmt_inner();
        self.depth -= 1;
        res
    }

    fn parse_stmt_inner(&mut self) -> Result<Stmt, String> {
        self.skip_nls();
        let Some(t) = self.peek().cloned() else { return Ok(Stmt::Empty) };
        match t {
            Tok::Semi => { self.pos += 1; Ok(Stmt::Empty) }
            Tok::LBrace => self.parse_block(),
            Tok::Kw("if") => {
                self.pos += 1;
                self.expect(&Tok::LParen)?;
                let cond = self.parse_expr(true, true)?;
                self.expect(&Tok::RParen)?;
                self.skip_nls();
                let tb = self.parse_stmt()?;
                self.skip_seps();
                let fb = if self.peek() == Some(&Tok::Kw("else")) {
                    self.pos += 1;
                    self.skip_nls();
                    Some(Box::new(self.parse_stmt()?))
                } else {
                    None
                };
                Ok(Stmt::If(cond, Box::new(tb), fb))
            }
            Tok::Kw("while") => {
                self.pos += 1;
                self.expect(&Tok::LParen)?;
                let cond = self.parse_expr(true, true)?;
                self.expect(&Tok::RParen)?;
                self.skip_nls();
                Ok(Stmt::While(cond, Box::new(self.parse_stmt()?)))
            }
            Tok::Kw("do") => {
                self.pos += 1;
                self.skip_nls();
                let body = self.parse_stmt()?;
                self.skip_seps();
                self.expect(&Tok::Kw("while"))?;
                self.expect(&Tok::LParen)?;
                let cond = self.parse_expr(true, true)?;
                self.expect(&Tok::RParen)?;
                self.eat_term();
                Ok(Stmt::DoWhile(Box::new(body), cond))
            }
            Tok::Kw("for") => {
                self.pos += 1;
                self.expect(&Tok::LParen)?;
                if let Some(Tok::Ident(var)) = self.peek().cloned()
                    && self.peek_at(1) == Some(&Tok::Kw("in"))
                {
                    self.pos += 2;
                    let arr = self.parse_array_lval()?;
                    self.expect(&Tok::RParen)?;
                    self.skip_nls();
                    return Ok(Stmt::ForIn { var, arr, body: Box::new(self.parse_stmt()?) });
                }
                let init = if self.peek() == Some(&Tok::Semi) {
                    None
                } else {
                    Some(Box::new(self.parse_simple_stmt()?))
                };
                self.expect(&Tok::Semi)?;
                self.skip_nls();
                let cond = if self.peek() == Some(&Tok::Semi) {
                    None
                } else {
                    Some(self.parse_expr(true, true)?)
                };
                self.expect(&Tok::Semi)?;
                self.skip_nls();
                let step = if self.peek() == Some(&Tok::RParen) {
                    None
                } else {
                    Some(Box::new(self.parse_simple_stmt()?))
                };
                self.expect(&Tok::RParen)?;
                self.skip_nls();
                Ok(Stmt::For(init, cond, step, Box::new(self.parse_stmt()?)))
            }
            Tok::Kw("switch") => {
                self.pos += 1;
                self.expect(&Tok::LParen)?;
                let expr = self.parse_expr(true, true)?;
                self.expect(&Tok::RParen)?;
                self.skip_nls();
                self.expect(&Tok::LBrace)?;
                let mut arms = Vec::new();
                loop {
                    self.skip_seps();
                    if self.peek() == Some(&Tok::RBrace) {
                        self.pos += 1;
                        break;
                    }
                    let mut cases = Vec::new();
                    while matches!(self.peek(), Some(Tok::Kw("case" | "default"))) {
                        if self.peek() == Some(&Tok::Kw("case")) {
                            self.pos += 1;
                            cases.push(SwitchCase::Val(self.parse_expr(true, true)?));
                        } else {
                            self.pos += 1;
                            cases.push(SwitchCase::Default);
                        }
                        self.expect(&Tok::Colon)?;
                        self.skip_seps();
                    }
                    if cases.is_empty() {
                        return Err(format!("line {}: expected case or default in switch", self.line()));
                    }
                    let mut stmts = Vec::new();
                    while !matches!(self.peek(), None | Some(Tok::RBrace | Tok::Kw("case" | "default"))) {
                        stmts.push(self.parse_stmt()?);
                        self.skip_seps();
                    }
                    arms.push((cases, stmts));
                }
                Ok(Stmt::Switch { expr, arms })
            }
            Tok::Kw("break") => { self.pos += 1; self.eat_term(); Ok(Stmt::Break) }
            Tok::Kw("continue") => { self.pos += 1; self.eat_term(); Ok(Stmt::Continue) }
            Tok::Kw("next") => { self.pos += 1; self.eat_term(); Ok(Stmt::Next) }
            Tok::Kw("nextfile") => { self.pos += 1; self.eat_term(); Ok(Stmt::Nextfile) }
            Tok::Kw("exit") => {
                self.pos += 1;
                let e = if self.at_stmt_end() { None } else { Some(self.parse_expr(true, true)?) };
                self.eat_term();
                Ok(Stmt::Exit(e))
            }
            Tok::Kw("return") => {
                self.pos += 1;
                let e = if self.at_stmt_end() { None } else { Some(self.parse_expr(true, true)?) };
                self.eat_term();
                Ok(Stmt::Return(e))
            }
            _ => {
                let s = self.parse_simple_stmt()?;
                self.eat_term();
                Ok(s)
            }
        }
    }

    fn at_stmt_end(&self) -> bool {
        matches!(self.peek(), None | Some(Tok::Newline | Tok::Semi | Tok::RBrace))
    }

    fn parse_simple_stmt(&mut self) -> Result<Stmt, String> {
        match self.peek() {
            Some(Tok::Kw("delete")) => {
                self.pos += 1;
                let Some(Tok::Ident(name)) = self.peek().cloned() else {
                    return Err(format!("line {}: expected array name after delete", self.line()));
                };
                self.pos += 1;
                let mut indices = Vec::new();
                while self.peek() == Some(&Tok::LBrack) {
                    indices.push(self.parse_subscript()?);
                }
                Ok(Stmt::Delete { name, indices })
            }
            Some(Tok::Kw("print" | "printf")) => {
                let is_printf = self.peek() == Some(&Tok::Kw("printf"));
                self.pos += 1;
                let mut args = Vec::new();
                let paren_call = self.peek() == Some(&Tok::LParen) && self.is_print_paren_list();
                if paren_call {
                    self.pos += 1;
                    if self.peek() != Some(&Tok::RParen) {
                        loop {
                            self.skip_nls();
                            args.push(self.parse_expr(true, true)?);
                            if self.peek() == Some(&Tok::Comma) {
                                self.pos += 1;
                            } else {
                                break;
                            }
                        }
                    }
                    self.expect(&Tok::RParen)?;
                } else if !self.at_stmt_end() && !matches!(self.peek(), Some(Tok::Gt | Tok::Append | Tok::Pipe | Tok::TwoWayPipe)) {
                    loop {
                        args.push(self.parse_expr(false, true)?);
                        if self.peek() == Some(&Tok::Comma) {
                            self.pos += 1;
                            self.skip_nls();
                        } else {
                            break;
                        }
                    }
                }
                let redir = match self.peek() {
                    Some(Tok::Gt) => {
                        self.pos += 1;
                        Some(Redir::Trunc(Box::new(self.parse_expr(true, true)?)))
                    }
                    Some(Tok::Append) => {
                        self.pos += 1;
                        Some(Redir::Append(Box::new(self.parse_expr(true, true)?)))
                    }
                    Some(Tok::Pipe | Tok::TwoWayPipe) => {
                        self.pos += 1;
                        Some(Redir::Pipe(Box::new(self.parse_expr(true, true)?)))
                    }
                    _ => None,
                };
                if is_printf && args.is_empty() {
                    return Err(format!("line {}: printf requires at least one argument", self.line()));
                }
                Ok(Stmt::Print { is_printf, args, redir })
            }
            _ => Ok(Stmt::Expr(self.parse_expr(true, true)?)),
        }
    }

    /// Distinguish `print (a, b)` argument list from `print (a > b) + 1` expression.
    fn is_print_paren_list(&self) -> bool {
        let mut depth = 0i32;
        let mut has_top_comma = false;
        let mut k = self.pos;
        while k < self.toks.len() {
            match self.toks[k].0 {
                Tok::LParen => depth += 1,
                Tok::RParen => {
                    depth -= 1;
                    if depth == 0 {
                        let next = self.toks.get(k + 1).map(|(t, _)| t);
                        return has_top_comma
                            || matches!(
                                next,
                                None
                                    | Some(
                                        Tok::Newline
                                            | Tok::Semi
                                            | Tok::RBrace
                                            | Tok::Gt
                                            | Tok::Append
                                            | Tok::Pipe
                                            | Tok::TwoWayPipe
                                    )
                            );
                    }
                }
                Tok::Comma if depth == 1 => has_top_comma = true,
                _ => {}
            }
            k += 1;
        }
        false
    }

    fn parse_array_lval(&mut self) -> Result<Lval, String> {
        let Some(Tok::Ident(name)) = self.peek().cloned() else {
            return Err(format!("line {}: expected array identifier", self.line()));
        };
        self.pos += 1;
        let mut indices = Vec::new();
        while self.peek() == Some(&Tok::LBrack) {
            indices.push(self.parse_subscript()?);
        }
        if indices.is_empty() {
            Ok(Lval::Var(name))
        } else {
            Ok(Lval::Arr(name, indices))
        }
    }

    fn parse_subscript(&mut self) -> Result<Vec<Expr>, String> {
        self.expect(&Tok::LBrack)?;
        let mut subs = Vec::new();
        loop {
            self.skip_nls();
            subs.push(self.parse_expr(true, true)?);
            if self.peek() == Some(&Tok::Comma) {
                self.pos += 1;
            } else {
                break;
            }
        }
        self.expect(&Tok::RBrack)?;
        Ok(subs)
    }

    fn parse_expr(&mut self, allow_gt: bool, allow_in: bool) -> Result<Expr, String> {
        if self.depth >= self.max_depth {
            return Err(format!("line {}: expression nesting limit exceeded", self.line()));
        }
        self.depth += 1;
        let res = self.parse_assign(allow_gt, allow_in);
        self.depth -= 1;
        res
    }

    fn parse_assign(&mut self, allow_gt: bool, allow_in: bool) -> Result<Expr, String> {
        let lhs = self.parse_cond(allow_gt, allow_in)?;
        let op = match self.peek() {
            Some(Tok::Assign) => Some(None),
            Some(Tok::OpAssign(c)) => Some(Some(*c)),
            _ => None,
        };
        if let Some(op_ch) = op {
            let Expr::Lval(lv) = lhs else {
                return Err(format!("line {}: invalid lvalue in assignment", self.line()));
            };
            self.pos += 1;
            self.skip_nls();
            let rhs = self.parse_assign(allow_gt, allow_in)?;
            return Ok(Expr::Assign(lv, op_ch, Box::new(rhs)));
        }
        Ok(lhs)
    }

    fn parse_cond(&mut self, allow_gt: bool, allow_in: bool) -> Result<Expr, String> {
        let c = self.parse_or(allow_gt, allow_in)?;
        if self.peek() == Some(&Tok::Question) {
            self.pos += 1;
            self.skip_nls();
            let t = self.parse_expr(allow_gt, allow_in)?;
            self.expect(&Tok::Colon)?;
            self.skip_nls();
            let f = self.parse_cond(allow_gt, allow_in)?;
            return Ok(Expr::Cond(Box::new(c), Box::new(t), Box::new(f)));
        }
        Ok(c)
    }

    fn parse_or(&mut self, allow_gt: bool, allow_in: bool) -> Result<Expr, String> {
        let mut l = self.parse_and(allow_gt, allow_in)?;
        while self.peek() == Some(&Tok::OrOr) {
            self.pos += 1;
            self.skip_nls();
            l = Expr::Bin(b'|', Box::new(l), Box::new(self.parse_and(allow_gt, allow_in)?));
        }
        Ok(l)
    }

    fn parse_and(&mut self, allow_gt: bool, allow_in: bool) -> Result<Expr, String> {
        let mut l = self.parse_in(allow_gt, allow_in)?;
        while self.peek() == Some(&Tok::AndAnd) {
            self.pos += 1;
            self.skip_nls();
            l = Expr::Bin(b'&', Box::new(l), Box::new(self.parse_in(allow_gt, allow_in)?));
        }
        Ok(l)
    }

    fn parse_in(&mut self, allow_gt: bool, allow_in: bool) -> Result<Expr, String> {
        // Handle `(k1, k2, ...) in arr`
        if allow_in && self.peek() == Some(&Tok::LParen) && let Some((keys, after_paren)) = self.try_parse_tuple_in() {
            self.pos = after_paren + 1; // skip `in`
            let arr_lval = self.parse_array_lval()?;
            let mut e = Expr::InArray { keys, arr_lval };
            while allow_in && self.peek() == Some(&Tok::Kw("in")) {
                self.pos += 1;
                e = Expr::InArray { keys: vec![e], arr_lval: self.parse_array_lval()? };
            }
            return Ok(e);
        }
        let mut l = self.parse_match(allow_gt)?;
        while allow_in && self.peek() == Some(&Tok::Kw("in")) {
            self.pos += 1;
            let arr_lval = self.parse_array_lval()?;
            l = Expr::InArray { keys: vec![l], arr_lval };
        }
        Ok(l)
    }

    fn try_parse_tuple_in(&self) -> Option<(Vec<Expr>, usize)> {
        let mut sub = Parser {
            toks: self.toks,
            pos: self.pos + 1,
            depth: self.depth,
            max_depth: self.max_depth,
        };
        let mut keys = Vec::new();
        loop {
            sub.skip_nls();
            keys.push(sub.parse_expr(true, false).ok()?);
            if sub.peek() == Some(&Tok::Comma) {
                sub.pos += 1;
            } else {
                break;
            }
        }
        if keys.len() >= 2 && sub.peek() == Some(&Tok::RParen) {
            sub.pos += 1;
            if sub.peek() == Some(&Tok::Kw("in")) {
                return Some((keys, sub.pos));
            }
        }
        None
    }

    fn parse_match(&mut self, allow_gt: bool) -> Result<Expr, String> {
        let mut l = self.parse_rel(allow_gt)?;
        while matches!(self.peek(), Some(Tok::Tilde | Tok::NotTilde)) {
            let negated = self.peek() == Some(&Tok::NotTilde);
            self.pos += 1;
            self.skip_nls();
            let pat = self.parse_rel(allow_gt)?;
            l = Expr::Match { expr: Box::new(l), pat: Box::new(pat), negated };
        }
        Ok(l)
    }

    fn parse_rel(&mut self, allow_gt: bool) -> Result<Expr, String> {
        let l = self.parse_pipe_getline(allow_gt)?;
        let op = match self.peek() {
            Some(Tok::Eq) => Some(b'='),
            Some(Tok::Ne) => Some(b'!'),
            Some(Tok::Lt) => Some(b'<'),
            Some(Tok::Le) => Some(b'['),
            Some(Tok::Ge) => Some(b']'),
            Some(Tok::Gt) if allow_gt => Some(b'>'),
            _ => None,
        };
        if let Some(c) = op {
            self.pos += 1;
            self.skip_nls();
            return Ok(Expr::Bin(c, Box::new(l), Box::new(self.parse_pipe_getline(allow_gt)?)));
        }
        Ok(l)
    }

    fn parse_pipe_getline(&mut self, allow_gt: bool) -> Result<Expr, String> {
        let first = self.parse_concat(allow_gt)?;
        if allow_gt
            && matches!(self.peek(), Some(Tok::Pipe | Tok::TwoWayPipe))
            && self.peek_at(1) == Some(&Tok::Kw("getline"))
        {
            self.pos += 2;
            let target = if self.can_start_lval_for_getline() {
                Some(self.parse_getline_target()?)
            } else {
                None
            };
            return Ok(Expr::Getline { target, source: GetlineSrc::Pipe(Box::new(first)) });
        }
        Ok(first)
    }

    fn parse_concat(&mut self, allow_gt: bool) -> Result<Expr, String> {
        let first = self.parse_add()?;
        if !self.can_start_concat_term(allow_gt) {
            return Ok(first);
        }
        let mut parts = vec![first];
        while self.can_start_concat_term(allow_gt) {
            parts.push(self.parse_add()?);
        }
        Ok(Expr::Concat(parts))
    }

    fn can_start_concat_term(&self, allow_gt: bool) -> bool {
        let _ = allow_gt;
        matches!(
            self.peek(),
            Some(
                Tok::Num(_)
                    | Tok::Str(_)
                    | Tok::Regex(_)
                    | Tok::TypedRegex(_)
                    | Tok::Ident(_)
                    | Tok::LParen
                    | Tok::Dollar
                    | Tok::Bang
                    | Tok::PlusPlus
                    | Tok::MinusMinus
                    | Tok::Kw("getline")
            )
        )
    }

    fn parse_add(&mut self) -> Result<Expr, String> {
        let mut l = self.parse_mul()?;
        while let Some(op) = match self.peek() {
            Some(Tok::Plus) => Some(b'+'),
            Some(Tok::Minus) => Some(b'-'),
            _ => None,
        } {
            self.pos += 1;
            self.skip_nls();
            l = Expr::Bin(op, Box::new(l), Box::new(self.parse_mul()?));
        }
        Ok(l)
    }

    fn parse_mul(&mut self) -> Result<Expr, String> {
        let mut l = self.parse_unary()?;
        while let Some(op) = match self.peek() {
            Some(Tok::Star) => Some(b'*'),
            Some(Tok::Slash) => Some(b'/'),
            Some(Tok::Percent) => Some(b'%'),
            _ => None,
        } {
            self.pos += 1;
            self.skip_nls();
            l = Expr::Bin(op, Box::new(l), Box::new(self.parse_unary()?));
        }
        Ok(l)
    }

    fn parse_unary(&mut self) -> Result<Expr, String> {
        match self.peek() {
            Some(Tok::Plus | Tok::Minus | Tok::Bang) => {
                if self.depth >= self.max_depth {
                    return Err(format!("line {}: expression nesting limit exceeded", self.line()));
                }
                let op = match self.peek() {
                    Some(Tok::Plus) => b'+',
                    Some(Tok::Minus) => b'-',
                    _ => b'!',
                };
                self.pos += 1;
                self.depth += 1;
                let inner = self.parse_unary();
                self.depth -= 1;
                Ok(Expr::Unary(op, Box::new(inner?)))
            }
            _ => self.parse_pow(),
        }
    }

    fn parse_pow(&mut self) -> Result<Expr, String> {
        let base = self.parse_pre_inc()?;
        if self.peek() == Some(&Tok::Caret) {
            self.pos += 1;
            self.skip_nls();
            return Ok(Expr::Bin(b'^', Box::new(base), Box::new(self.parse_unary()?)));
        }
        Ok(base)
    }

    fn parse_pre_inc(&mut self) -> Result<Expr, String> {
        if matches!(self.peek(), Some(Tok::PlusPlus | Tok::MinusMinus)) {
            let inc = self.peek() == Some(&Tok::PlusPlus);
            self.pos += 1;
            let inner = self.parse_pre_inc()?;
            let Expr::Lval(lval) = inner else {
                return Err(format!("line {}: invalid operand for ++/--", self.line()));
            };
            return Ok(Expr::IncDec { lval, inc, post: false });
        }
        self.parse_field_or_post()
    }

    fn parse_dollar_arg(&mut self) -> Result<Expr, String> {
        if self.peek() == Some(&Tok::Dollar) {
            return self.parse_dollar_expr();
        }
        if matches!(self.peek(), Some(Tok::PlusPlus | Tok::MinusMinus)) {
            let inc = self.peek() == Some(&Tok::PlusPlus);
            self.pos += 1;
            let inner = self.parse_dollar_arg()?;
            let Expr::Lval(lval) = inner else {
                return Err(format!("line {}: invalid operand for ++/--", self.line()));
            };
            return Ok(Expr::IncDec { lval, inc, post: false });
        }
        self.parse_primary()
    }

    fn parse_dollar_expr(&mut self) -> Result<Expr, String> {
        if self.depth >= self.max_depth {
            return Err(format!("line {}: expression nesting limit exceeded", self.line()));
        }
        self.pos += 1;
        self.depth += 1;
        let inner = self.parse_dollar_arg();
        self.depth -= 1;
        let lval = Lval::Field(Box::new(inner?));
        if matches!(self.peek(), Some(Tok::PlusPlus | Tok::MinusMinus)) {
            let inc = self.peek() == Some(&Tok::PlusPlus);
            self.pos += 1;
            return Ok(Expr::IncDec { lval, inc, post: true });
        }
        Ok(Expr::Lval(lval))
    }

    fn parse_field_or_post(&mut self) -> Result<Expr, String> {
        if self.peek() == Some(&Tok::Dollar) {
            return self.parse_dollar_expr();
        }
        let expr = self.parse_primary()?;
        if matches!(self.peek(), Some(Tok::PlusPlus | Tok::MinusMinus)) {
            let inc = self.peek() == Some(&Tok::PlusPlus);
            self.pos += 1;
            let Expr::Lval(lval) = expr else {
                return Err(format!("line {}: invalid operand for postfix ++/--", self.line()));
            };
            return Ok(Expr::IncDec { lval, inc, post: true });
        }
        Ok(expr)
    }

    fn can_start_lval_for_getline(&self) -> bool {
        matches!(self.peek(), Some(Tok::Ident(_) | Tok::Dollar))
    }

    fn parse_getline_target(&mut self) -> Result<Lval, String> {
        if self.peek() == Some(&Tok::Dollar) {
            self.pos += 1;
            return Ok(Lval::Field(Box::new(self.parse_primary()?)));
        }
        self.parse_array_lval()
    }

    fn parse_primary(&mut self) -> Result<Expr, String> {
        let Some(t) = self.peek().cloned() else {
            return Err(format!("line {}: unexpected end of expression", self.line()));
        };
        match t {
            Tok::Num(n) => { self.pos += 1; Ok(Expr::Num(n)) }
            Tok::Str(s) => { self.pos += 1; Ok(Expr::Str(s)) }
            Tok::Regex(r) => { self.pos += 1; Ok(Expr::RegexLit(r)) }
            Tok::TypedRegex(r) => { self.pos += 1; Ok(Expr::TypedRegex(r)) }
            Tok::Kw("getline") => {
                self.pos += 1;
                let target = if self.can_start_lval_for_getline() {
                    Some(self.parse_getline_target()?)
                } else {
                    None
                };
                let source = if self.peek() == Some(&Tok::Lt) {
                    self.pos += 1;
                    GetlineSrc::File(Box::new(self.parse_primary()?))
                } else {
                    GetlineSrc::Current
                };
                Ok(Expr::Getline { target, source })
            }
            Tok::LParen => {
                self.pos += 1;
                self.skip_nls();
                let e = self.parse_expr(true, true)?;
                self.expect(&Tok::RParen)?;
                Ok(e)
            }
            Tok::Ident(name) => {
                self.pos += 1;
                if self.peek() == Some(&Tok::LParen) {
                    self.pos += 1;
                    let mut args = Vec::new();
                    self.skip_nls();
                    if self.peek() != Some(&Tok::RParen) {
                        loop {
                            self.skip_nls();
                            args.push(self.parse_expr(true, true)?);
                            self.skip_nls();
                            if self.peek() == Some(&Tok::Comma) {
                                self.pos += 1;
                            } else {
                                break;
                            }
                        }
                    }
                    self.expect(&Tok::RParen)?;
                    Ok(Expr::Call(name, args))
                } else if self.peek() == Some(&Tok::LBrack) {
                    let mut indices = Vec::new();
                    while self.peek() == Some(&Tok::LBrack) {
                        indices.push(self.parse_subscript()?);
                    }
                    Ok(Expr::Lval(Lval::Arr(name, indices)))
                } else {
                    Ok(Expr::Lval(Lval::Var(name)))
                }
            }
            _ => Err(format!("line {}: unexpected token in expression", self.line())),
        }
    }
}

fn is_builtin_special_var(s: &str) -> bool {
    matches!(
        s,
        "ARGC" | "ARGV" | "CONVFMT" | "ENVIRON" | "ERRNO" | "FIELDWIDTHS" | "FILENAME"
            | "FNR" | "FPAT" | "FS" | "IGNORECASE" | "NF" | "NR" | "OFMT" | "OFS" | "ORS"
            | "RLENGTH" | "RS" | "RSTART" | "RT" | "SUBSEP"
    )
}

// --- Time helpers (systime / strftime / mktime) ---

const WEEKDAY_ABBR: [&[u8]; 7] = [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];
const WEEKDAY_FULL: [&[u8]; 7] = [
    b"Sunday", b"Monday", b"Tuesday", b"Wednesday", b"Thursday", b"Friday", b"Saturday",
];
const MONTH_FULL: [&[u8]; 12] = [
    b"January", b"February", b"March", b"April", b"May", b"June",
    b"July", b"August", b"September", b"October", b"November", b"December",
];

fn strftime_awk(fmt: &[u8], ts: i64) -> Vec<u8> {
    let (year, month, day, hour, min, sec) = unix_to_ymd_hms_utc(ts);
    let days = ts.div_euclid(86_400);
    let wday = (days + 4).rem_euclid(7) as usize; // 1970-01-01 = Thu (4)
    let yday_start = days_from_civil(year, 1, 1);
    let yday = (days - yday_start + 1).clamp(1, 366);
    let mut out = Vec::with_capacity(fmt.len() + 16);
    let mut i = 0usize;
    while i < fmt.len() {
        if fmt[i] != b'%' || i + 1 >= fmt.len() {
            out.push(fmt[i]);
            i += 1;
            continue;
        }
        let ch = fmt[i + 1];
        i += 2;
        match ch {
            b'%' => out.push(b'%'),
            b'n' => out.push(b'\n'),
            b't' => out.push(b'\t'),
            b'Y' => out.extend_from_slice(format!("{year:04}").as_bytes()),
            b'y' => out.extend_from_slice(format!("{:02}", year.rem_euclid(100)).as_bytes()),
            b'C' => out.extend_from_slice(format!("{:02}", year.div_euclid(100)).as_bytes()),
            b'm' => out.extend_from_slice(format!("{month:02}").as_bytes()),
            b'd' => out.extend_from_slice(format!("{day:02}").as_bytes()),
            b'e' => out.extend_from_slice(format!("{day:2}").as_bytes()),
            b'H' => out.extend_from_slice(format!("{hour:02}").as_bytes()),
            b'I' => {
                let h12 = match hour % 12 { 0 => 12, h => h };
                out.extend_from_slice(format!("{h12:02}").as_bytes());
            }
            b'M' => out.extend_from_slice(format!("{min:02}").as_bytes()),
            b'S' => out.extend_from_slice(format!("{sec:02}").as_bytes()),
            b'p' => out.extend_from_slice(if hour < 12 { b"AM" } else { b"PM" }),
            b'P' => out.extend_from_slice(if hour < 12 { b"am" } else { b"pm" }),
            b'a' => out.extend_from_slice(WEEKDAY_ABBR[wday]),
            b'A' => out.extend_from_slice(WEEKDAY_FULL[wday]),
            b'b' | b'h' => out.extend_from_slice(MONTH_ABBR[(month as usize).saturating_sub(1).min(11)]),
            b'B' => out.extend_from_slice(MONTH_FULL[(month as usize).saturating_sub(1).min(11)]),
            b'j' => out.extend_from_slice(format!("{yday:03}").as_bytes()),
            b'w' => out.extend_from_slice(format!("{wday}").as_bytes()),
            b'u' => out.extend_from_slice(format!("{}", if wday == 0 { 7 } else { wday }).as_bytes()),
            b's' => out.extend_from_slice(format!("{ts}").as_bytes()),
            b'F' => out.extend_from_slice(format!("{year:04}-{month:02}-{day:02}").as_bytes()),
            b'T' => out.extend_from_slice(format!("{hour:02}:{min:02}:{sec:02}").as_bytes()),
            b'R' => out.extend_from_slice(format!("{hour:02}:{min:02}").as_bytes()),
            b'D' => out.extend_from_slice(format!("{month:02}/{day:02}/{:02}", year.rem_euclid(100)).as_bytes()),
            b'c' => {
                let wd = core::str::from_utf8(WEEKDAY_ABBR[wday]).unwrap_or("Thu");
                let mo = core::str::from_utf8(MONTH_ABBR[(month as usize).saturating_sub(1).min(11)]).unwrap_or("Jan");
                out.extend_from_slice(format!("{wd} {mo} {day:2} {hour:02}:{min:02}:{sec:02} {year:04}").as_bytes());
            }
            b'Z' => out.extend_from_slice(b"UTC"),
            b'z' => out.extend_from_slice(b"+0000"),
            other => { out.push(b'%'); out.push(other); }
        }
    }
    out
}

fn mktime_awk(spec: &[u8]) -> i64 {
    let Ok(s) = core::str::from_utf8(spec) else { return -1 };
    let nums: Vec<i64> = s
        .split_ascii_whitespace()
        .filter_map(|p| p.parse::<i64>().ok())
        .collect();
    if nums.len() < 6 {
        return -1;
    }
    let (y, m, d, hh, mm, ss) = (nums[0], nums[1], nums[2], nums[3], nums[4], nums[5]);
    // Normalize month overflow/underflow into years
    let adj_m = m - 1;
    let norm_y = y + adj_m.div_euclid(12);
    let norm_m = (adj_m.rem_euclid(12) + 1) as u32;
    let base_days = days_from_civil(norm_y, i64::from(norm_m), 1) + (d - 1);
    base_days * 86_400 + hh * 3600 + mm * 60 + ss
}

// --- Execution VM ---

#[derive(Clone)]
enum SymSlot {
    Unbound,
    Scalar(Val),
    Array(usize),
}

struct Frame {
    locals: BTreeMap<String, SymSlot>,
}

struct InputBuffer {
    data: Vec<u8>,
    pos: usize,
}

enum Flow {
    None,
    Break,
    Continue,
    Next,
    Nextfile,
    Return(Val),
    Exit(i32),
}

enum LvalAddr {
    Var(String),
    Field(i64),
    ArrElem(usize, Vec<u8>),
}

#[derive(Clone, Copy)]
struct FilePosition {
    dev: u64,
    ino: u64,
    offset: i64,
}

#[derive(Clone, Copy)]
enum OutputHandle {
    Open(i32),
    Parked(FilePosition),
}

struct OutputFile {
    handle: OutputHandle,
    append: bool,
    pending: Vec<u8>,
}

impl OutputFile {
    fn flush(&mut self, sys: &mut dyn Sys, close: bool) -> Result<(), i32> {
        let OutputHandle::Open(fd) = self.handle else { return Ok(()) };
        let bytes = core::mem::take(&mut self.pending);
        let written = if bytes.is_empty() { Ok(()) } else { sys.write_fd(fd, &bytes) };
        if close { written.and(sys.close_fd(fd)) } else { written }
    }

    // Only seekable regular files can release their descriptor under fd pressure.
    fn park(&mut self, sys: &mut dyn Sys) -> Result<bool, i32> {
        let OutputHandle::Open(fd) = self.handle else { return Ok(false) };
        let st = sys.fstat_fd(fd)?;
        if st.mode & 0o170000 != 0o100000 {
            return Ok(false);
        }
        self.flush(sys, false)?;
        let offset = sys.lseek_cur(fd)?;
        self.handle = OutputHandle::Parked(FilePosition { dev: st.dev, ino: st.ino, offset });
        sys.close_fd(fd)?;
        Ok(true)
    }
}

fn output_error(path: &[u8], errno: i32) -> String {
    format!("cannot write file `{}' (errno {errno})", String::from_utf8_lossy(path))
}

struct AwkVm<'a> {
    sys: &'a mut dyn Sys,
    locale: LocaleKind,
    byte_mode: bool,
    number_syntax: NumberSyntax,
    sandbox_mode: bool,
    allowed_in_files: BTreeSet<Vec<u8>>,
    globals: BTreeMap<String, SymSlot>,
    arrays: Vec<BTreeMap<Vec<u8>, ArrayElem>>,
    frames: Vec<Frame>,
    funcs: BTreeMap<String, FuncDef>,
    record: Vec<u8>,
    fields: Vec<Val>,
    fields_dirty_from_rec: bool,
    nr: i64,
    fnr: i64,
    nf: usize,
    re_cache: BTreeMap<(Vec<u8>, bool), CompiledRegex>,
    rng_state: u64,
    last_seed: u64,
    stdout_buf: Vec<u8>,
    out_files: Vec<(Vec<u8>, OutputFile)>,
    out_pipes: BTreeMap<Vec<u8>, Vec<u8>>,         // cmd -> buffered_stdin
    in_files: BTreeMap<Vec<u8>, InputBuffer>,
    in_pipes: BTreeMap<Vec<u8>, InputBuffer>,
    cur_input: Option<InputBuffer>,
    eval_depth: usize,
    max_depth: usize,
    max_item_bytes: usize,
    steps: u64,
    max_steps: u64,
    fatal: Option<String>,
}

impl<'a> AwkVm<'a> {
    fn alloc_array(&mut self) -> usize {
        let id = self.arrays.len();
        self.arrays.push(BTreeMap::new());
        id
    }

    fn lookup_slot(&self, name: &str) -> Option<&SymSlot> {
        if let Some(top) = self.frames.last()
            && let Some(s) = top.locals.get(name)
        {
            return Some(s);
        }
        self.globals.get(name)
    }

    fn get_scalar(&self, name: &str) -> Val {
        match name {
            "NR" => return Val::Num(self.nr as f64),
            "FNR" => return Val::Num(self.fnr as f64),
            "NF" => return Val::Num(self.nf as f64),
            _ => {}
        }
        match self.lookup_slot(name) {
            Some(SymSlot::Scalar(v)) => v.clone(),
            Some(SymSlot::Array(_)) => Val::Uninit,
            _ => Val::Uninit,
        }
    }

    fn set_scalar(&mut self, name: &str, val: Val) -> Result<(), String> {
        match name {
            "NR" => { self.nr = trunc_f64(val.to_f64(self.number_syntax)) as i64; return Ok(()); }
            "FNR" => { self.fnr = trunc_f64(val.to_f64(self.number_syntax)) as i64; return Ok(()); }
            "NF" => {
                self.ensure_fields_split();
                let new_nf = (trunc_f64(val.to_f64(self.number_syntax)).max(0.0) as usize).min(1_000_000);
                if new_nf < self.fields.len() {
                    self.fields.truncate(new_nf);
                } else {
                    while self.fields.len() < new_nf {
                        self.fields.push(Val::Str(Vec::new()));
                    }
                }
                self.nf = new_nf;
                self.rebuild_record();
                return Ok(());
            }
            _ => {}
        }
        if let Some(top) = self.frames.last_mut()
            && let Some(slot) = top.locals.get_mut(name)
        {
            if matches!(slot, SymSlot::Array(_)) {
                return Err(format!("attempt to use array `{name}' in a scalar context"));
            }
            *slot = SymSlot::Scalar(val);
            return Ok(());
        }
        if let Some(SymSlot::Array(_)) = self.globals.get(name) {
            return Err(format!("attempt to use array `{name}' in a scalar context"));
        }
        self.globals.insert(name.to_string(), SymSlot::Scalar(val));
        Ok(())
    }

    fn ensure_var_array(&mut self, name: &str) -> Result<usize, String> {
        if let Some(top) = self.frames.last()
            && top.locals.contains_key(name)
        {
            match top.locals.get(name) {
                Some(SymSlot::Array(id)) => return Ok(*id),
                Some(SymSlot::Scalar(_)) => {
                    return Err(format!("attempt to use scalar `{name}' as an array"));
                }
                Some(SymSlot::Unbound) => {
                    let id = self.alloc_array();
                    self.frames.last_mut().unwrap().locals.insert(name.to_string(), SymSlot::Array(id));
                    return Ok(id);
                }
                None => {}
            }
        }
        match self.globals.get(name) {
            Some(SymSlot::Array(id)) => Ok(*id),
            Some(SymSlot::Scalar(_)) => Err(format!("attempt to use scalar `{name}' as an array")),
            _ => {
                let id = self.alloc_array();
                self.globals.insert(name.to_string(), SymSlot::Array(id));
                Ok(id)
            }
        }
    }

    fn convfmt(&self) -> Vec<u8> {
        let v = self.get_scalar("CONVFMT").to_bytes(b"%.6g");
        if v.is_empty() { b"%.6g".to_vec() } else { v }
    }

    fn ofmt(&self) -> Vec<u8> {
        let v = self.get_scalar("OFMT").to_bytes(b"%.6g");
        if v.is_empty() { b"%.6g".to_vec() } else { v }
    }

    fn subsep(&self) -> Vec<u8> {
        match self.lookup_slot("SUBSEP") {
            Some(SymSlot::Scalar(v)) => v.to_bytes(b"%.6g"),
            _ => vec![0x1c],
        }
    }

    fn ignore_case(&self) -> bool {
        !self.number_syntax.posix && self.get_scalar("IGNORECASE").is_truthy()
    }

    fn compile_re(&mut self, pat: &[u8]) -> Result<CompiledRegex, String> {
        let icase = self.ignore_case();
        let key = (pat.to_vec(), icase);
        if let Some(re) = self.re_cache.get(&key) {
            return Ok(re.clone());
        }
        let pre = preprocess_awk_ere(pat);
        let loc = if self.byte_mode { LocaleKind::Posix } else { self.locale };
        let compiled = compile_regex_locale(&pre, RegexSyntax::PosixExtended, icase, loc)
            .map_err(|e| String::from_utf8_lossy(e).into_owned())?;
        if self.re_cache.len() > 256 {
            self.re_cache.clear();
        }
        self.re_cache.insert(key, compiled.clone());
        Ok(compiled)
    }

    fn eval_subscripts_key(&mut self, exprs: &[Expr]) -> Result<Vec<u8>, Flow> {
        let conv = self.convfmt();
        if exprs.len() == 1 {
            return Ok(self.eval_expr(&exprs[0])?.to_bytes(&conv));
        }
        let sep = self.subsep();
        let mut key = Vec::new();
        for (idx, e) in exprs.iter().enumerate() {
            if idx > 0 {
                key.extend_from_slice(&sep);
            }
            key.extend_from_slice(&self.eval_expr(e)?.to_bytes(&conv));
        }
        Ok(key)
    }

    fn resolve_array_chain(&mut self, base: &str, indices: &[Vec<Expr>], create: bool) -> Result<Option<(usize, Vec<u8>)>, Flow> {
        let mut arr_id = match self.ensure_var_array(base) {
            Ok(id) => id,
            Err(msg) => { self.fatal = Some(msg); return Err(Flow::Exit(2)); }
        };
        for seg in &indices[..indices.len() - 1] {
            let k = self.eval_subscripts_key(seg)?;
            match self.arrays[arr_id].get(&k) {
                Some(ArrayElem::SubArray(sub)) => arr_id = *sub,
                Some(ArrayElem::Scalar(_)) => {
                    self.fatal = Some(format!("attempt to use scalar element of `{base}' as an array"));
                    return Err(Flow::Exit(2));
                }
                None if create => {
                    let sub = self.alloc_array();
                    self.arrays[arr_id].insert(k, ArrayElem::SubArray(sub));
                    arr_id = sub;
                }
                None => return Ok(None),
            }
        }
        let last_key = self.eval_subscripts_key(indices.last().unwrap())?;
        Ok(Some((arr_id, last_key)))
    }

    fn resolve_array_target(&mut self, lv: &Lval, create: bool) -> Result<Option<usize>, Flow> {
        match lv {
            Lval::Var(name) => match self.ensure_var_array(name) {
                Ok(id) => Ok(Some(id)),
                Err(msg) => { self.fatal = Some(msg); Err(Flow::Exit(2)) }
            },
            Lval::Arr(name, indices) => {
                let Some((parent_id, key)) = self.resolve_array_chain(name, indices, create)? else {
                    return Ok(None);
                };
                match self.arrays[parent_id].get(&key) {
                    Some(ArrayElem::SubArray(sub)) => Ok(Some(*sub)),
                    Some(ArrayElem::Scalar(_)) => {
                        self.fatal = Some(format!("attempt to use scalar element of `{name}' as an array"));
                        Err(Flow::Exit(2))
                    }
                    None if create => {
                        let sub = self.alloc_array();
                        self.arrays[parent_id].insert(key, ArrayElem::SubArray(sub));
                        Ok(Some(sub))
                    }
                    None => Ok(None),
                }
            }
            Lval::Field(_) => {
                self.fatal = Some("attempt to use field as an array".to_string());
                Err(Flow::Exit(2))
            }
        }
    }

    // --- Record & Field splitting ---

    fn set_record(&mut self, rec: Vec<u8>) {
        self.record = rec;
        self.fields.clear();
        self.fields_dirty_from_rec = true;
        // Eagerly compute NF so NR/NF are immediately accurate
        self.ensure_fields_split();
    }

    fn ensure_fields_split(&mut self) {
        if !self.fields_dirty_from_rec {
            return;
        }
        self.fields_dirty_from_rec = false;
        let rec = self.record.clone();
        let fw = self.get_scalar("FIELDWIDTHS").to_bytes(b"%.6g");
        let fpat = self.get_scalar("FPAT").to_bytes(b"%.6g");
        let fs = self.get_scalar("FS").to_bytes(b"%.6g");
        let rs = self.get_scalar("RS").to_bytes(b"%.6g");

        let parts = if !self.number_syntax.posix && !fw.is_empty() {
            let widths: Vec<usize> = core::str::from_utf8(&fw)
                .unwrap_or("")
                .split_ascii_whitespace()
                .filter_map(|t| t.parse::<usize>().ok())
                .filter(|&w| w > 0)
                .collect();
            let mut p = Vec::new();
            let mut off = 0usize;
            for w in widths {
                if off >= rec.len() {
                    break;
                }
                let end = (off + w).min(rec.len());
                p.push(rec[off..end].to_vec());
                off = end;
            }
            p
        } else if !self.number_syntax.posix && !fpat.is_empty() {
            let mut p = Vec::new();
            if let Ok(re) = self.compile_re(&fpat) {
                let mut pos = 0usize;
                while pos <= rec.len() {
                    let Some((s, e, _)) = re.find_next_captures(&rec, pos, false) else { break };
                    if e > s {
                        p.push(rec[s..e].to_vec());
                        pos = e;
                    } else {
                        pos = e + 1;
                    }
                }
            }
            p
        } else {
            self.split_bytes(&rec, &fs, rs.is_empty(), None)
        };

        let syntax = self.number_syntax;
        self.fields = parts.into_iter().map(|b| make_strnum(b, syntax)).collect();
        self.nf = self.fields.len();
    }

    fn split_bytes(
        &mut self,
        s: &[u8],
        fs: &[u8],
        paragraph_rs: bool,
        mut seps_out: Option<&mut Vec<Vec<u8>>>,
    ) -> Vec<Vec<u8>> {
        if s.is_empty() {
            return Vec::new();
        }
        if fs.is_empty() {
            let mut out = Vec::new();
            let mut pos = 0usize;
            while pos < s.len() {
                let l = if !self.byte_mode && self.locale == LocaleKind::Utf8 {
                    decode_utf8_char(&s[pos..]).map_or(1, |(_, len)| len)
                } else {
                    1
                };
                out.push(s[pos..pos + l].to_vec());
                if let Some(ref mut sp) = seps_out && pos + l < s.len() {
                    sp.push(Vec::new());
                }
                pos += l;
            }
            return out;
        }
        if fs == b" " {
            let is_ws = |b: u8| b == b' ' || b == b'\t' || b == b'\n';
            let mut out = Vec::new();
            let mut i = 0usize;
            while i < s.len() && is_ws(s[i]) {
                i += 1;
            }
            while i < s.len() {
                let st = i;
                while i < s.len() && !is_ws(s[i]) {
                    i += 1;
                }
                out.push(s[st..i].to_vec());
                let sep_st = i;
                while i < s.len() && is_ws(s[i]) {
                    i += 1;
                }
                if i < s.len() && let Some(ref mut sp) = seps_out {
                    sp.push(s[sep_st..i].to_vec());
                }
            }
            return out;
        }
        if fs.len() == 1 && !paragraph_rs {
            let delim = fs[0];
            let mut out = Vec::new();
            let mut start = 0usize;
            for (idx, &b) in s.iter().enumerate() {
                if b == delim {
                    out.push(s[start..idx].to_vec());
                    if let Some(ref mut sp) = seps_out {
                        sp.push(vec![delim]);
                    }
                    start = idx + 1;
                }
            }
            out.push(s[start..].to_vec());
            return out;
        }
        let eff_pat = if fs.len() == 1 && paragraph_rs {
            let mut p = Vec::from(b"[\n".as_slice());
            if matches!(fs[0], b']' | b'\\' | b'^' | b'-') {
                p.push(b'\\');
            }
            p.push(fs[0]);
            p.push(b']');
            p
        } else {
            fs.to_vec()
        };
        let Ok(re) = self.compile_re(&eff_pat) else {
            return vec![s.to_vec()];
        };
        let mut out = Vec::new();
        let mut pos = 0usize;
        let mut search = 0usize;
        while search <= s.len() {
            let Some((ms, me, _)) = re.find_next_captures(s, search, false) else { break };
            if me == ms {
                if search < s.len() {
                    search += 1;
                    continue;
                } else {
                    break;
                }
            }
            out.push(s[pos..ms].to_vec());
            if let Some(ref mut sp) = seps_out {
                sp.push(s[ms..me].to_vec());
            }
            pos = me;
            search = me;
        }
        out.push(s[pos..].to_vec());
        out
    }

    fn rebuild_record(&mut self) {
        let ofs = self.get_scalar("OFS").to_bytes(b"%.6g");
        let conv = self.convfmt();
        let mut rec = Vec::new();
        for (i, f) in self.fields.iter().enumerate() {
            if i > 0 {
                rec.extend_from_slice(&ofs);
            }
            rec.extend_from_slice(&f.to_bytes(&conv));
        }
        self.record = rec;
    }

    fn get_field(&mut self, idx: i64) -> Result<Val, Flow> {
        if idx < 0 {
            self.fatal = Some(format!("attempt to access field {idx}"));
            return Err(Flow::Exit(2));
        }
        if idx == 0 {
            return Ok(make_strnum(self.record.clone(), self.number_syntax));
        }
        self.ensure_fields_split();
        let u = (idx as usize) - 1;
        Ok(self.fields.get(u).cloned().unwrap_or(Val::Str(Vec::new())))
    }

    fn set_field(&mut self, idx: i64, val: Val) -> Result<(), Flow> {
        if idx < 0 {
            self.fatal = Some(format!("attempt to access field {idx}"));
            return Err(Flow::Exit(2));
        }
        let conv = self.convfmt();
        if idx == 0 {
            let bytes = val.to_bytes(&conv);
            self.set_record(bytes);
            return Ok(());
        }
        self.ensure_fields_split();
        let u = (idx as usize).min(1_000_000);
        while self.fields.len() < u {
            self.fields.push(Val::Str(Vec::new()));
        }
        self.fields[u - 1] = val;
        self.nf = self.fields.len();
        self.rebuild_record();
        Ok(())
    }

    fn read_record_from_buf(&mut self, buf: &mut InputBuffer) -> Option<(Vec<u8>, Vec<u8>)> {
        if buf.pos >= buf.data.len() {
            return None;
        }
        let rs = self.get_scalar("RS").to_bytes(b"%.6g");
        let data = &buf.data;
        if rs.is_empty() {
            // Paragraph mode: skip leading newlines, read until `\n\n+` or EOF
            while buf.pos < data.len() && data[buf.pos] == b'\n' {
                buf.pos += 1;
            }
            if buf.pos >= data.len() {
                return None;
            }
            let start = buf.pos;
            while buf.pos < data.len() {
                if data[buf.pos] == b'\n' && data.get(buf.pos + 1) == Some(&b'\n') {
                    let rec = data[start..buf.pos].to_vec();
                    let rt_start = buf.pos;
                    while buf.pos < data.len() && data[buf.pos] == b'\n' {
                        buf.pos += 1;
                    }
                    return Some((rec, data[rt_start..buf.pos].to_vec()));
                }
                buf.pos += 1;
            }
            let mut end = data.len();
            let mut rt = Vec::new();
            if end > start && data[end - 1] == b'\n' {
                end -= 1;
                rt.push(b'\n');
            }
            buf.pos = data.len();
            return Some((data[start..end].to_vec(), rt));
        }
        if rs.len() == 1 {
            let sep = rs[0];
            let start = buf.pos;
            if let Some(rel) = data[start..].iter().position(|&b| b == sep) {
                buf.pos = start + rel + 1;
                return Some((data[start..start + rel].to_vec(), vec![sep]));
            }
            buf.pos = data.len();
            return Some((data[start..].to_vec(), Vec::new()));
        }
        let start = buf.pos;
        if let Ok(re) = self.compile_re(&rs)
            && let Some((ms, me, _)) = re.find_next_captures(data, start, false)
            && me > ms
        {
            let rec = data[start..ms].to_vec();
            let rt = data[ms..me].to_vec();
            buf.pos = me;
            return Some((rec, rt));
        }
        let rec = data[start..].to_vec();
        buf.pos = data.len();
        Some((rec, Vec::new()))
    }

    // --- Lvalue evaluation ---

    fn eval_lval_addr(&mut self, lv: &Lval) -> Result<LvalAddr, Flow> {
        match lv {
            Lval::Var(name) => Ok(LvalAddr::Var(name.clone())),
            Lval::Field(fe) => {
                let idx = trunc_f64(self.eval_expr(fe)?.to_f64(self.number_syntax)) as i64;
                Ok(LvalAddr::Field(idx))
            }
            Lval::Arr(name, indices) => {
                let (arr_id, key) = self.resolve_array_chain(name, indices, true)?.unwrap();
                Ok(LvalAddr::ArrElem(arr_id, key))
            }
        }
    }

    fn read_value(&mut self, addr: &LvalAddr) -> Result<ArrayElem, Flow> {
        match addr {
            LvalAddr::Var(name) => match self.lookup_slot(name) {
                Some(SymSlot::Array(id)) => Ok(ArrayElem::SubArray(*id)),
                _ => Ok(ArrayElem::Scalar(self.get_scalar(name))),
            },
            LvalAddr::Field(idx) => self.get_field(*idx).map(ArrayElem::Scalar),
            LvalAddr::ArrElem(id, key) => {
                if let Some(value) = self.arrays[*id].get(key) {
                    return Ok(value.clone());
                }
                self.arrays[*id].insert(key.clone(), ArrayElem::Scalar(Val::Uninit));
                Ok(ArrayElem::Scalar(Val::Uninit))
            }
        }
    }

    fn read_addr(&mut self, addr: &LvalAddr) -> Result<Val, Flow> {
        match self.read_value(addr)? {
            ArrayElem::Scalar(v) => Ok(v),
            ArrayElem::SubArray(_) => {
                self.fatal = Some(match addr {
                    LvalAddr::Var(name) => format!("attempt to use array `{name}' in a scalar context"),
                    _ => "attempt to use subarray in a scalar context".to_string(),
                });
                Err(Flow::Exit(2))
            }
        }
    }

    fn write_addr(&mut self, addr: &LvalAddr, val: Val) -> Result<(), Flow> {
        match addr {
            LvalAddr::Var(name) => {
                if let Err(msg) = self.set_scalar(name, val) {
                    self.fatal = Some(msg);
                    return Err(Flow::Exit(2));
                }
                Ok(())
            }
            LvalAddr::Field(idx) => self.set_field(*idx, val),
            LvalAddr::ArrElem(arr_id, key) => {
                if matches!(self.arrays[*arr_id].get(key), Some(ArrayElem::SubArray(_))) {
                    self.fatal = Some("attempt to overwrite subarray with scalar".to_string());
                    return Err(Flow::Exit(2));
                }
                self.arrays[*arr_id].insert(key.clone(), ArrayElem::Scalar(val));
                Ok(())
            }
        }
    }

    fn tick(&mut self) -> Result<(), Flow> {
        self.steps += 1;
        if self.steps > self.max_steps {
            self.fatal = Some("execution step budget exceeded".to_string());
            return Err(Flow::Exit(2));
        }
        Ok(())
    }

    // --- Expression & Statement evaluation ---

    fn eval_bin_num(&self, op: u8, l: f64, r: f64) -> Result<f64, String> {
        match op {
            b'+' => Ok(l + r),
            b'-' => Ok(l - r),
            b'*' => Ok(l * r),
            b'/' => {
                if r == 0.0 { Err("division by zero attempted".to_string()) } else { Ok(l / r) }
            }
            b'%' => {
                if r == 0.0 { Err("division by zero attempted in `%'".to_string()) } else { Ok(l - trunc_f64(l / r) * r) }
            }
            b'^' => Ok(pow_f64(l, r)),
            _ => Ok(0.0),
        }
    }

    fn eval_regex_operand(&mut self, e: &Expr) -> Result<Vec<u8>, Flow> {
        match e {
            Expr::RegexLit(r) | Expr::TypedRegex(r) => Ok(r.clone()),
            other => {
                let v = self.eval_expr(other)?;
                let conv = self.convfmt();
                Ok(v.to_bytes(&conv))
            }
        }
    }

    fn eval_expr(&mut self, expr: &Expr) -> Result<Val, Flow> {
        self.with_expr_budget(|rt| rt.eval_expr_inner(expr))
    }

    fn with_expr_budget<T>(&mut self, eval: impl FnOnce(&mut Self) -> Result<T, Flow>) -> Result<T, Flow> {
        self.tick()?;
        if self.eval_depth >= self.max_depth {
            self.fatal = Some("expression nesting limit exceeded".to_string());
            return Err(Flow::Exit(2));
        }
        self.eval_depth += 1;
        let res = eval(self);
        self.eval_depth -= 1;
        res
    }

    fn eval_expr_inner(&mut self, expr: &Expr) -> Result<Val, Flow> {
        match expr {
            Expr::Num(n) => Ok(Val::Num(*n)),
            Expr::Str(s) => Ok(Val::Str(s.clone())),
            Expr::TypedRegex(r) => Ok(Val::Regex(r.clone())),
            Expr::RegexLit(r) => {
                let rec = self.record.clone();
                let re = self.compile_re(r).map_err(|m| { self.fatal = Some(m); Flow::Exit(2) })?;
                Ok(Val::Num(f64::from(u8::from(re.has_match(&rec)))))
            }
            Expr::Lval(lv) => {
                let addr = self.eval_lval_addr(lv)?;
                self.read_addr(&addr)
            }
            Expr::Assign(lv, op_opt, rhs) => {
                let addr = self.eval_lval_addr(lv)?;
                let nv = if let Some(op) = op_opt {
                    let cur = self.read_addr(&addr)?.to_f64(self.number_syntax);
                    let r = self.eval_expr(rhs)?.to_f64(self.number_syntax);
                    let n = self.eval_bin_num(*op, cur, r).map_err(|m| { self.fatal = Some(m); Flow::Exit(2) })?;
                    Val::Num(n)
                } else {
                    self.eval_expr(rhs)?
                };
                self.write_addr(&addr, nv.clone())?;
                Ok(nv)
            }
            Expr::IncDec { lval, inc, post } => {
                let addr = self.eval_lval_addr(lval)?;
                let cur_n = self.read_addr(&addr)?.to_f64(self.number_syntax);
                let next_n = if *inc { cur_n + 1.0 } else { cur_n - 1.0 };
                self.write_addr(&addr, Val::Num(next_n))?;
                Ok(Val::Num(if *post { cur_n } else { next_n }))
            }
            Expr::Unary(op, inner) => {
                let v = self.eval_expr(inner)?;
                match *op {
                    b'+' => Ok(Val::Num(v.to_f64(self.number_syntax))),
                    b'-' => Ok(Val::Num(-v.to_f64(self.number_syntax))),
                    b'!' => Ok(Val::Num(f64::from(u8::from(!v.is_truthy())))),
                    _ => Ok(Val::Num(0.0)),
                }
            }
            Expr::Bin(b'&', l, r) => {
                if !self.eval_expr(l)?.is_truthy() {
                    Ok(Val::Num(0.0))
                } else {
                    Ok(Val::Num(f64::from(u8::from(self.eval_expr(r)?.is_truthy()))))
                }
            }
            Expr::Bin(b'|', l, r) => {
                if self.eval_expr(l)?.is_truthy() {
                    Ok(Val::Num(1.0))
                } else {
                    Ok(Val::Num(f64::from(u8::from(self.eval_expr(r)?.is_truthy()))))
                }
            }
            Expr::Bin(op @ (b'=' | b'!' | b'<' | b'[' | b'>' | b']'), l, r) => {
                let lv = self.eval_expr(l)?;
                let rv = self.eval_expr(rhs_ref(r))?;
                let conv = self.convfmt();
                let ord = cmp_vals(&lv, &rv, &conv);
                let ok = match *op {
                    b'=' => ord == Some(Ordering::Equal),
                    b'!' => ord != Some(Ordering::Equal),
                    b'<' => ord == Some(Ordering::Less),
                    b'[' => matches!(ord, Some(Ordering::Less | Ordering::Equal)),
                    b'>' => ord == Some(Ordering::Greater),
                    _ => matches!(ord, Some(Ordering::Greater | Ordering::Equal)),
                };
                Ok(Val::Num(f64::from(u8::from(ok))))
            }
            Expr::Bin(op, l, r) => {
                let ln = self.eval_expr(l)?.to_f64(self.number_syntax);
                let rn = self.eval_expr(r)?.to_f64(self.number_syntax);
                let n = self.eval_bin_num(*op, ln, rn).map_err(|m| { self.fatal = Some(m); Flow::Exit(2) })?;
                Ok(Val::Num(n))
            }
            Expr::Match { expr: e, pat, negated } => {
                let s = {
                    let v = self.eval_expr(e)?;
                    v.to_bytes(&self.convfmt())
                };
                let pat_bytes = self.eval_regex_operand(pat)?;
                let re = self.compile_re(&pat_bytes).map_err(|m| { self.fatal = Some(m); Flow::Exit(2) })?;
                let hit = re.has_match(&s);
                Ok(Val::Num(f64::from(u8::from(if *negated { !hit } else { hit }))))
            }
            Expr::InArray { keys, arr_lval } => {
                let key = self.eval_subscripts_key(keys)?;
                let present = match self.resolve_array_target(arr_lval, false)? {
                    Some(id) => self.arrays[id].contains_key(&key),
                    None => false,
                };
                Ok(Val::Num(f64::from(u8::from(present))))
            }
            Expr::Cond(c, t, f) => {
                if self.eval_expr(c)?.is_truthy() {
                    self.eval_expr(t)
                } else {
                    self.eval_expr(f)
                }
            }
            Expr::Concat(parts) => {
                let mut out = Vec::new();
                for p in parts {
                    let v = self.eval_expr(p)?;
                    let conv = self.convfmt();
                    out.extend_from_slice(&v.to_bytes(&conv));
                }
                Ok(Val::Str(out))
            }
            Expr::Getline { target, source } => self.eval_getline(target.as_ref(), source),
            Expr::Call(name, args) => self.eval_call(name, args),
        }
    }

    fn eval_getline(&mut self, target: Option<&Lval>, source: &GetlineSrc) -> Result<Val, Flow> {
        let conv = self.convfmt();
        let rec_opt = match source {
            GetlineSrc::Current => {
                let mut tmp = self.cur_input.take();
                let r = tmp.as_mut().and_then(|b| self.read_record_from_buf(b));
                self.cur_input = tmp;
                if r.is_some() {
                    self.nr += 1;
                    self.fnr += 1;
                }
                r
            }
            GetlineSrc::File(fe) => {
                let path = self.eval_expr(fe)?.to_bytes(&conv);
                if self.sandbox_mode && !self.allowed_in_files.contains(&path) {
                    self.fatal = Some("opening new input file is not allowed in sandbox mode".to_string());
                    return Err(Flow::Exit(2));
                }
                if !self.in_files.contains_key(&path) {
                    let data = if path == b"-" || path == b"/dev/stdin" {
                        match read_all_stdin(self.sys) {
                            Ok(d) if d.len() <= self.max_item_bytes => d,
                            Ok(_) => {
                                self.fatal = Some("input exceeds resource budget".to_string());
                                return Err(Flow::Exit(2));
                            }
                            Err(_) => Vec::new(),
                        }
                    } else {
                        match read_awk_file_bounded(self.sys, &path, self.max_item_bytes) {
                            Ok(d) => d,
                            Err(27) => {
                                self.fatal = Some("input file exceeds resource budget".to_string());
                                return Err(Flow::Exit(2));
                            }
                            Err(errno) => {
                                let _ = self.set_scalar("ERRNO", Val::Num(f64::from(errno)));
                                return Ok(Val::Num(-1.0));
                            }
                        }
                    };
                    self.in_files.insert(path.clone(), InputBuffer { data, pos: 0 });
                }
                let mut ib = self.in_files.remove(&path).unwrap();
                let r = self.read_record_from_buf(&mut ib);
                self.in_files.insert(path, ib);
                r
            }
            GetlineSrc::Pipe(ce) => {
                if self.sandbox_mode {
                    self.fatal = Some("pipe getline is not allowed in sandbox mode".to_string());
                    return Err(Flow::Exit(2));
                }
                let cmd = self.eval_expr(ce)?.to_bytes(&conv);
                if !self.in_pipes.contains_key(&cmd) {
                    let data = match self.run_shell(&cmd, None, true) {
                        Ok((_, out, _)) if out.len() <= self.max_item_bytes => out,
                        Ok(_) => {
                            self.fatal = Some("pipe output exceeds resource budget".to_string());
                            return Err(Flow::Exit(2));
                        }
                        Err(_) if self.fatal.is_some() => return Err(Flow::Exit(2)),
                        Err(errno) => {
                            let _ = self.set_scalar("ERRNO", Val::Num(f64::from(errno)));
                            return Ok(Val::Num(-1.0));
                        }
                    };
                    self.in_pipes.insert(cmd.clone(), InputBuffer { data, pos: 0 });
                }
                let mut ib = self.in_pipes.remove(&cmd).unwrap();
                let r = self.read_record_from_buf(&mut ib);
                self.in_pipes.insert(cmd, ib);
                r
            }
        };

        let Some((rec, rt)) = rec_opt else {
            let _ = self.set_scalar("RT", Val::Str(Vec::new()));
            return Ok(Val::Num(0.0));
        };
        let _ = self.set_scalar("RT", Val::Str(rt));
        if let Some(lv) = target {
            let addr = self.eval_lval_addr(lv)?;
            let v = make_strnum(rec, self.number_syntax);
            self.write_addr(&addr, v)?;
        } else {
            self.set_record(rec);
        }
        Ok(Val::Num(1.0))
    }

    fn environ_pairs(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let Some(SymSlot::Array(id)) = self.globals.get("ENVIRON") else {
            return self.sys.env_vars();
        };
        let conv = self.convfmt();
        let mut out = Vec::new();
        for (k, elem) in &self.arrays[*id] {
            if let ArrayElem::Scalar(v) = elem {
                out.push((k.clone(), v.to_bytes(&conv)));
            }
        }
        out
    }

    fn run_shell(
        &mut self,
        cmd: &[u8],
        input: Option<&[u8]>,
        capture_stdout: bool,
    ) -> Result<(i32, Vec<u8>, Vec<u8>), i32> {
        let env = self.environ_pairs();
        let refs: Vec<_> = env.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
        self.with_file_capacity(|sys| sys.fork_exec_stdio(
            b"/bin/sh", &[b"sh", b"-c", cmd], Some(&refs), input, capture_stdout, false, None,
        ))
    }

    // --- Built-in & User Function Calls ---

    fn eval_call(&mut self, name: &str, args: &[Expr]) -> Result<Val, Flow> {
        if self.funcs.contains_key(name) {
            return self.call_user_func(name, args);
        }
        // Check that `name` isn't a local parameter/variable shadowing as a non-function
        if self.lookup_slot(name).is_some() {
            self.fatal = Some(format!("attempt to use non-function `{name}' in function call"));
            return Err(Flow::Exit(2));
        }

        let conv = self.convfmt();
        match name {
            "sin" => {
                let x = self.eval_arg_f64(args, 0)?;
                Ok(Val::Num(sin_cos_f64(x, false)))
            }
            "cos" => {
                let x = self.eval_arg_f64(args, 0)?;
                Ok(Val::Num(sin_cos_f64(x, true)))
            }
            "atan2" => {
                let y = self.eval_arg_f64(args, 0)?;
                let x = self.eval_arg_f64(args, 1)?;
                Ok(Val::Num(atan2_f64(y, x)))
            }
            "exp" => {
                let x = self.eval_arg_f64(args, 0)?;
                Ok(Val::Num(exp_f64(x)))
            }
            "log" => {
                let x = self.eval_arg_f64(args, 0)?;
                Ok(Val::Num(ln_f64(x)))
            }
            "sqrt" => {
                let x = self.eval_arg_f64(args, 0)?;
                Ok(Val::Num(sqrt_f64(x)))
            }
            "int" => {
                let x = self.eval_arg_f64(args, 0)?;
                Ok(Val::Num(trunc_f64(x)))
            }
            "rand" => {
                self.rng_state = self.rng_state.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = self.rng_state;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^= z >> 31;
                let frac = ((z >> 11) as f64) * (1.0 / ((1u64 << 53) as f64));
                Ok(Val::Num(frac))
            }
            "srand" => {
                let prev = self.last_seed;
                let seed = if args.is_empty() {
                    self.sys.clock_realtime_sec().unwrap_or(1) as u64
                } else {
                    trunc_f64(self.eval_arg_f64(args, 0)?) as i64 as u64
                };
                self.last_seed = seed;
                self.rng_state = seed ^ 0xd1b5_4a32_d192_ed03;
                Ok(Val::Num(prev as f64))
            }
            "length" => {
                let bytes = self.byte_mode || self.locale != LocaleKind::Utf8;
                let n = match args.first() {
                    None => utf8_char_count(&self.record, bytes),
                    Some(Expr::Lval(lv)) => self.with_expr_budget(|rt| {
                        let addr = rt.eval_lval_addr(lv)?;
                        match rt.read_value(&addr)? {
                            ArrayElem::SubArray(id) => Ok(rt.arrays[id].len()),
                            ArrayElem::Scalar(v) => Ok(utf8_char_count(&v.to_bytes(&conv), bytes)),
                        }
                    })?,
                    Some(expr) => utf8_char_count(&self.eval_expr(expr)?.to_bytes(&conv), bytes),
                };
                Ok(Val::Num(n as f64))
            }
            "substr" => {
                let s = self.eval_arg_bytes(args, 0)?;
                let pos_f = trunc_f64(self.eval_arg_f64(args, 1)?);
                let pos = if pos_f < 1.0 { 1usize } else { pos_f as usize };
                let max_c = if args.len() >= 3 {
                    let lf = trunc_f64(self.eval_arg_f64(args, 2)?);
                    if lf <= 0.0 { return Ok(Val::Str(Vec::new())); }
                    lf as usize
                } else {
                    usize::MAX / 2
                };
                let bm = self.byte_mode || self.locale != LocaleKind::Utf8;
                Ok(Val::Str(utf8_char_byte_span(&s, pos, max_c, bm).to_vec()))
            }
            "index" => {
                let hay = self.eval_arg_bytes(args, 0)?;
                let needle = self.eval_arg_bytes(args, 1)?;
                if needle.is_empty() {
                    return Ok(Val::Num(1.0));
                }
                let bm = self.byte_mode || self.locale != LocaleKind::Utf8;
                if let Some(byte_idx) = hay.windows(needle.len()).position(|w| w == needle.as_slice()) {
                    let cpos = utf8_char_count(&hay[..byte_idx], bm) + 1;
                    Ok(Val::Num(cpos as f64))
                } else {
                    Ok(Val::Num(0.0))
                }
            }
            "tolower" | "toupper" => {
                let s = self.eval_arg_bytes(args, 0)?;
                let upper = name == "toupper";
                if !self.byte_mode && self.locale == LocaleKind::Utf8 && let Ok(st) = core::str::from_utf8(&s) {
                    let mapped: String = if upper {
                        st.chars().flat_map(char::to_uppercase).collect()
                    } else {
                        st.chars().flat_map(char::to_lowercase).collect()
                    };
                    return Ok(Val::Str(mapped.into_bytes()));
                }
                let out: Vec<u8> = s
                    .into_iter()
                    .map(|b| if upper { b.to_ascii_uppercase() } else { b.to_ascii_lowercase() })
                    .collect();
                Ok(Val::Str(out))
            }
            "sprintf" => {
                let fmt = self.eval_arg_bytes(args, 0)?;
                let mut vals = Vec::with_capacity(args.len().saturating_sub(1));
                for a in args.iter().skip(1) {
                    vals.push(self.eval_expr(a)?);
                }
                let bm = self.byte_mode || self.locale != LocaleKind::Utf8;
                let s = format_awk_printf(&fmt, &vals, self.number_syntax, bm, self.max_item_bytes)
                    .map_err(|m| {
                        self.fatal = Some(m.to_string());
                        Flow::Exit(2)
                    })?;
                Ok(Val::Str(s))
            }
            "split" => {
                let s = self.eval_arg_bytes(args, 0)?;
                let Some(Expr::Lval(arr_lv)) = args.get(1) else {
                    self.fatal = Some("split: second argument is not an array".to_string());
                    return Err(Flow::Exit(2));
                };
                let arr_id = self.resolve_array_target(arr_lv, true)?.unwrap();
                self.arrays[arr_id].clear();
                let fs = if let Some(fse) = args.get(2) {
                    self.eval_regex_operand(fse)?
                } else {
                    self.get_scalar("FS").to_bytes(&conv)
                };
                let mut seps = Vec::new();
                let want_seps = args.len() >= 4;
                let parts = self.split_bytes(&s, &fs, false, if want_seps { Some(&mut seps) } else { None });
                let syntax = self.number_syntax;
                let n = parts.len();
                for (i, p) in parts.into_iter().enumerate() {
                    self.arrays[arr_id].insert(
                        format!("{}", i + 1).into_bytes(),
                        ArrayElem::Scalar(make_strnum(p, syntax)),
                    );
                }
                if let Some(Expr::Lval(sep_lv)) = args.get(3) {
                    let sep_id = self.resolve_array_target(sep_lv, true)?.unwrap();
                    self.arrays[sep_id].clear();
                    for (i, sp) in seps.into_iter().enumerate() {
                        self.arrays[sep_id].insert(
                            format!("{}", i + 1).into_bytes(),
                            ArrayElem::Scalar(Val::Str(sp)),
                        );
                    }
                }
                Ok(Val::Num(n as f64))
            }
            "patsplit" => {
                let s = self.eval_arg_bytes(args, 0)?;
                let Some(Expr::Lval(arr_lv)) = args.get(1) else {
                    self.fatal = Some("patsplit: second argument is not an array".to_string());
                    return Err(Flow::Exit(2));
                };
                let arr_id = self.resolve_array_target(arr_lv, true)?.unwrap();
                self.arrays[arr_id].clear();
                let pat = if let Some(pe) = args.get(2) {
                    self.eval_regex_operand(pe)?
                } else {
                    self.get_scalar("FPAT").to_bytes(&conv)
                };
                let re = self.compile_re(&pat).map_err(|m| { self.fatal = Some(m); Flow::Exit(2) })?;
                let mut pos = 0usize;
                let mut idx = 0usize;
                let mut seps = Vec::new();
                while pos <= s.len() {
                    let Some((ms, me, _)) = re.find_next_captures(&s, pos, false) else { break };
                    if me == ms {
                        pos += 1;
                        continue;
                    }
                    seps.push(s[pos..ms].to_vec());
                    idx += 1;
                    self.arrays[arr_id].insert(
                        format!("{idx}").into_bytes(),
                        ArrayElem::Scalar(make_strnum(s[ms..me].to_vec(), self.number_syntax)),
                    );
                    pos = me;
                }
                seps.push(s[pos..].to_vec());
                if let Some(Expr::Lval(sep_lv)) = args.get(3) {
                    let sep_id = self.resolve_array_target(sep_lv, true)?.unwrap();
                    self.arrays[sep_id].clear();
                    for (i, sp) in seps.into_iter().enumerate() {
                        self.arrays[sep_id].insert(format!("{i}").into_bytes(), ArrayElem::Scalar(Val::Str(sp)));
                    }
                }
                Ok(Val::Num(idx as f64))
            }
            "match" => {
                let s = self.eval_arg_bytes(args, 0)?;
                let Some(pe) = args.get(1) else { return Ok(Val::Num(0.0)) };
                let pat = self.eval_regex_operand(pe)?;
                let re = self.compile_re(&pat).map_err(|m| { self.fatal = Some(m); Flow::Exit(2) })?;
                let bm = self.byte_mode || self.locale != LocaleKind::Utf8;
                let arr_id_opt = if let Some(Expr::Lval(arr_lv)) = args.get(2) {
                    let id = self.resolve_array_target(arr_lv, true)?.unwrap();
                    self.arrays[id].clear();
                    Some(id)
                } else {
                    None
                };
                if let Some((ms, me, caps)) = re.find_next_captures(&s, 0, false) {
                    let rstart = utf8_char_count(&s[..ms], bm) + 1;
                    let rlen = utf8_char_count(&s[ms..me], bm);
                    let _ = self.set_scalar("RSTART", Val::Num(rstart as f64));
                    let _ = self.set_scalar("RLENGTH", Val::Num(rlen as f64));
                    if let Some(id) = arr_id_opt {
                        let sep = self.subsep();
                        let mut insert_cap = |g: usize, gs: usize, ge: usize| {
                            let cst = utf8_char_count(&s[..gs], bm) + 1;
                            let clen = utf8_char_count(&s[gs..ge], bm);
                            let gk = format!("{g}").into_bytes();
                            self.arrays[id].insert(gk.clone(), ArrayElem::Scalar(Val::Str(s[gs..ge].to_vec())));
                            let mut ks = gk.clone();
                            ks.extend_from_slice(&sep);
                            ks.extend_from_slice(b"start");
                            self.arrays[id].insert(ks, ArrayElem::Scalar(Val::Num(cst as f64)));
                            let mut kl = gk;
                            kl.extend_from_slice(&sep);
                            kl.extend_from_slice(b"length");
                            self.arrays[id].insert(kl, ArrayElem::Scalar(Val::Num(clen as f64)));
                        };
                        insert_cap(0, ms, me);
                        for (ci, cap) in caps.into_iter().enumerate() {
                            if let Some((cs, ce)) = cap {
                                insert_cap(ci + 1, cs, ce);
                            }
                        }
                    }
                    Ok(Val::Num(rstart as f64))
                } else {
                    let _ = self.set_scalar("RSTART", Val::Num(0.0));
                    let _ = self.set_scalar("RLENGTH", Val::Num(-1.0));
                    Ok(Val::Num(0.0))
                }
            }
            "sub" | "gsub" => {
                let global = name == "gsub";
                let Some(pe) = args.first() else { return Ok(Val::Num(0.0)) };
                let pat = self.eval_regex_operand(pe)?;
                let repl = self.eval_arg_bytes(args, 1)?;
                let addr = if let Some(Expr::Lval(lv)) = args.get(2) {
                    self.eval_lval_addr(lv)?
                } else {
                    LvalAddr::Field(0)
                };
                let target = self.read_addr(&addr)?.to_bytes(&conv);
                let re = self.compile_re(&pat).map_err(|m| { self.fatal = Some(m); Flow::Exit(2) })?;
                let (new_bytes, count) = apply_awk_sub(&re, &target, &repl, if global { None } else { Some(1) }, false);
                self.write_addr(&addr, Val::Str(new_bytes))?;
                Ok(Val::Num(count as f64))
            }
            "gensub" => {
                let Some(pe) = args.first() else { return Ok(Val::Str(Vec::new())) };
                let pat = self.eval_regex_operand(pe)?;
                let repl = self.eval_arg_bytes(args, 1)?;
                let how_v = args.get(2).map(|e| self.eval_expr(e)).transpose()?.unwrap_or(Val::Str(b"1".to_vec()));
                let how_b = how_v.to_bytes(&conv);
                let which = if matches!(how_b.first(), Some(b'g' | b'G')) {
                    None
                } else {
                    let n = trunc_f64(how_v.to_f64(self.number_syntax)) as isize;
                    Some(if n <= 0 { 1usize } else { n as usize })
                };
                let target = if let Some(te) = args.get(3) {
                    self.eval_expr(te)?.to_bytes(&conv)
                } else {
                    self.record.clone()
                };
                let re = self.compile_re(&pat).map_err(|m| { self.fatal = Some(m); Flow::Exit(2) })?;
                let (new_bytes, _) = apply_awk_sub(&re, &target, &repl, which, true);
                Ok(Val::Str(new_bytes))
            }
            "and" | "or" | "xor" => {
                let mut acc = if name == "and" { u64::MAX } else { 0u64 };
                for (i, a) in args.iter().enumerate() {
                    let v = to_u64_bit(self.eval_expr(a)?.to_f64(self.number_syntax));
                    acc = match (name, i) {
                        (_, 0) => v,
                        ("and", _) => acc & v,
                        ("or", _) => acc | v,
                        _ => acc ^ v,
                    };
                }
                Ok(bitwise_result(acc))
            }
            "lshift" => {
                let v = to_u64_bit(self.eval_arg_f64(args, 0)?);
                let sh = (self.eval_arg_f64(args, 1)?.max(0.0) as u32) & 63;
                Ok(bitwise_result(v << sh))
            }
            "rshift" => {
                let v = to_u64_bit(self.eval_arg_f64(args, 0)?);
                let sh = (self.eval_arg_f64(args, 1)?.max(0.0) as u32) & 63;
                Ok(bitwise_result(v >> sh))
            }
            "compl" => {
                let v = to_u64_bit(self.eval_arg_f64(args, 0)?);
                Ok(bitwise_result(!v))
            }
            "strtonum" => {
                let s = self.eval_arg_bytes(args, 0)?;
                let n = parse_awk_number(&s, NumberSyntax { non_decimal: true, ..self.number_syntax }).map_or(0.0, |(v, _)| v);
                Ok(Val::Num(n))
            }
            "mkbool" => {
                let b = args.first().map(|e| self.eval_expr(e)).transpose()?.is_some_and(|v| v.is_truthy());
                Ok(Val::Num(f64::from(u8::from(b))))
            }
            "asort" | "asorti" => {
                let sort_indices = name == "asorti";
                let Some(Expr::Lval(src_lv)) = args.first() else {
                    self.fatal = Some(format!("{name}: first argument is not an array"));
                    return Err(Flow::Exit(2));
                };
                let src_id = self.resolve_array_target(src_lv, true)?.unwrap();
                let dst_id = if let Some(Expr::Lval(dst_lv)) = args.get(1) {
                    self.resolve_array_target(dst_lv, true)?.unwrap()
                } else {
                    src_id
                };
                let how = if let Some(he) = args.get(2) {
                    self.eval_expr(he)?.to_bytes(&conv)
                } else {
                    Vec::new()
                };
                let desc = how.ends_with(b"_desc");
                let numeric = how.starts_with(b"@ind_num_") || how.starts_with(b"@val_num_");
                let by_index = if how.starts_with(b"@ind_") { true }
                    else if how.starts_with(b"@val_") { false } else { sort_indices };
                let value_order = if numeric { ValueOrder::Number }
                    else if how.starts_with(b"@val_str_") { ValueOrder::String } else { ValueOrder::Type };
                let items: Vec<_> = self.arrays[src_id].iter().collect();
                let mut order: Vec<usize> = (0..items.len()).collect();
                rustbox_core::sort_indices_by(&mut order, &mut |&a, &b| {
                    let (ka, va) = items[a];
                    let (kb, vb) = items[b];
                    let ord = if by_index {
                        if numeric {
                            let number = |k: &[u8]| parse_awk_number(k, NumberSyntax { non_decimal: false, ..self.number_syntax }).map_or(0.0, |(n, _)| n);
                            sort_numbers(number(ka), number(kb))
                        } else {
                            Ordering::Equal
                        }
                    } else {
                        sort_values(va, vb, &value_order, &conv, self.number_syntax)
                    }.then_with(|| ka.cmp(kb));
                    if desc { ord.reverse() } else { ord }
                });
                let n = items.len();
                let mut rebuilt = BTreeMap::new();
                for (i, j) in order.into_iter().enumerate() {
                    let (k, v) = items[j];
                    let idx_key = (i + 1).to_string().into_bytes();
                    let elem = if sort_indices { ArrayElem::Scalar(Val::Str(k.clone())) } else { v.clone() };
                    rebuilt.insert(idx_key, elem);
                }
                self.arrays[dst_id] = rebuilt;
                Ok(Val::Num(n as f64))
            }
            "systime" => Ok(Val::Num(self.sys.clock_realtime_sec().unwrap_or(0) as f64)),
            "strftime" => {
                let fmt = if args.is_empty() {
                    b"%a %b %e %H:%M:%S %Z %Y".to_vec()
                } else {
                    self.eval_arg_bytes(args, 0)?
                };
                let ts = if args.len() >= 2 {
                    trunc_f64(self.eval_arg_f64(args, 1)?) as i64
                } else {
                    self.sys.clock_realtime_sec().unwrap_or(0)
                };
                let utc = args.get(2).map(|e| self.eval_expr(e)).transpose()?.is_some_and(|v| v.is_truthy());
                let out = if utc {
                    strftime_awk(&fmt, ts)
                } else {
                    let tz = crate::date::load_current_tz(self.sys);
                    crate::date::format_date_with_tz_rule(ts, 0, &fmt, &tz)
                };
                Ok(Val::Str(out))
            }
            "mktime" => {
                let spec = self.eval_arg_bytes(args, 0)?;
                Ok(Val::Num(mktime_awk(&spec) as f64))
            }
            "isarray" => {
                let is_arr = if let Some(Expr::Lval(lv)) = args.first() {
                    self.peek_existing_array(lv)?.is_some()
                } else {
                    false
                };
                Ok(Val::Num(f64::from(u8::from(is_arr))))
            }
            "typeof" => {
                if let Some(Expr::Lval(lv)) = args.first()
                    && self.peek_existing_array(lv)?.is_some()
                {
                    return Ok(Val::Str(b"array".to_vec()));
                }
                let v = args.first().map(|e| self.eval_expr(e)).transpose()?.unwrap_or(Val::Uninit);
                let t: &[u8] = match v {
                    Val::Uninit => b"untyped",
                    Val::Num(_) => b"number",
                    Val::Str(_) => b"string",
                    Val::StrNum(_, _) => b"strnum",
                    Val::Regex(_) => b"regexp",
                };
                Ok(Val::Str(t.to_vec()))
            }
            "system" => {
                if self.sandbox_mode {
                    self.fatal = Some("'system' function is not allowed in sandbox mode".to_string());
                    return Err(Flow::Exit(2));
                }
                self.flush_all_outputs(false).map_err(|_| Flow::Exit(2))?;
                let cmd = self.eval_arg_bytes(args, 0)?;
                if cmd.is_empty() {
                    return Ok(Val::Num(0.0));
                }
                match self.run_shell(&cmd, None, false) {
                    Ok((rc, _, _)) => Ok(Val::Num(f64::from(rc))),
                    Err(_) if self.fatal.is_some() => Err(Flow::Exit(2)),
                    Err(_) => Ok(Val::Num(-1.0)),
                }
            }
            "close" => {
                let key = self.eval_arg_bytes(args, 0)?;
                let mut found = false;
                if let Ok(i) = self.file_index(&key) {
                    let (_, mut file) = self.out_files.remove(i);
                    if let Err(errno) = file.flush(self.sys, true) {
                        self.out_pipes.clear();
                        self.fatal = Some(output_error(&key, errno));
                        return Err(Flow::Exit(2));
                    }
                    found = true;
                }
                if let Some(stdin_bytes) = self.out_pipes.remove(&key) {
                    self.flush_buffered_stdout()?;
                    self.run_out_pipe(&key, &stdin_bytes)?;
                    found = true;
                }
                if self.in_files.remove(&key).is_some() {
                    found = true;
                }
                if self.in_pipes.remove(&key).is_some() {
                    found = true;
                }
                Ok(Val::Num(if found { 0.0 } else { -1.0 }))
            }
            "fflush" => {
                self.flush_all_outputs(false).map_err(|_| Flow::Exit(2))?;
                Ok(Val::Num(0.0))
            }
            _ => {
                self.fatal = Some(format!("function `{name}' not defined"));
                Err(Flow::Exit(2))
            }
        }
    }

    fn peek_existing_array(&mut self, lv: &Lval) -> Result<Option<usize>, Flow> {
        match lv {
            Lval::Var(name) => match self.lookup_slot(name) {
                Some(SymSlot::Array(id)) => Ok(Some(*id)),
                _ => Ok(None),
            },
            Lval::Arr(name, indices) => {
                if !matches!(self.lookup_slot(name), Some(SymSlot::Array(_))) {
                    return Ok(None);
                }
                let Some((pid, key)) = self.resolve_array_chain(name, indices, false)? else {
                    return Ok(None);
                };
                match self.arrays[pid].get(&key) {
                    Some(ArrayElem::SubArray(id)) => Ok(Some(*id)),
                    _ => Ok(None),
                }
            }
            Lval::Field(_) => Ok(None),
        }
    }

    fn eval_arg_f64(&mut self, args: &[Expr], idx: usize) -> Result<f64, Flow> {
        match args.get(idx) {
            Some(e) => Ok(self.eval_expr(e)?.to_f64(self.number_syntax)),
            None => Ok(0.0),
        }
    }

    fn eval_arg_bytes(&mut self, args: &[Expr], idx: usize) -> Result<Vec<u8>, Flow> {
        match args.get(idx) {
            Some(e) => {
                let v = self.eval_expr(e)?;
                Ok(v.to_bytes(&self.convfmt()))
            }
            None => Ok(Vec::new()),
        }
    }

    fn call_user_func(&mut self, name: &str, args: &[Expr]) -> Result<Val, Flow> {
        if self.frames.len() >= self.max_depth {
            self.fatal = Some(format!("function `{name}': recursion limit exceeded"));
            return Err(Flow::Exit(2));
        }
        let fdef = self.funcs.get(name).unwrap().clone();
        // Prepare argument bindings before pushing new frame; track unbound variables passed as args
        // so array auto-vivification inside the callee mutates the caller's variable!
        enum ArgBind {
            Val(Val),
            Arr(usize),
            CallerUnboundGlobal(String),
            CallerUnboundLocal(usize, String),
        }
        let mut binds = Vec::with_capacity(fdef.params.len());
        for (i, _p) in fdef.params.iter().enumerate() {
            if let Some(arg_e) = args.get(i) {
                if let Expr::Lval(Lval::Var(ref vname)) = *arg_e {
                    if let Some(top_idx) = self.frames.len().checked_sub(1)
                        && let Some(slot) = self.frames[top_idx].locals.get(vname)
                    {
                        match slot {
                            SymSlot::Array(id) => binds.push(ArgBind::Arr(*id)),
                            SymSlot::Scalar(v) => binds.push(ArgBind::Val(v.clone())),
                            SymSlot::Unbound => binds.push(ArgBind::CallerUnboundLocal(top_idx, vname.clone())),
                        }
                        continue;
                    }
                    match self.globals.get(vname) {
                        Some(SymSlot::Array(id)) => { binds.push(ArgBind::Arr(*id)); continue; }
                        Some(SymSlot::Scalar(v)) => { binds.push(ArgBind::Val(v.clone())); continue; }
                        None if !is_builtin_special_var(vname) => {
                            binds.push(ArgBind::CallerUnboundGlobal(vname.clone()));
                            continue;
                        }
                        _ => {}
                    }
                } else if let Expr::Lval(ref lv @ Lval::Arr(..)) = *arg_e
                    && let Some(arr_id) = self.peek_existing_array(lv)?
                {
                    binds.push(ArgBind::Arr(arr_id));
                    continue;
                }
                binds.push(ArgBind::Val(self.eval_expr(arg_e)?));
            }
        }

        let mut locals = BTreeMap::new();
        let mut writebacks: Vec<(String, ArgBind)> = Vec::new();
        for (i, p) in fdef.params.iter().enumerate() {
            match binds.get(i) {
                Some(ArgBind::Val(v)) => { locals.insert(p.clone(), SymSlot::Scalar(v.clone())); }
                Some(ArgBind::Arr(id)) => { locals.insert(p.clone(), SymSlot::Array(*id)); }
                Some(wb @ (ArgBind::CallerUnboundGlobal(_) | ArgBind::CallerUnboundLocal(_, _))) => {
                    locals.insert(p.clone(), SymSlot::Unbound);
                    writebacks.push((
                        p.clone(),
                        match wb {
                            ArgBind::CallerUnboundGlobal(g) => ArgBind::CallerUnboundGlobal(g.clone()),
                            ArgBind::CallerUnboundLocal(fi, l) => ArgBind::CallerUnboundLocal(*fi, l.clone()),
                            _ => unreachable!(),
                        },
                    ));
                }
                None => { locals.insert(p.clone(), SymSlot::Unbound); }
            }
        }

        self.frames.push(Frame { locals });
        let res = self.exec_stmt(&fdef.body);
        let popped = self.frames.pop().unwrap();

        for (pname, target) in writebacks {
            if let Some(SymSlot::Array(id)) = popped.locals.get(&pname) {
                match target {
                    ArgBind::CallerUnboundGlobal(g) => {
                        self.globals.insert(g, SymSlot::Array(*id));
                    }
                    ArgBind::CallerUnboundLocal(fi, l) => {
                        self.frames[fi].locals.insert(l, SymSlot::Array(*id));
                    }
                    _ => {}
                }
            }
        }

        match res {
            Ok(Flow::Return(v)) | Err(Flow::Return(v)) => Ok(v),
            Ok(Flow::None) => Ok(Val::Uninit),
            Ok(other) | Err(other) => Err(other),
        }
    }

    fn exec_stmt(&mut self, stmt: &Stmt) -> Result<Flow, Flow> {
        self.tick()?;
        match stmt {
            Stmt::Empty => Ok(Flow::None),
            Stmt::Block(stmts) => {
                for s in stmts {
                    match self.exec_stmt(s)? {
                        Flow::None => {}
                        other => return Ok(other),
                    }
                }
                Ok(Flow::None)
            }
            Stmt::Expr(e) => {
                self.eval_expr(e)?;
                Ok(Flow::None)
            }
            Stmt::Print { is_printf, args, redir } => {
                let payload = if *is_printf {
                    let fmt = self.eval_arg_bytes(args, 0)?;
                    let mut vals = Vec::with_capacity(args.len().saturating_sub(1));
                    for a in args.iter().skip(1) {
                        vals.push(self.eval_expr(a)?);
                    }
                    let bm = self.byte_mode || self.locale != LocaleKind::Utf8;
                    format_awk_printf(&fmt, &vals, self.number_syntax, bm, self.max_item_bytes)
                        .map_err(|m| {
                            self.fatal = Some(m.to_string());
                            Flow::Exit(2)
                        })?
                } else {
                    let mut out = Vec::new();
                    if args.is_empty() {
                        out.extend_from_slice(&self.record);
                    } else {
                        let ofs = self.get_scalar("OFS").to_bytes(b"%.6g");
                        let ofmt = self.ofmt();
                        for (i, a) in args.iter().enumerate() {
                            if i > 0 {
                                out.extend_from_slice(&ofs);
                            }
                            let v = self.eval_expr(a)?;
                            out.extend_from_slice(&v.to_bytes(&ofmt));
                        }
                    }
                    out.extend_from_slice(&self.get_scalar("ORS").to_bytes(b"%.6g"));
                    out
                };
                match redir {
                    None => {
                        if self.stdout_buf.len().saturating_add(payload.len()) > self.max_item_bytes {
                            self.flush_all_outputs(false).map_err(|_| Flow::Exit(2))?;
                        }
                        self.stdout_buf.extend_from_slice(&payload);
                    }
                    Some(Redir::Trunc(e) | Redir::Append(e)) => {
                        if self.sandbox_mode {
                            self.fatal = Some("redirection is not allowed in sandbox mode".to_string());
                            return Err(Flow::Exit(2));
                        }
                        let is_append = matches!(redir, Some(Redir::Append(_)));
                        let conv = self.convfmt();
                        let target = self.eval_expr(e)?.to_bytes(&conv);
                        if target == b"/dev/stdout" || target == b"-" {
                            self.stdout_buf.extend_from_slice(&payload);
                        } else if target == b"/dev/stderr" {
                            emit_stderr(self.sys, &payload);
                        } else if target != b"/dev/null" {
                            self.buffer_file(target, is_append, &payload)?;
                        }
                    }
                    Some(Redir::Pipe(e)) => {
                        if self.sandbox_mode {
                            self.fatal = Some("pipe redirection is not allowed in sandbox mode".to_string());
                            return Err(Flow::Exit(2));
                        }
                        let conv = self.convfmt();
                        let cmd = self.eval_expr(e)?.to_bytes(&conv);
                        let entry = self.out_pipes.entry(cmd).or_default();
                        if entry.len().saturating_add(payload.len()) > self.max_item_bytes {
                            self.fatal = Some("pipe buffer exceeds resource budget".to_string());
                            return Err(Flow::Exit(2));
                        }
                        entry.extend_from_slice(&payload);
                    }
                }
                Ok(Flow::None)
            }
            Stmt::If(c, tb, fb) => {
                if self.eval_expr(c)?.is_truthy() {
                    self.exec_stmt(tb)
                } else if let Some(f) = fb {
                    self.exec_stmt(f)
                } else {
                    Ok(Flow::None)
                }
            }
            Stmt::While(c, body) => {
                while self.eval_expr(c)?.is_truthy() {
                    match self.exec_stmt(body)? {
                        Flow::None | Flow::Continue => {}
                        Flow::Break => break,
                        other => return Ok(other),
                    }
                }
                Ok(Flow::None)
            }
            Stmt::DoWhile(body, c) => {
                loop {
                    match self.exec_stmt(body)? {
                        Flow::None | Flow::Continue => {}
                        Flow::Break => break,
                        other => return Ok(other),
                    }
                    if !self.eval_expr(c)?.is_truthy() {
                        break;
                    }
                }
                Ok(Flow::None)
            }
            Stmt::For(init, cond, step, body) => {
                if let Some(st) = init {
                    self.exec_stmt(st)?;
                }
                loop {
                    if let Some(ce) = cond && !self.eval_expr(ce)?.is_truthy() {
                        break;
                    }
                    match self.exec_stmt(body)? {
                        Flow::None | Flow::Continue => {}
                        Flow::Break => break,
                        other => return Ok(other),
                    }
                    if let Some(se) = step {
                        self.exec_stmt(se)?;
                    }
                }
                Ok(Flow::None)
            }
            Stmt::ForIn { var, arr, body } => {
                let keys: Vec<Vec<u8>> = match self.resolve_array_target(arr, true)? {
                    Some(id) => self.arrays[id].keys().cloned().collect(),
                    None => Vec::new(),
                };
                for k in keys {
                    if let Err(msg) = self.set_scalar(var, Val::Str(k)) {
                        self.fatal = Some(msg);
                        return Err(Flow::Exit(2));
                    }
                    match self.exec_stmt(body)? {
                        Flow::None | Flow::Continue => {}
                        Flow::Break => break,
                        other => return Ok(other),
                    }
                }
                Ok(Flow::None)
            }
            Stmt::Switch { expr, arms } => {
                let target = self.eval_expr(expr)?;
                let conv = self.convfmt();
                let mut start_arm: Option<usize> = None;
                let mut def_arm: Option<usize> = None;
                'search: for (ai, (cases, _)) in arms.iter().enumerate() {
                    for c in cases {
                        match c {
                            SwitchCase::Default => def_arm = Some(ai),
                            SwitchCase::Val(Expr::RegexLit(pat) | Expr::TypedRegex(pat)) => {
                                let s = target.to_bytes(&conv);
                                let re = self.compile_re(pat).map_err(|m| { self.fatal = Some(m); Flow::Exit(2) })?;
                                if re.has_match(&s) {
                                    start_arm = Some(ai);
                                    break 'search;
                                }
                            }
                            SwitchCase::Val(ce) => {
                                let cv = self.eval_expr(ce)?;
                                if cmp_vals(&target, &cv, &conv) == Some(Ordering::Equal) {
                                    start_arm = Some(ai);
                                    break 'search;
                                }
                            }
                        }
                    }
                }
                if let Some(first) = start_arm.or(def_arm) {
                    for (_, stmts) in &arms[first..] {
                        for s in stmts {
                            match self.exec_stmt(s)? {
                                Flow::None => {}
                                Flow::Break => return Ok(Flow::None),
                                other => return Ok(other),
                            }
                        }
                    }
                }
                Ok(Flow::None)
            }
            Stmt::Delete { name, indices } => {
                if indices.is_empty() {
                    let id = self.ensure_var_array(name).map_err(|m| { self.fatal = Some(m); Flow::Exit(2) })?;
                    self.arrays[id].clear();
                } else if let Some((id, key)) = self.resolve_array_chain(name, indices, false)? {
                    self.arrays[id].remove(&key);
                }
                Ok(Flow::None)
            }
            Stmt::Break => Ok(Flow::Break),
            Stmt::Continue => Ok(Flow::Continue),
            Stmt::Next => Ok(Flow::Next),
            Stmt::Nextfile => Ok(Flow::Nextfile),
            Stmt::Exit(e) => {
                let code = match e {
                    Some(ex) => trunc_f64(self.eval_expr(ex)?.to_f64(self.number_syntax)) as i32,
                    None => 0,
                };
                Err(Flow::Exit(code))
            }
            Stmt::Return(e) => {
                let v = match e {
                    Some(ex) => self.eval_expr(ex)?,
                    None => Val::Uninit,
                };
                Err(Flow::Return(v))
            }
        }
    }

    fn file_index(&self, path: &[u8]) -> Result<usize, usize> {
        self.out_files.binary_search_by(|(name, _)| name.as_slice().cmp(path))
    }

    fn with_file_capacity<T>(&mut self, mut open: impl FnMut(&mut dyn Sys) -> Result<T, i32>) -> Result<T, i32> {
        let mut files = self.out_files.iter_mut();
        loop {
            let result = open(self.sys);
            if !matches!(result, Err(23 | 24)) {
                return result;
            }
            loop {
                let Some((path, file)) = files.next() else { return result };
                match file.park(self.sys) {
                    Ok(true) => break,
                    Ok(false) => continue,
                    Err(errno) => {
                        self.fatal = Some(output_error(path, errno));
                        self.out_pipes.clear();
                        return Err(errno);
                    }
                }
            }
        }
    }

    fn buffer_file(&mut self, path: Vec<u8>, append: bool, bytes: &[u8]) -> Result<(), Flow> {
        let slot = self.file_index(&path);
        let index = match slot { Ok(i) | Err(i) => i };
        let existing = slot.ok().map(|i| &self.out_files[i].1);
        if !existing.is_some_and(|f| matches!(f.handle, OutputHandle::Open(_))) {
            let (append, position) = match existing {
                Some(OutputFile { handle: OutputHandle::Parked(pos), append, .. }) => (*append, Some(*pos)),
                _ => (append, None),
            };
            let fd = self.with_file_capacity(|sys| Self::open_output(sys, &path, append, position))
                .map_err(|errno| {
                    self.fatal.get_or_insert_with(|| format!(
                        "cannot open file `{}' for output (errno {errno})", String::from_utf8_lossy(&path)
                    ));
                    Flow::Exit(2)
                })?;
            let handle = OutputHandle::Open(fd);
            if slot.is_ok() {
                self.out_files[index].1.handle = handle;
            } else {
                self.out_files.insert(index, (path, OutputFile { handle, append, pending: Vec::new() }));
            }
        }
        let pending = &mut self.out_files[index].1.pending;
        if pending.len().saturating_add(bytes.len()) > self.max_item_bytes {
            self.fatal = Some("redirected output exceeds resource budget".to_string());
            return Err(Flow::Exit(2));
        }
        pending.extend_from_slice(bytes);
        Ok(())
    }

    fn open_output(sys: &mut dyn Sys, path: &[u8], append: bool, position: Option<FilePosition>) -> Result<i32, i32> {
        let (parent, leaf) = crate::safe_fs::split_parent_and_leaf(path)?;
        if leaf.is_empty() || leaf == b"." || leaf == b".." {
            return Err(21);
        }
        let dir_fd = crate::net_fetch::open_explicit_parent_dir(sys, parent, false)?;
        let opened = (|| {
            let kind = match sys.fstat_at(dir_fd, leaf, false) {
                Ok(st) => st.mode & 0o170000,
                Err(2) => 0,
                Err(errno) => return Err(errno),
            };
            let flags = match kind {
                0o100000 if position.is_some() => 0,
                _ if position.is_some() => return Err(116),
                0 | 0o100000 => rustbox_sys::DD_O_CREAT,
                0o020000 | 0o010000 => 0,
                0o040000 => return Err(21),
                0o120000 => return Err(40),
                _ => return Err(22),
            } | rustbox_sys::DD_O_NOFOLLOW | if append { rustbox_sys::DD_O_APPEND } else { 0 };
            let fd = sys.openat_flags(dir_fd, leaf, 1, flags, 0o666, true, true)?;
            let checked = sys.fstat_fd(fd).and_then(|st| match st.mode & 0o170000 {
                0o100000 if kind == 0 || kind == 0o100000 => match position {
                    Some(pos) if (pos.dev, pos.ino) != (st.dev, st.ino) => Err(116),
                    Some(pos) => sys.lseek_set(fd, pos.offset).map(|_| ()),
                    None if append => Ok(()),
                    None => sys.ftruncate_fd(fd, 0),
                },
                k if k == kind && matches!(k, 0o020000 | 0o010000) => Ok(()),
                _ => Err(22),
            });
            if let Err(errno) = checked {
                let _ = sys.close_fd(fd);
                return Err(errno);
            }
            Ok(fd)
        })();
        let _ = sys.close_fd(dir_fd);
        opened
    }

    fn run_out_pipe(&mut self, cmd: &[u8], stdin_bytes: &[u8]) -> Result<(), Flow> {
        if self.sandbox_mode {
            self.fatal = Some("pipe redirection is not allowed in sandbox mode".to_string());
            return Err(Flow::Exit(2));
        }
        self.run_shell(cmd, Some(stdin_bytes), false).map(|_| ()).map_err(|errno| {
            self.fatal.get_or_insert_with(|| format!("cannot run output pipe (errno {errno})"));
            Flow::Exit(2)
        })
    }

    fn flush_buffered_stdout(&mut self) -> Result<(), Flow> {
        if !self.stdout_buf.is_empty() {
            let buf = core::mem::take(&mut self.stdout_buf);
            if let Err(errno) = self.sys.write_stdout(&buf).and_then(|()| self.sys.flush_stdout()) {
                self.out_pipes.clear();
                if self.fatal.is_none() {
                    let mut message = b"write error: ".to_vec();
                    rustbox_core::diag::append_strerror(&mut message, errno);
                    self.fatal = Some(String::from_utf8_lossy(&message).into_owned());
                }
                return Err(Flow::Exit(2));
            }
        }
        Ok(())
    }

    fn flush_all_outputs(&mut self, close_files: bool) -> Result<(), &str> {
        let _ = self.flush_buffered_stdout();
        for (path, file) in &mut self.out_files {
            if let Err(errno) = file.flush(self.sys, close_files) {
                self.out_pipes.clear();
                self.fatal.get_or_insert_with(|| output_error(path, errno));
            }
        }
        if close_files {
            self.out_files.clear();
        }
        let pipes = core::mem::take(&mut self.out_pipes);
        for (cmd, bytes) in pipes {
            if self.run_out_pipe(&cmd, &bytes).is_err() { break; }
        }
        match self.fatal.as_deref() {
            Some(msg) => Err(msg),
            None => Ok(()),
        }
    }
}

#[inline]
fn rhs_ref(e: &Expr) -> &Expr {
    e
}

fn bitwise_result(bits: u64) -> Val {
    // GNU awk drops high bits until the remaining integer is exactly representable.
    let shift = bits.trailing_zeros().min(64 - f64::MANTISSA_DIGITS);
    let mask = ((1u64 << f64::MANTISSA_DIGITS) - 1) << shift;
    Val::Num((bits & mask) as f64)
}

#[inline]
fn to_u64_bit(x: f64) -> u64 {
    if !x.is_finite() {
        0
    } else if x < 0.0 {
        (trunc_f64(x) as i64) as u64
    } else {
        trunc_f64(x) as u64
    }
}

fn apply_awk_sub(
    re: &CompiledRegex,
    hay: &[u8],
    repl: &[u8],
    target_occurrence: Option<usize>, // None => global, Some(k) => 1-based kth match
    is_gensub: bool,
) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(hay.len() + repl.len());
    let mut pos = 0usize;
    let mut search = 0usize;
    let mut prev_nonempty_end: Option<usize> = None;
    let mut match_idx = 0usize;
    let mut replaced = 0usize;

    while search <= hay.len() {
        let Some((ms, me, caps)) = re.find_next_captures(hay, search, false) else {
            break;
        };
        if ms == me && prev_nonempty_end == Some(ms) {
            if ms < hay.len() {
                search = ms + 1;
                prev_nonempty_end = None;
                continue;
            } else {
                break;
            }
        }
        match_idx += 1;
        let should_replace = match target_occurrence {
            None => true,
            Some(k) => match_idx == k,
        };
        if should_replace {
            out.extend_from_slice(&hay[pos..ms]);
            expand_awk_replacement(&mut out, hay, ms, me, &caps, repl, is_gensub);
            replaced += 1;
            if ms == me {
                if ms < hay.len() {
                    out.push(hay[ms]);
                    pos = ms + 1;
                    search = ms + 1;
                    prev_nonempty_end = None;
                } else {
                    pos = ms;
                    break;
                }
            } else {
                pos = me;
                search = me;
                prev_nonempty_end = Some(me);
            }
            if target_occurrence.is_some() {
                break;
            }
        } else if ms == me {
            if ms < hay.len() {
                search = ms + 1;
                prev_nonempty_end = None;
            } else {
                break;
            }
        } else {
            search = me;
            prev_nonempty_end = Some(me);
        }
    }
    out.extend_from_slice(&hay[pos..]);
    (out, replaced)
}

fn expand_awk_replacement(
    out: &mut Vec<u8>,
    hay: &[u8],
    ms: usize,
    me: usize,
    caps: &[Option<(usize, usize)>],
    repl: &[u8],
    is_gensub: bool,
) {
    let mut i = 0usize;
    while i < repl.len() {
        if repl[i] == b'&' {
            out.extend_from_slice(&hay[ms..me]);
            i += 1;
        } else if repl[i] == b'\\' && i + 1 < repl.len() {
            let nxt = repl[i + 1];
            if nxt == b'&' || nxt == b'\\' {
                out.push(nxt);
                i += 2;
            } else if is_gensub && nxt.is_ascii_digit() {
                let g = (nxt - b'0') as usize;
                if g == 0 {
                    out.extend_from_slice(&hay[ms..me]);
                } else if let Some(Some((cs, ce))) = caps.get(g - 1) {
                    out.extend_from_slice(&hay[*cs..*ce]);
                }
                i += 2;
            } else {
                out.push(b'\\');
                out.push(nxt);
                i += 2;
            }
        } else {
            out.push(repl[i]);
            i += 1;
        }
    }
}

// --- CLI Driver & Program Execution ---

fn parse_var_assign(arg: &[u8]) -> Option<(String, Vec<u8>)> {
    let eq = arg.iter().position(|&b| b == b'=')?;
    if eq == 0 {
        return None;
    }
    let name = &arg[..eq];
    if !(name[0].is_ascii_alphabetic() || name[0] == b'_')
        || !name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return None;
    }
    Some((
        core::str::from_utf8(name).ok()?.to_string(),
        unescape_awk_bytes(&arg[eq + 1..]),
    ))
}

fn read_awk_file_bounded(sys: &mut dyn Sys, path: &[u8], max_bytes: usize) -> Result<Vec<u8>, i32> {
    let fd = sys.openat_flags(
        rustbox_sys::AT_FDCWD,
        path,
        0,
        rustbox_sys::DD_O_NONBLOCK,
        0,
        true,
        false,
    )?;
    let mut out = Vec::new();
    let mut chunk = [0u8; 16384];
    loop {
        match sys.read_fd(fd, &mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if out.len().saturating_add(n) > max_bytes {
                    let _ = sys.close_fd(fd);
                    return Err(27);
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(e) => {
                let _ = sys.close_fd(fd);
                return Err(e);
            }
        }
    }
    let _ = sys.close_fd(fd);
    Ok(out)
}

fn load_sources_with_includes(
    sys: &mut dyn Sys,
    prog_files: &[Vec<u8>],
    inline_progs: &[Vec<u8>],
    max_bytes: usize,
    max_depth: usize,
) -> Result<Vec<(Tok, usize)>, String> {
    let mut all_toks = Vec::new();
    let mut seen_files = Vec::new();

    fn append_src(
        sys: &mut dyn Sys,
        src: &[u8],
        out: &mut Vec<(Tok, usize)>,
        seen: &mut Vec<Vec<u8>>,
        depth: usize,
        max_bytes: usize,
        max_depth: usize,
    ) -> Result<(), String> {
        if depth > max_depth.min(32) {
            return Err("@include nesting too deep".to_string());
        }
        let toks = lex_awk(src)?;
        let mut i = 0usize;
        while i < toks.len() {
            if toks[i].0 == Tok::Kw("@include") {
                if let Some((Tok::Str(path), _)) = toks.get(i + 1) {
                    if !seen.contains(path) {
                        seen.push(path.clone());
                        let data = read_awk_file_bounded(sys, path, max_bytes).map_err(|e| {
                            format!("can't open include file `{}' (errno {e})", String::from_utf8_lossy(path))
                        })?;
                        append_src(sys, &data, out, seen, depth + 1, max_bytes, max_depth)?;
                    }
                    i += 2;
                    if toks.get(i).is_some_and(|(t, _)| matches!(t, Tok::Newline | Tok::Semi)) {
                        i += 1;
                    }
                    continue;
                }
            }
            out.push(toks[i].clone());
            i += 1;
        }
        out.push((Tok::Newline, 1));
        Ok(())
    }

    for pf in prog_files {
        seen_files.push(pf.clone());
        let data = if pf == b"-" {
            let d = read_all_stdin(sys).unwrap_or_default();
            if d.len() > max_bytes {
                return Err("program input exceeds resource budget".to_string());
            }
            d
        } else {
            read_awk_file_bounded(sys, pf, max_bytes).map_err(|e| {
                format!("can't open source file `{}' for reading (errno {e})", String::from_utf8_lossy(pf))
            })?
        };
        append_src(sys, &data, &mut all_toks, &mut seen_files, 0, max_bytes, max_depth)?;
    }
    for ip in inline_progs {
        if ip.len() > max_bytes {
            return Err("inline program exceeds resource budget".to_string());
        }
        append_src(sys, ip, &mut all_toks, &mut seen_files, 0, max_bytes, max_depth)?;
    }
    Ok(all_toks)
}

pub fn run_gawk_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut fs_opt: Option<Vec<u8>> = None;
    let mut pre_assigns: Vec<(String, Vec<u8>)> = Vec::new();
    let mut prog_files: Vec<Vec<u8>> = Vec::new();
    let mut inline_progs: Vec<Vec<u8>> = Vec::new();
    let mut posix_mode = false;
    let mut byte_mode = false;
    let mut non_dec_data = false;
    let mut sandbox_mode = false;

    let mut i = 0usize;
    let mut end_opts = false;
    while i < args.len() && !end_opts {
        let a = args[i];
        if a == b"--" {
            i += 1;
            break;
        }
        if a == b"-" || !a.starts_with(b"-") {
            break;
        }
        if matches!(a, b"-h" | b"--help" | b"-Whelp" | b"--usage") {
            return emit_out(sys, program_name, GAWK_HELP);
        }
        if matches!(a, b"-V" | b"--version" | b"-Wversion" | b"--copyright" | b"-C") {
            return emit_out(sys, program_name, GAWK_VERSION);
        }
        if let Some(val) = a.strip_prefix(b"--field-separator=") {
            fs_opt = Some(unescape_awk_bytes(val));
            i += 1;
            continue;
        }
        if a == b"--field-separator" {
            let Some(&val) = args.get(i + 1) else {
                emit_stderr(sys, b"awk: option `--field-separator' requires an argument\n");
                return 2;
            };
            fs_opt = Some(unescape_awk_bytes(val));
            i += 2;
            continue;
        }
        if let Some(val) = a.strip_prefix(b"--assign=") {
            let Some(kv) = parse_var_assign(val) else {
                emit_stderr(sys, b"awk: invalid -v assignment\n");
                return 2;
            };
            pre_assigns.push(kv);
            i += 1;
            continue;
        }
        if a == b"--assign" {
            let Some(&val) = args.get(i + 1) else {
                emit_stderr(sys, b"awk: option `--assign' requires an argument\n");
                return 2;
            };
            let Some(kv) = parse_var_assign(val) else {
                emit_stderr(sys, b"awk: invalid -v assignment\n");
                return 2;
            };
            pre_assigns.push(kv);
            i += 2;
            continue;
        }
        if let Some(val) = a.strip_prefix(b"--file=").or_else(|| a.strip_prefix(b"--include=")) {
            prog_files.push(val.to_vec());
            i += 1;
            continue;
        }
        if a == b"--file" || a == b"--include" {
            let Some(&val) = args.get(i + 1) else {
                emit_stderr(sys, b"awk: option requires an argument\n");
                return 2;
            };
            prog_files.push(val.to_vec());
            i += 2;
            continue;
        }
        if let Some(val) = a.strip_prefix(b"--source=") {
            inline_progs.push(val.to_vec());
            i += 1;
            continue;
        }
        if a == b"--source" {
            let Some(&val) = args.get(i + 1) else {
                emit_stderr(sys, b"awk: option `--source' requires an argument\n");
                return 2;
            };
            inline_progs.push(val.to_vec());
            i += 2;
            continue;
        }
        if a.starts_with(b"--") {
            match a {
                b"--posix" => posix_mode = true,
                b"--characters-as-bytes" => byte_mode = true,
                b"--non-decimal-data" => non_dec_data = true,
                b"--sandbox" => sandbox_mode = true,
                b"--traditional" | b"--re-interval" | b"--optimize" | b"--no-optimize"
                | b"--lint" | b"--lint-old" | b"--use-lc-numeric" | b"--bignum" => {}
                _ if a.starts_with(b"--lint=") => {}
                _ => {
                    emit_stderr(sys, format!("awk: unrecognized option `{}'\n", String::from_utf8_lossy(a)).as_bytes());
                    return 2;
                }
            }
            i += 1;
            continue;
        }

        // Short option cluster
        let mut j = 1usize;
        while j < a.len() {
            let ch = a[j];
            match ch {
                b'F' => {
                    let val = if j + 1 < a.len() {
                        let v = &a[j + 1..];
                        j = a.len();
                        v
                    } else {
                        let Some(&v) = args.get(i + 1) else {
                            emit_stderr(sys, b"awk: option requires an argument -- 'F'\n");
                            return 2;
                        };
                        i += 1;
                        j = a.len();
                        v
                    };
                    fs_opt = Some(unescape_awk_bytes(val));
                }
                b'v' => {
                    let val = if j + 1 < a.len() {
                        let v = &a[j + 1..];
                        j = a.len();
                        v
                    } else {
                        let Some(&v) = args.get(i + 1) else {
                            emit_stderr(sys, b"awk: option requires an argument -- 'v'\n");
                            return 2;
                        };
                        i += 1;
                        j = a.len();
                        v
                    };
                    let Some(kv) = parse_var_assign(val) else {
                        emit_stderr(sys, b"awk: invalid -v assignment\n");
                        return 2;
                    };
                    pre_assigns.push(kv);
                }
                b'f' | b'i' | b'E' => {
                    let is_exec = ch == b'E';
                    let val = if j + 1 < a.len() {
                        let v = &a[j + 1..];
                        j = a.len();
                        v
                    } else {
                        let Some(&v) = args.get(i + 1) else {
                            emit_stderr(sys, b"awk: option requires an argument -- 'f'\n");
                            return 2;
                        };
                        i += 1;
                        j = a.len();
                        v
                    };
                    prog_files.push(val.to_vec());
                    if is_exec {
                        end_opts = true;
                    }
                }
                b'e' => {
                    let val = if j + 1 < a.len() {
                        let v = &a[j + 1..];
                        j = a.len();
                        v
                    } else {
                        let Some(&v) = args.get(i + 1) else {
                            emit_stderr(sys, b"awk: option requires an argument -- 'e'\n");
                            return 2;
                        };
                        i += 1;
                        j = a.len();
                        v
                    };
                    inline_progs.push(val.to_vec());
                }
                b'W' => {
                    let wval = if j + 1 < a.len() {
                        let v = &a[j + 1..];
                        j = a.len();
                        v
                    } else if let Some(&v) = args.get(i + 1) {
                        i += 1;
                        j = a.len();
                        v
                    } else {
                        b""
                    };
                    if wval == b"version" {
                        return emit_out(sys, program_name, GAWK_VERSION);
                    } else if wval == b"help" || wval == b"usage" {
                        return emit_out(sys, program_name, GAWK_HELP);
                    } else if wval == b"posix" {
                        posix_mode = true;
                    } else if wval == b"sandbox" {
                        sandbox_mode = true;
                    }
                }
                b'P' => { posix_mode = true; j += 1; }
                b'b' => { byte_mode = true; j += 1; }
                b'n' => { non_dec_data = true; j += 1; }
                b'S' => { sandbox_mode = true; j += 1; }
                b'c' | b'r' | b'O' | b's' | b'N' | b'M' | b't' => { j += 1; }
                b'L' => { j = a.len(); }
                _ => {
                    emit_stderr(sys, format!("awk: invalid option -- '{}'\n", ch as char).as_bytes());
                    return 2;
                }
            }
        }
        i += 1;
    }

    if prog_files.is_empty() && inline_progs.is_empty() {
        let Some(&prog_src) = args.get(i) else {
            emit_stderr(sys, GAWK_HELP);
            return 1;
        };
        inline_progs.push(prog_src.to_vec());
        i += 1;
    }

    let budget = crate::security_gate::resource_budget_for_env(b"awk", sys);
    let max_depth = (budget.max_nesting as usize).clamp(4, 512);
    let max_item_bytes = (budget.max_item_bytes.min(64 * 1024 * 1024)).max(256) as usize;

    let rem_args = &args[i..];
    let toks = match load_sources_with_includes(sys, &prog_files, &inline_progs, max_item_bytes, max_depth) {
        Ok(t) => t,
        Err(msg) => {
            emit_stderr(sys, format!("awk: {msg}\n").as_bytes());
            return 2;
        }
    };
    let mut parser = Parser {
        toks: &toks,
        pos: 0,
        depth: 0,
        max_depth,
    };
    let program = match parser.parse_program() {
        Ok(p) => p,
        Err(msg) => {
            emit_stderr(sys, format!("awk: {msg}\n").as_bytes());
            return 1;
        }
    };

    let mut allowed_in_files = BTreeSet::new();
    let mut any_file_operand = false;
    for &ra in rem_args {
        if parse_var_assign(ra).is_none() {
            any_file_operand = true;
            allowed_in_files.insert(ra.to_vec());
        }
    }
    if !any_file_operand || allowed_in_files.contains(b"-".as_slice()) {
        allowed_in_files.insert(b"-".to_vec());
        allowed_in_files.insert(b"/dev/stdin".to_vec());
    }

    let locale = current_locale(sys);
    let number_syntax = NumberSyntax { posix: posix_mode, non_decimal: non_dec_data };
    let mut vm = AwkVm {
        sys,
        locale,
        byte_mode,
        number_syntax,
        sandbox_mode,
        allowed_in_files,
        globals: BTreeMap::new(),
        arrays: Vec::new(),
        frames: Vec::new(),
        funcs: program.funcs,
        record: Vec::new(),
        fields: Vec::new(),
        fields_dirty_from_rec: false,
        nr: 0,
        fnr: 0,
        nf: 0,
        re_cache: BTreeMap::new(),
        rng_state: 1 ^ 0xd1b5_4a32_d192_ed03,
        last_seed: 1,
        stdout_buf: Vec::new(),
        out_files: Vec::new(),
        out_pipes: BTreeMap::new(),
        in_files: BTreeMap::new(),
        in_pipes: BTreeMap::new(),
        cur_input: None,
        eval_depth: 0,
        max_depth,
        max_item_bytes,
        steps: 0,
        max_steps: 200_000_000,
        fatal: None,
    };

    // Standard built-in variables
    let _ = vm.set_scalar("FS", Val::Str(fs_opt.unwrap_or_else(|| b" ".to_vec())));
    let _ = vm.set_scalar("OFS", Val::Str(b" ".to_vec()));
    let _ = vm.set_scalar("RS", Val::Str(b"\n".to_vec()));
    let _ = vm.set_scalar("ORS", Val::Str(b"\n".to_vec()));
    let _ = vm.set_scalar("OFMT", Val::Str(b"%.6g".to_vec()));
    let _ = vm.set_scalar("CONVFMT", Val::Str(b"%.6g".to_vec()));
    let _ = vm.set_scalar("SUBSEP", Val::Str(vec![0x1c]));
    let _ = vm.set_scalar("FILENAME", Val::Str(Vec::new()));
    let _ = vm.set_scalar("RSTART", Val::Num(0.0));
    let _ = vm.set_scalar("RLENGTH", Val::Num(0.0));
    let _ = vm.set_scalar("RT", Val::Str(Vec::new()));
    let _ = vm.set_scalar("IGNORECASE", Val::Num(0.0));

    // Populate ENVIRON
    let env_id = vm.ensure_var_array("ENVIRON").unwrap();
    for (k, v) in vm.sys.env_vars() {
        vm.arrays[env_id].insert(k, ArrayElem::Scalar(make_strnum(v, number_syntax)));
    }

    // Populate ARGC / ARGV
    let argv_id = vm.ensure_var_array("ARGV").unwrap();
    vm.arrays[argv_id].insert(b"0".to_vec(), ArrayElem::Scalar(Val::Str(program_name.to_vec())));
    for (idx, &ra) in rem_args.iter().enumerate() {
        vm.arrays[argv_id].insert(
            format!("{}", idx + 1).into_bytes(),
            ArrayElem::Scalar(make_strnum(ra.to_vec(), number_syntax)),
        );
    }
    let _ = vm.set_scalar("ARGC", Val::Num((rem_args.len() + 1) as f64));

    // Apply `-v` assignments before BEGIN
    for (k, v) in pre_assigns {
        if let Err(msg) = vm.set_scalar(&k, make_strnum(v, number_syntax)) {
            emit_stderr(vm.sys, format!("awk: fatal: {msg}\n").as_bytes());
            return 2;
        }
    }

    let mut begin_rules = Vec::new();
    let mut end_rules = Vec::new();
    let mut beginfile_rules = Vec::new();
    let mut endfile_rules = Vec::new();
    let mut main_rules = Vec::new();
    for r in program.rules {
        match r.pat {
            RulePat::Begin => begin_rules.push(r),
            RulePat::End => end_rules.push(r),
            RulePat::BeginFile => beginfile_rules.push(r),
            RulePat::EndFile => endfile_rules.push(r),
            _ => main_rules.push(r),
        }
    }

    let mut exit_code: Option<i32> = None;

    for r in &begin_rules {
        if let Some(ref act) = r.action
            && let Err(Flow::Exit(code)) = vm.exec_stmt(act)
        {
            exit_code = Some(code);
            break;
        }
    }

    let need_input = exit_code.is_none()
        && (!main_rules.is_empty() || !beginfile_rules.is_empty() || !endfile_rules.is_empty() || !end_rules.is_empty() && begin_rules.is_empty());

    if need_input && (!main_rules.is_empty() || !beginfile_rules.is_empty() || !endfile_rules.is_empty()) {
        // Iterate ARGV[1..ARGC-1] dynamically so scripts can clear ARGV[k] = "" or mutate ARGC
        let mut argi = 1usize;
        let mut processed_any_file = false;
        let mut range_active = vec![false; main_rules.len()];

        loop {
            let argc = trunc_f64(vm.get_scalar("ARGC").to_f64(NumberSyntax::default())).max(0.0) as usize;
            if argi >= argc {
                break;
            }
            let key = format!("{argi}").into_bytes();
            argi += 1;
            let Some(ArrayElem::Scalar(av)) = vm.arrays[argv_id].get(&key).cloned() else {
                continue;
            };
            let conv = vm.convfmt();
            let arg_bytes = av.to_bytes(&conv);
            if arg_bytes.is_empty() {
                continue;
            }
            if let Some((vname, vval)) = parse_var_assign(&arg_bytes) {
                let _ = vm.set_scalar(&vname, make_strnum(vval, vm.number_syntax));
                continue;
            }
            if vm.sandbox_mode && !vm.allowed_in_files.contains(&arg_bytes) {
                vm.fatal = Some("cannot open new file via ARGV in sandbox mode".to_string());
                exit_code = Some(2);
                break;
            }
            processed_any_file = true;
            if let Some(code) = run_one_input_file(
                &mut vm,
                &arg_bytes,
                &beginfile_rules,
                &main_rules,
                &endfile_rules,
                &mut range_active,
            ) {
                exit_code = Some(code);
                break;
            }
        }

        if !processed_any_file && exit_code.is_none() {
            if let Some(code) = run_one_input_file(
                &mut vm,
                b"-",
                &beginfile_rules,
                &main_rules,
                &endfile_rules,
                &mut range_active,
            ) {
                exit_code = Some(code);
            }
        }
    }

    if vm.fatal.is_none() {
        for r in &end_rules {
            if let Some(ref act) = r.action {
                match vm.exec_stmt(act) {
                    Err(Flow::Exit(code)) => {
                        exit_code = Some(code);
                        break;
                    }
                    _ => {}
                }
            }
        }
    }

    if let Err(msg) = vm.flush_all_outputs(true) {
        let diagnostic = format!("awk: fatal: {msg}\n");
        emit_stderr(sys, diagnostic.as_bytes());
        return 2;
    }
    finish_stdout(sys, program_name, exit_code.unwrap_or(0), 1)
}

fn run_one_input_file(
    vm: &mut AwkVm<'_>,
    fname: &[u8],
    beginfile_rules: &[Rule],
    main_rules: &[Rule],
    endfile_rules: &[Rule],
    range_active: &mut [bool],
) -> Option<i32> {
    vm.fnr = 0;
    let display_name = if fname == b"-" { Vec::new() } else { fname.to_vec() };
    let _ = vm.set_scalar("FILENAME", Val::Str(display_name));
    let _ = vm.set_scalar("ERRNO", Val::Str(Vec::new()));

    let file_res = if fname == b"-" || fname == b"/dev/stdin" {
        match read_all_stdin(vm.sys) {
            Ok(d) if d.len() <= vm.max_item_bytes => Ok(d),
            Ok(_) => {
                vm.fatal = Some("stdin exceeds resource budget".to_string());
                return Some(2);
            }
            Err(e) => Err(e),
        }
    } else {
        match read_awk_file_bounded(vm.sys, fname, vm.max_item_bytes) {
            Ok(d) => Ok(d),
            Err(27) => {
                vm.fatal = Some(format!(
                    "input file `{}' exceeds resource budget",
                    String::from_utf8_lossy(fname)
                ));
                return Some(2);
            }
            Err(e) => Err(e),
        }
    };

    let data = match file_res {
        Ok(d) => d,
        Err(errno) => {
            let _ = vm.set_scalar("ERRNO", Val::Str(format!("errno {errno}").into_bytes()));
            if beginfile_rules.is_empty() {
                vm.fatal = Some(format!(
                    "cannot open file `{}' for reading (errno {errno})",
                    String::from_utf8_lossy(fname)
                ));
                return Some(2);
            }
            for r in beginfile_rules {
                if let Some(ref act) = r.action {
                    match vm.exec_stmt(act) {
                        Ok(Flow::Nextfile) | Err(Flow::Nextfile) => return None,
                        Err(Flow::Exit(c)) => return Some(c),
                        _ => {}
                    }
                }
            }
            return Some(2);
        }
    };

    for r in beginfile_rules {
        if let Some(ref act) = r.action {
            match vm.exec_stmt(act) {
                Ok(Flow::Nextfile) | Err(Flow::Nextfile) => return None,
                Err(Flow::Exit(c)) => return Some(c),
                _ => {}
            }
        }
    }

    vm.cur_input = Some(InputBuffer { data, pos: 0 });
    'records: loop {
        let mut ib = vm.cur_input.take()?;
        let next_rec = vm.read_record_from_buf(&mut ib);
        vm.cur_input = Some(ib);
        let Some((rec, rt)) = next_rec else { break };
        vm.nr += 1;
        vm.fnr += 1;
        let _ = vm.set_scalar("RT", Val::Str(rt));
        vm.set_record(rec);

        for (ri, r) in main_rules.iter().enumerate() {
            let matched = match r.pat {
                RulePat::Always => true,
                RulePat::Single(ref e) => match vm.eval_expr(e) {
                    Ok(v) => v.is_truthy(),
                    Err(Flow::Exit(c)) => return Some(c),
                    Err(_) => false,
                },
                RulePat::Range(ref e1, ref e2) => {
                    if !range_active[ri] {
                        let start_ok = match vm.eval_expr(e1) {
                            Ok(v) => v.is_truthy(),
                            Err(Flow::Exit(c)) => return Some(c),
                            Err(_) => false,
                        };
                        if start_ok {
                            range_active[ri] = true;
                            let end_ok = match vm.eval_expr(e2) {
                                Ok(v) => v.is_truthy(),
                                Err(Flow::Exit(c)) => return Some(c),
                                Err(_) => false,
                            };
                            if end_ok {
                                range_active[ri] = false;
                            }
                            true
                        } else {
                            false
                        }
                    } else {
                        let end_ok = match vm.eval_expr(e2) {
                            Ok(v) => v.is_truthy(),
                            Err(Flow::Exit(c)) => return Some(c),
                            Err(_) => false,
                        };
                        if end_ok {
                            range_active[ri] = false;
                        }
                        true
                    }
                }
                _ => false,
            };
            if !matched {
                continue;
            }
            if let Some(ref act) = r.action {
                match vm.exec_stmt(act) {
                    Ok(Flow::None) => {}
                    Ok(Flow::Next) | Err(Flow::Next) => continue 'records,
                    Ok(Flow::Nextfile) | Err(Flow::Nextfile) => break 'records,
                    Err(Flow::Exit(c)) => return Some(c),
                    _ => {}
                }
            } else {
                vm.stdout_buf.extend_from_slice(&vm.record);
                vm.stdout_buf.extend_from_slice(&vm.get_scalar("ORS").to_bytes(b"%.6g"));
            }
        }
    }
    vm.cur_input = None;

    for r in endfile_rules {
        if let Some(ref act) = r.action
            && let Err(Flow::Exit(c)) = vm.exec_stmt(act)
        {
            return Some(c);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    fn run_awk(src: &[u8], stdin: &[u8], extra_args: &[&[u8]]) -> (i32, Vec<u8>, Vec<u8>) {
        let mut sys = MockSys::default();
        sys.stdin = stdin.to_vec();
        let mut args: Vec<&[u8]> = extra_args.to_vec();
        args.push(src);
        let rc = run_gawk_applet(b"gawk", &args, &mut sys);
        (rc, sys.stdout, sys.stderr)
    }

    #[test]
    fn posix_lvalues_fields_strnum_and_printf() {
        let (rc, out, err) = run_awk(
            br#"{ print x == 0, 0 == a["missing"], x == "", x == $1, x == "0", "" == 0 }"#,
            b"00\n", &[],
        );
        assert_eq!((rc, out.as_slice(), err.as_slice()), (0, &b"1 1 1 1 0 0\n"[..], &b""[..]));

        let (rc, out, _) = run_awk(b"{print ($1+0) \"\"}", b"+inf\n-inf\n+nan\n-nan\n", &[]);
        assert_eq!((rc, out.as_slice()), (0, &b"+inf\n-inf\n+nan\n-nan\n"[..]));

        let program = br#"{ n=$1+0; print (u==$1), (u<$1), (u>$1), (0==n), (0<n), (0>n), (n!=n) }"#;
        let (rc, out, err) = run_awk(program, b"+nan\n-infinity\n-inf\n", &[]);
        assert_eq!((rc, out.as_slice(), err.as_slice()),
            (0, &b"0 1 0 0 0 0 1\n0 1 0 1 0 0 0\n0 0 1 0 0 1 0\n"[..], &b""[..]));
        let (rc, out, _) = run_awk(program, b"-infinity\n", &[b"--posix"]);
        assert_eq!((rc, out.as_slice()), (0, &b"0 0 1 0 0 1 0\n"[..]));

        let (rc, out, _) = run_awk(b"BEGIN { b = 1; a[b] = 2; a[b++] += 1; print b, a[1] }", b"", &[]);
        assert_eq!((rc, out.as_slice()), (0, b"2 3\n".as_slice()));

        let (rc, out, _) = run_awk(
            b"BEGIN { a = 3 } { print \"in:\", $0; print \"a =\", a; print $$a++++; print \"out:\", $0 }",
            b"3 4 5 6 7 8 9\n",
            &[],
        );
        assert_eq!((rc, out.as_slice()), (0, b"in: 3 4 5 6 7 8 9\na = 3\n7\nout: 3 4 6 6 8 8 9\n".as_slice()));

        let (rc, out, _) = run_awk(
            b"BEGIN { split(\"00000779770060\", f); print typeof(f[1]), (\"10\" > 2) }",
            b"",
            &[],
        );
        assert_eq!((rc, out.as_slice()), (0, b"strnum 0\n".as_slice()));

        let (rc, out, _) = run_awk(
            b"BEGIN { printf \"<%#.o><%#.x><%+.d><%#g><%3$*2$.*1$d>\\n\", 5, 8, 45, 0 }",
            b"",
            &[],
        );
        assert_eq!((rc, out.as_slice()), (0, b"<05><0x8><+45><0.00000><   00045>\n".as_slice()));
    }

    #[test]
    fn gnu_extensions_for_linux_gcc_glibc_and_binutils() {
        // gensub backreferences, asort/asorti (used by GCC optc-gen.awk / opth-gen.awk), strtonum, bitwise, match capture array
        let prog = br#"
        BEGIN {
            s = "FOO_123_BAR"
            print gensub(/^([A-Z]+)_([0-9]+)_(.*)$/, "\\3-\\2-\\1", 1, s)
            opts["z"] = "last"; opts["a"] = "first"; opts["m"] = "mid"
            n = asorti(opts, keys)
            for (i = 1; i <= n; i++) printf "%s=%s ", keys[i], opts[keys[i]]
            print ""
            printf "%.0f %.0f\n", compl(15), or(lshift(1, 58), 3)
            print strtonum("0x2a"), and(compl(15), 255), lshift(3, 4), rshift(64, 2), xor(5, 3)
            if (match("v6.12-rc4", /^v([0-9]+)\.([0-9]+)-(rc[0-9]+)$/, m))
                print m[1], m[2], m[3], m[2, "start"], m[2, "length"]
            switch ("arch_x86_64") {
                case /^arch_arm/: print "arm"; break
                case /^arch_x86/: print "x86"; break
                default: print "other"
            }
        }"#;
        let (rc, out, err) = run_awk(prog, b"", &[]);
        assert_eq!(rc, 0, "stderr: {}", String::from_utf8_lossy(&err));
        assert_eq!(
            String::from_utf8_lossy(&out),
            "BAR-123-FOO\na=first m=mid z=last \n144115188075855856 3\n42 240 48 16 6\n6 12 rc4 4 2\nx86\n"
        );
    }

    #[test]
    fn array_sort_orders_numbers_strings_and_subarrays() {
        let prog = br#"BEGIN {
            for(i=1;i<=21;i++) {
                c=substr("121111133123233311113",i,1)
                if(c==1) a[100+i]=2; else if(c==2) a[100+i]=10; else a[100+i]="15"
            }
            a[0][1]=1
            print asort(a,b),b[1],b[12],b[16],b[21],isarray(b[22])
            split("z x y",v)
            print asorti(v,k,"@val_str_asc"),k[1],k[2],k[3]
        }"#;
        let (rc, out, err) = run_awk(prog, b"", &[]);
        assert_eq!((rc, out.as_slice(), err.as_slice()),
            (0, b"22 2 10 15 15 1\n3 2 3 1\n".as_slice(), b"".as_slice()));
        assert_eq!(sort_numbers(f64::NAN, f64::INFINITY), Ordering::Greater);
        assert_eq!(sort_numbers(f64::NAN, -f64::NAN), Ordering::Equal);
        assert_eq!(sort_numbers(-0.0, 0.0), Ordering::Equal);
    }

    #[test]
    fn length_evaluates_each_subscript_once() {
        let prog = br#"function key() { return ++i }
            BEGIN {
                a[1]="xyz"; a[2][1]=9; a[2][2]=8
                print length(a[key()]), i
                print length(a[key()]), i
                print length(a[key()]), i, (3 in a)
                print length(a[2][++j]), j
                $1="abc"; print length($(++k)), k
            }"#;
        let (rc, out, err) = run_awk(prog, b"", &[]);
        assert_eq!((rc, out.as_slice(), err.as_slice()),
            (0, b"3 1\n2 2\n0 3 1\n1 1\n3 1\n".as_slice(), b"".as_slice()));
    }

    #[test]
    fn gsub_zero_length_array_params_paragraph_rs_and_nextfile() {
        let (rc, out, _) = run_awk(
            b"BEGIN { s=\"abc\"; c1=gsub(\"b*\", \"X\", s); t=\"abc\"; c2=gsub(\"b|$\", \"X\", t); print c1, s, c2, t }",
            b"",
            &[],
        );
        assert_eq!((rc, out.as_slice()), (0, b"3 XaXcX 2 aXcX\n".as_slice()));

        let (rc, out, _) = run_awk(
            b"BEGIN { fill(a); print a[1], length(a) } function fill(arr) { arr[1] = 77; arr[2] = 88 }",
            b"",
            &[],
        );
        assert_eq!((rc, out.as_slice()), (0, b"77 2\n".as_slice()));

        let (rc, out, _) = run_awk(
            b"BEGIN { RS=\"\" } { print NF, $1, $NF }",
            b"A B\nC D\n\nE F G\n",
            &[],
        );
        assert_eq!((rc, out.as_slice()), (0, b"4 A D\n3 E G\n".as_slice()));

        let mut sys = MockSys::default();
        sys.files.insert(b"f1".to_vec(), b"1\n2\n3\n".to_vec());
        sys.files.insert(b"f2".to_vec(), b"10\n20\n".to_vec());
        let rc = run_gawk_applet(b"awk", &[b"FNR==1 { print FILENAME, $0; nextfile }", b"f1", b"f2"], &mut sys);
        assert_eq!((rc, sys.stdout.as_slice()), (0, b"f1 1\nf2 10\n".as_slice()));
    }

    #[test]
    fn gawk_sandbox_mode_blocks_system_pipes_redirection_and_arbitrary_reads() {
        let mut sys = MockSys::default();
        assert_eq!(
            run_gawk_applet(b"awk", &[b"--sandbox", b"BEGIN { system(\"id\") }"], &mut sys),
            2
        );
        assert!(String::from_utf8_lossy(&sys.stderr).contains("sandbox"));

        let mut sys2 = MockSys::default();
        assert_eq!(
            run_gawk_applet(b"awk", &[b"-S", b"BEGIN { print \"x\" > \"/tmp/out\" }"], &mut sys2),
            2
        );
        assert!(!sys2.files.contains_key(b"/tmp/out".as_slice()));

        let mut sys3 = MockSys::default();
        sys3.files.insert(b"/etc/secret".to_vec(), b"topsecret\n".to_vec());
        assert_eq!(
            run_gawk_applet(
                b"awk",
                &[b"--sandbox", b"BEGIN { getline x < \"/etc/secret\"; print x }"],
                &mut sys3
            ),
            2
        );
        assert!(sys3.stdout.is_empty());
    }

    #[test]
    fn gawk_refuses_symlink_output_and_enforces_printf_and_nesting_budgets() {
        let mut sys = MockSys::default();
        sys.files.insert(b"/tmp/victim".to_vec(), b"SAFE".to_vec());
        sys.symlinks.insert(b"/tmp/link".to_vec(), b"/tmp/victim".to_vec());
        assert_eq!(
            run_gawk_applet(b"awk", &[b"BEGIN { print \"pwn\" > \"/tmp/link\" }"], &mut sys),
            2
        );
        assert_eq!(sys.files.get(b"/tmp/victim".as_slice()).unwrap(), b"SAFE");

        // Huge printf width must fail closed instead of allocating multi-GiB
        let (rc, _, err) = run_awk(b"BEGIN { printf \"%99999999999s\", \"x\" }", b"", &[]);
        assert_eq!(rc, 2);
        assert!(String::from_utf8_lossy(&err).contains("budget"));

        // Deep nesting must obey RUSTBOX_MAX_NESTING
        let mut nsys = MockSys::default();
        nsys.env.push((b"RUSTBOX_MAX_NESTING".to_vec(), b"6".to_vec()));
        assert_ne!(
            run_gawk_applet(b"awk", &[b"BEGIN { x = ((((((((((1)))))))))) }"], &mut nsys),
            0
        );
    }
}
