use crate::value::Value;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
fn utf8_len(b: u8) -> usize {
    if b < 0x80 {
        1
    } else if b >> 5 == 0b110 {
        2
    } else if b >> 4 == 0b1110 {
        3
    } else {
        4
    }
}

pub(super) fn int_str(n: f64) -> String {
    if !n.is_finite() {
        return inf_str(n);
    }
    if n == 0.0 {
        "0".to_string()
    } else {
        format!("{:.0}", n)
    }
}

/// gawk prints non-finite values with an explicit sign: +inf, -inf, -nan.
pub(super) fn inf_str(n: f64) -> String {
    let sign = if n.is_sign_negative() { "-" } else { "+" };
    format!("{}{}", sign, if n.is_nan() { "nan" } else { "inf" })
}

/// Zero-copy string form when `v` is already a string scalar, or formatted `Cow::Owned`.
pub(super) fn sstr_cow<'a>(v: &'a Value, convfmt: &str) -> alloc::borrow::Cow<'a, str> {
    use alloc::borrow::Cow;
    match v {
        Value::Scalar(s) => {
            if s.uninit {
                Cow::Borrowed("")
            } else if s.numval {
                let n = s.num();
                if !n.is_finite() {
                    Cow::Owned(inf_str(n))
                } else if n == (n - n % 1.0) && n.is_finite() {
                    Cow::Owned(int_str(n))
                } else if valid_float_format(convfmt) {
                    Cow::Owned(
                        do_printf(&[Value::str(convfmt), Value::num(n)], "%.6g")
                            .unwrap_or_else(|_| fmt_g(n, 6, false, false)),
                    )
                } else {
                    Cow::Owned(fmt_g(n, 6, false, false))
                }
            } else {
                Cow::Borrowed(s.as_str())
            }
        }
        Value::Array(_) => Cow::Borrowed(""),
    }
}

/// String form used by %s and by number-to-string conversion: integers stay
/// integers, other numbers convert with CONVFMT.
pub(super) fn sstr(v: &Value, convfmt: &str) -> String {
    sstr_cow(v, convfmt).into_owned()
}

/// printf family formatting. Returns Err when the format string needs more
/// arguments than were supplied (gawk also treats that as fatal).
pub(super) fn do_printf(args: &[Value], convfmt: &str) -> Result<String, String> {
    if args.is_empty() {
        return Ok(String::new());
    }
    args[0].as_scalar()?;
    let fmt = sstr(&args[0], convfmt);
    let fb = fmt.as_bytes();
    let mut out = String::new();
    let mut fi = 0;
    let mut ai = 1;
    while fi < fb.len() {
        if fb[fi] != b'%' {
            let l = utf8_len(fb[fi]);
            out.push_str(core::str::from_utf8(&fb[fi..fi + l]).unwrap_or(""));
            fi += l;
            continue;
        }
        let start = fi;
        fi += 1;
        if fi < fb.len() && fb[fi] == b'%' {
            out.push('%');
            fi += 1;
            continue;
        }
        let (mut left, mut plus, mut space, mut alt, mut zero) =
            (false, false, false, false, false);
        while fi < fb.len() {
            match fb[fi] {
                b'-' => left = true,
                b'+' => plus = true,
                b' ' => space = true,
                b'#' => alt = true,
                b'0' => zero = true,
                _ => break,
            }
            fi += 1;
        }
        // field width, optionally from an argument
        let mut width: i64 = 0;
        if fi < fb.len() && fb[fi] == b'*' {
            fi += 1;
            if ai >= args.len() {
                return Err("not enough arguments for format string".into());
            }
            width = args[ai].to_num()? as i64;
            ai += 1;
            if width < 0 {
                left = true;
                width = width.saturating_abs();
            }
        } else {
            let ws = fi;
            while fi < fb.len() && fb[fi].is_ascii_digit() {
                fi += 1;
            }
            if fi > ws {
                width = fmt[ws..fi].parse().map_err(|_| "format width overflow")?;
            }
        }
        // precision, optionally from an argument
        let mut prec: Option<usize> = None;
        if fi < fb.len() && fb[fi] == b'.' {
            fi += 1;
            if fi < fb.len() && fb[fi] == b'*' {
                fi += 1;
                if ai >= args.len() {
                    return Err("not enough arguments for format string".into());
                }
                let p = args[ai].to_num()? as i64;
                ai += 1;
                if p >= 0 {
                    prec = Some(p as usize);
                }
            } else {
                let ps = fi;
                while fi < fb.len() && fb[fi].is_ascii_digit() {
                    fi += 1;
                }
                prec = Some(if fi > ps {
                    fmt[ps..fi]
                        .parse()
                        .map_err(|_| "format precision overflow")?
                } else {
                    0
                });
            }
        }
        // length modifiers are accepted and ignored
        while fi < fb.len() && matches!(fb[fi], b'h' | b'l' | b'L' | b'z' | b't' | b'j') {
            fi += 1;
        }
        if fi >= fb.len() {
            out.push_str(&fmt[start..]);
            break;
        }
        let conv = fb[fi];
        fi += 1;
        if !matches!(
            conv,
            b'd' | b'i'
                | b'u'
                | b'x'
                | b'X'
                | b'o'
                | b'f'
                | b'F'
                | b'e'
                | b'E'
                | b'g'
                | b'G'
                | b'a'
                | b'A'
                | b'c'
                | b's'
        ) {
            // unknown conversion: copy verbatim, no argument is consumed
            if !fmt.is_char_boundary(fi) {
                return Err("invalid format conversion".into());
            }
            out.push_str(&fmt[start..fi]);
            continue;
        }
        if ai >= args.len() {
            return Err("not enough arguments for format string".into());
        }
        let val = &args[ai];
        ai += 1;
        if width > 1048576 || prec.is_some_and(|n| n > 1048576) {
            return Err("format field exceeds limit".into());
        }
        let piece = format_conv(
            conv,
            val,
            val.to_num()?,
            width as usize,
            left,
            zero,
            plus,
            space,
            alt,
            prec,
            convfmt,
        );
        out.push_str(&piece);
    }
    Ok(out)
}

fn unsigned(number: f64) -> u64 {
    if number < 0.0 {
        number as i64 as u64
    } else {
        number as u64
    }
}

#[allow(clippy::too_many_arguments)]
fn format_conv(
    conv: u8,
    val: &Value,
    number: f64,
    width: usize,
    left: bool,
    zero: bool,
    plus: bool,
    space: bool,
    alt: bool,
    prec: Option<usize>,
    convfmt: &str,
) -> String {
    if matches!(
        conv,
        b'd' | b'i'
            | b'u'
            | b'x'
            | b'X'
            | b'o'
            | b'f'
            | b'F'
            | b'e'
            | b'E'
            | b'g'
            | b'G'
            | b'a'
            | b'A'
    ) {
        let n = number;
        if !n.is_finite() {
            return pad_num("", &inf_str(n), width, left, zero);
        }
    }
    match conv {
        b'd' | b'i' => {
            let v = number as i64;
            let zero = zero && prec.is_none();
            let body = match prec {
                Some(p) => pad_prec(&v.unsigned_abs().to_string(), p),
                None => v.unsigned_abs().to_string(),
            };
            let sign = if v < 0 {
                "-"
            } else if plus {
                "+"
            } else if space {
                " "
            } else {
                ""
            };
            pad_num(sign, &body, width, left, zero)
        }
        b'u' => {
            let v = unsigned(number);
            let zero = zero && prec.is_none();
            let body = match prec {
                Some(p) => pad_prec(&v.to_string(), p),
                None => v.to_string(),
            };
            pad_num("", &body, width, left, zero)
        }
        b'x' | b'X' | b'o' => {
            let v = unsigned(number);
            let zero = zero && prec.is_none();
            let mut body = if conv == b'x' {
                format!("{:x}", v)
            } else if conv == b'X' {
                format!("{:X}", v)
            } else {
                format!("{:o}", v)
            };
            if let Some(p) = prec {
                body = pad_prec(&body, p);
            }
            if alt && v != 0 && !body.starts_with('0') {
                if conv == b'o' {
                    body.insert(0, '0');
                } else if conv == b'x' {
                    body.insert_str(0, "0x");
                } else {
                    body.insert_str(0, "0X");
                }
            }
            pad_num("", &body, width, left, zero)
        }
        b'f' | b'F' => {
            let n = number;
            let p = prec.unwrap_or(6);
            let mut body = format!("{:.*}", p, n.abs());
            if alt && !body.contains('.') {
                body.push('.');
            }
            pad_num(&float_sign(n, plus, space), &body, width, left, zero)
        }
        b'e' | b'E' => {
            let n = number;
            let p = prec.unwrap_or(6);
            let mut body = fmt_e(n.abs(), p, conv == b'E');
            if alt {
                body = force_dot_e(body, conv == b'E');
            }
            pad_num(&float_sign(n, plus, space), &body, width, left, zero)
        }
        b'g' | b'G' => {
            let n = number;
            let p = prec.unwrap_or(6);
            let body = fmt_g(n.abs(), p, conv == b'G', alt);
            pad_num(&float_sign(n, plus, space), &body, width, left, zero)
        }
        b'a' | b'A' => {
            let body = fmt_a(number, prec, conv == b'A');
            pad_num("", &body, width, left, zero)
        }
        b'c' => {
            let ch = match val {
                Value::Scalar(s) if s.numval => char::from((s.num() % 256.0) as i16 as u8),
                _ => sstr(val, convfmt).chars().next().unwrap_or('\0'),
            };
            let body = ch.to_string();
            pad_num("", &body, width, left, zero)
        }
        b's' => {
            let mut body = sstr(val, convfmt);
            if let Some(p) = prec {
                let chars: Vec<char> = body.chars().collect();
                if chars.len() > p {
                    body = chars[..p].iter().collect();
                }
            }
            pad_num("", &body, width, left, false)
        }
        _ => String::new(),
    }
}

/// Sign prefix for the floating conversions (handles negative zero).
fn float_sign(n: f64, plus: bool, space: bool) -> String {
    if n.is_sign_negative() {
        "-".to_string()
    } else if plus {
        "+".to_string()
    } else if space {
        " ".to_string()
    } else {
        String::new()
    }
}

/// %e with a sign and at least two exponent digits: 1.234500e+03.
fn fmt_e(n: f64, p: usize, upper: bool) -> String {
    let s = if upper {
        format!("{:.*E}", p, n)
    } else {
        format!("{:.*e}", p, n)
    };
    let sep = if upper { 'E' } else { 'e' };
    match s.find(sep) {
        Some(epos) => {
            let (mant, exps) = s.split_at(epos);
            let exp: i32 = exps[1..].parse().unwrap_or(0);
            format!(
                "{}{}{}{:02}",
                mant,
                sep,
                if exp < 0 { "-" } else { "+" },
                exp.unsigned_abs()
            )
        }
        None => s,
    }
}

/// Remove trailing zeros from the mantissa of an %e style number.
fn strip_e_zeros(s: String, upper: bool) -> String {
    let sep = if upper { 'E' } else { 'e' };
    let Some(epos) = s.find(sep) else { return s };
    let mut mant = s[..epos].to_string();
    if mant.contains('.') {
        while mant.ends_with('0') {
            mant.pop();
        }
        if mant.ends_with('.') {
            mant.pop();
        }
    }
    format!("{}{}", mant, &s[epos..])
}

/// %#: always keep a decimal point in the mantissa.
fn force_dot_e(s: String, upper: bool) -> String {
    let sep = if upper { 'E' } else { 'e' };
    let Some(epos) = s.find(sep) else { return s };
    let mut mant = s[..epos].to_string();
    if !mant.contains('.') {
        mant.push('.');
    }
    format!("{}{}", mant, &s[epos..])
}

/// %g: significant digits, style e when the exponent is out of range.
fn fmt_g(n: f64, p: usize, upper: bool, alt: bool) -> String {
    if !n.is_finite() {
        return if upper {
            format!("{:E}", n)
        } else {
            format!("{:e}", n)
        };
    }
    let p = if p == 0 { 1 } else { p };
    let es = format!("{:e}", n);
    let exp: i32 = es
        .split('e')
        .nth(1)
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    if exp < -4 || exp >= p as i32 {
        let s = fmt_e(n, p - 1, upper);
        if alt {
            force_dot_e(s, upper)
        } else {
            strip_e_zeros(s, upper)
        }
    } else {
        let dp = (p as i32 - 1 - exp) as usize;
        let mut body = format!("{:.*}", dp, n);
        if !alt {
            if body.contains('.') {
                while body.ends_with('0') {
                    body.pop();
                }
                if body.ends_with('.') {
                    body.pop();
                }
            }
        } else if !body.contains('.') {
            body.push('.');
        }
        body
    }
}

/// %a: IEEE hex float such as 0x1.999999999999ap-4.
fn fmt_a(n: f64, prec: Option<usize>, upper: bool) -> String {
    if n.is_nan() || n.is_infinite() {
        return if upper {
            format!("{:E}", n)
        } else {
            format!("{:e}", n)
        };
    }
    let neg = n.is_sign_negative();
    let a = n.abs();
    let (mut e, digits) = if a == 0.0 {
        (0i32, String::new())
    } else {
        // m * 2^e with m in [1, 2)
        let mut e = 0i32;
        let mut m = a;
        while m >= 2.0 {
            m /= 2.0;
            e += 1;
        }
        while m < 1.0 {
            m *= 2.0;
            e -= 1;
        }
        let mut frac = m - 1.0;
        let mut digits = String::new();
        // 13 hex digits cover the 52 bit mantissa exactly
        let limit = prec.unwrap_or(13).max(1);
        let mut count = 0;
        while frac > 0.0 && count < limit + 1 {
            frac *= 16.0;
            let d = (frac as u8) as f64;
            digits.push(core::char::from_digit(d as u32, 16).unwrap_or('0'));
            frac -= d;
            count += 1;
        }
        (e, digits)
    };
    let limit = prec.unwrap_or(13).max(1);
    let mut v: Vec<char> = digits.chars().take(limit).collect();
    if digits.chars().nth(limit).is_some_and(|c| c >= '5') {
        // round half up, carrying into the integer part
        let mut j = v.len();
        let mut rolled = true;
        while j > 0 {
            j -= 1;
            let d = v[j].to_digit(16).unwrap_or(0) + 1;
            if d <= 15 {
                v[j] = core::char::from_digit(d, 16).unwrap_or('0');
                rolled = false;
                break;
            }
            v[j] = '0';
        }
        if rolled {
            v = vec!['0'; limit];
            e += 1;
        }
    }
    if prec.is_some() {
        while v.len() < limit {
            v.push('0');
        }
    }
    let mut digits: String = v.into_iter().collect();
    if prec.is_none() {
        while digits.ends_with('0') {
            digits.pop();
        }
    }
    if upper {
        digits = digits.to_uppercase();
    }
    let mut out = String::new();
    if neg {
        out.push('-');
    }
    out.push_str(if upper { "0X" } else { "0x" });
    if a == 0.0 {
        out.push('0');
    } else {
        out.push('1');
        if !digits.is_empty() {
            out.push('.');
            out.push_str(&digits);
        }
    }
    out.push(if upper { 'P' } else { 'p' });
    out.push(if e < 0 { '-' } else { '+' });
    out.push_str(&e.unsigned_abs().to_string());
    out
}

/// Zero-pad a digit string to the printf precision.
fn pad_prec(body: &str, p: usize) -> String {
    let len = body.chars().count();
    if len >= p {
        body.to_string()
    } else {
        format!("{:0>width$}", body, width = p)
    }
}

/// Pad a finished conversion body with its sign.
fn pad_num(sign: &str, body: &str, width: usize, left: bool, zero: bool) -> String {
    let total = sign.chars().count() + body.chars().count();
    if total >= width {
        return format!("{}{}", sign, body);
    }
    let fill = width - total;
    if left {
        format!("{}{}{}", sign, body, " ".repeat(fill))
    } else if zero {
        format!("{}{}{}", sign, "0".repeat(fill), body)
    } else {
        format!("{}{}{}", " ".repeat(fill), sign, body)
    }
}

/// strtonum: decimal, 0x hex and leading-zero octal prefixes.
pub(super) fn parse_strtonum(s: &str) -> f64 {
    let t = s.trim_start();
    let b = t.as_bytes();
    let mut i = 0;
    let mut neg = false;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        neg = b[i] == b'-';
        i += 1;
    }
    let rest = &t[i..];
    let rb = rest.as_bytes();
    let scale = |v: f64| -> f64 { if neg { -v } else { v } };
    // 0x1f style hex
    if rb.len() > 2 && rb[0] == b'0' && matches!(rb[1], b'x' | b'X') && rb[2].is_ascii_hexdigit() {
        let mut j = 2;
        let mut v = 0.0;
        while j < rb.len() && rb[j].is_ascii_hexdigit() {
            let c = rb[j];
            let d = if c.is_ascii_digit() {
                (c - b'0') as f64
            } else {
                ((c | 0x20) - b'a' + 10) as f64
            };
            v = v * 16.0 + d;
            j += 1;
        }
        return scale(v);
    }
    // leading zero: octal when every digit of the run is an octal digit
    if rb.len() >= 2 && rb[0] == b'0' && rb[1].is_ascii_digit() {
        let mut j = 1;
        while j < rb.len() && rb[j].is_ascii_digit() {
            j += 1;
        }
        let run = &rest[..j];
        if run.bytes().all(|c| (b'0'..=b'7').contains(&c)) {
            let mut v = 0.0;
            for c in run.bytes() {
                v = v * 8.0 + (c - b'0') as f64;
            }
            return scale(v);
        }
        // contains 8 or 9: plain decimal
        let v = crate::value::parse_num(rest);
        return if neg { -v } else { v };
    }
    let v = crate::value::parse_num(rest);
    if neg { -v } else { v }
}
fn valid_float_format(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2
        && b[0] == b'%'
        && b"eEfFgG".contains(&b[b.len() - 1])
        && b[1..b.len() - 1]
            .iter()
            .all(|c| c.is_ascii_digit() || b".+- #".contains(c))
}
