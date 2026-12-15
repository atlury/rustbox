use crate::value::Value;
use alloc::{
    borrow::Cow,
    format,
    string::{String, ToString},
    vec::Vec,
};

fn int_str(n: f64) -> String {
    if !n.is_finite() {
        inf_str(n)
    } else if n == 0.0 {
        String::from("0")
    } else {
        format!("{:.0}", n)
    }
}

pub(super) fn inf_str(n: f64) -> String {
    format!(
        "{}{}",
        if n.is_sign_negative() { "-" } else { "+" },
        if n.is_nan() { "nan" } else { "inf" }
    )
}

pub(super) fn sstr_cow<'a>(v: &'a Value, convfmt: &str) -> Cow<'a, str> {
    match v {
        Value::Scalar(s) => {
            if s.uninit {
                Cow::Borrowed("")
            } else if s.numval {
                let n = s.num();
                if !n.is_finite() {
                    Cow::Owned(inf_str(n))
                } else if n == (n - n % 1.0) {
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

pub(super) fn sstr(v: &Value, convfmt: &str) -> String {
    sstr_cow(v, convfmt).into_owned()
}

pub(super) fn do_printf(args: &[Value], convfmt: &str) -> Result<String, String> {
    if args.is_empty() {
        return Ok(String::new());
    }
    args[0].as_scalar()?;
    let fmt = sstr(&args[0], convfmt);
    let fb = fmt.as_bytes();
    let mut out = String::new();
    let (mut fi, mut ai) = (0usize, 1usize);
    while fi < fb.len() {
        if fb[fi] != b'%' {
            let ch = fmt[fi..].chars().next().unwrap_or('\0');
            out.push(ch);
            fi += ch.len_utf8();
            continue;
        }
        let start = fi;
        fi += 1;
        if fb.get(fi) == Some(&b'%') {
            out.push('%');
            fi += 1;
            continue;
        }
        let (mut left, mut plus, mut space, mut alt, mut zero) =
            (false, false, false, false, false);
        while let Some(&b) = fb.get(fi) {
            match b {
                b'-' => left = true,
                b'+' => plus = true,
                b' ' => space = true,
                b'#' => alt = true,
                b'0' => zero = true,
                _ => break,
            }
            fi += 1;
        }
        let mut width: i64 = 0;
        if fb.get(fi) == Some(&b'*') {
            fi += 1;
            let arg = args.get(ai).ok_or("not enough arguments for format string")?;
            ai += 1;
            width = arg.to_num()? as i64;
            if width < 0 {
                left = true;
                width = width.saturating_abs();
            }
        } else {
            let ws = fi;
            while fb.get(fi).is_some_and(u8::is_ascii_digit) {
                fi += 1;
            }
            if fi > ws {
                width = fmt[ws..fi].parse().map_err(|_| "format width overflow")?;
            }
        }
        let mut prec: Option<usize> = None;
        if fb.get(fi) == Some(&b'.') {
            fi += 1;
            if fb.get(fi) == Some(&b'*') {
                fi += 1;
                let arg = args.get(ai).ok_or("not enough arguments for format string")?;
                ai += 1;
                let p = arg.to_num()? as i64;
                if p >= 0 {
                    prec = Some(p as usize);
                }
            } else {
                let ps = fi;
                while fb.get(fi).is_some_and(u8::is_ascii_digit) {
                    fi += 1;
                }
                prec = Some(if fi > ps {
                    fmt[ps..fi].parse().map_err(|_| "format precision overflow")?
                } else {
                    0
                });
            }
        }
        while fb
            .get(fi)
            .is_some_and(|b| matches!(b, b'h' | b'l' | b'L' | b'z' | b't' | b'j'))
        {
            fi += 1;
        }
        let Some(&conv) = fb.get(fi) else {
            out.push_str(&fmt[start..]);
            break;
        };
        fi += 1;
        if !b"diuxXofFeEgGaAcs".contains(&conv) {
            if !fmt.is_char_boundary(fi) {
                return Err("invalid format conversion".into());
            }
            out.push_str(&fmt[start..fi]);
            continue;
        }
        let val = args.get(ai).ok_or("not enough arguments for format string")?;
        ai += 1;
        if width > 1_048_576 || prec.is_some_and(|n| n > 1_048_576) {
            return Err("format field exceeds limit".into());
        }
        out.push_str(&format_conv(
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
        ));
    }
    Ok(out)
}

fn unsigned(n: f64) -> u64 {
    if n < 0.0 { n as i64 as u64 } else { n as u64 }
}

#[allow(clippy::too_many_arguments)]
fn format_conv(
    conv: u8,
    val: &Value,
    n: f64,
    width: usize,
    left: bool,
    zero: bool,
    plus: bool,
    space: bool,
    alt: bool,
    prec: Option<usize>,
    convfmt: &str,
) -> String {
    if b"diuxXofFeEgGaA".contains(&conv) && !n.is_finite() {
        return pad_num("", &inf_str(n), width, left, zero);
    }
    let fsign = |x: f64| {
        if x.is_sign_negative() {
            "-"
        } else if plus {
            "+"
        } else if space {
            " "
        } else {
            ""
        }
    };
    match conv {
        b'd' | b'i' => {
            let v = n as i64;
            let s = v.unsigned_abs().to_string();
            let body = prec.map_or(s.clone(), |p| pad_prec(&s, p));
            let sign = if v < 0 {
                "-"
            } else if plus {
                "+"
            } else if space {
                " "
            } else {
                ""
            };
            pad_num(sign, &body, width, left, zero && prec.is_none())
        }
        b'u' => {
            let s = unsigned(n).to_string();
            let body = prec.map_or(s.clone(), |p| pad_prec(&s, p));
            pad_num("", &body, width, left, zero && prec.is_none())
        }
        b'x' | b'X' | b'o' => {
            let v = unsigned(n);
            let mut body = match conv {
                b'x' => format!("{:x}", v),
                b'X' => format!("{:X}", v),
                _ => format!("{:o}", v),
            };
            if let Some(p) = prec {
                body = pad_prec(&body, p);
            }
            if alt && v != 0 && !body.starts_with('0') {
                body.insert_str(
                    0,
                    match conv {
                        b'o' => "0",
                        b'x' => "0x",
                        _ => "0X",
                    },
                );
            }
            pad_num("", &body, width, left, zero && prec.is_none())
        }
        b'f' | b'F' => {
            let mut body = format!("{:.*}", prec.unwrap_or(6), n.abs());
            if alt && !body.contains('.') {
                body.push('.');
            }
            pad_num(fsign(n), &body, width, left, zero)
        }
        b'e' | b'E' => {
            let mut body = fmt_e(n.abs(), prec.unwrap_or(6), conv == b'E');
            if alt {
                body = edit_e_mant(body, conv == b'E', true);
            }
            pad_num(fsign(n), &body, width, left, zero)
        }
        b'g' | b'G' => {
            let body = fmt_g(n.abs(), prec.unwrap_or(6), conv == b'G', alt);
            pad_num(fsign(n), &body, width, left, zero)
        }
        b'a' | b'A' => pad_num("", &fmt_a(n, prec, conv == b'A'), width, left, zero),
        b'c' => {
            let ch = match val {
                Value::Scalar(s) if s.numval => char::from((s.num() % 256.0) as i16 as u8),
                _ => sstr(val, convfmt).chars().next().unwrap_or('\0'),
            };
            pad_num("", &ch.to_string(), width, left, zero)
        }
        b's' => {
            let mut body = sstr(val, convfmt);
            if let Some(p) = prec
                && let Some((byte_idx, _)) = body.char_indices().nth(p)
            {
                body.truncate(byte_idx);
            }
            pad_num("", &body, width, left, false)
        }
        _ => String::new(),
    }
}

fn fmt_e(n: f64, p: usize, upper: bool) -> String {
    let s = if upper {
        format!("{:.*E}", p, n)
    } else {
        format!("{:.*e}", p, n)
    };
    let sep = if upper { 'E' } else { 'e' };
    let Some((mant, exps)) = s.split_once(sep) else {
        return s;
    };
    let exp: i32 = exps.parse().unwrap_or(0);
    format!(
        "{}{}{}{:02}",
        mant,
        sep,
        if exp < 0 { "-" } else { "+" },
        exp.unsigned_abs()
    )
}

fn edit_e_mant(s: String, upper: bool, force_dot: bool) -> String {
    let sep = if upper { 'E' } else { 'e' };
    let Some(epos) = s.find(sep) else { return s };
    let mut mant = s[..epos].to_string();
    if force_dot {
        if !mant.contains('.') {
            mant.push('.');
        }
    } else if mant.contains('.') {
        while mant.ends_with('0') {
            mant.pop();
        }
        if mant.ends_with('.') {
            mant.pop();
        }
    }
    format!("{}{}", mant, &s[epos..])
}

fn fmt_g(n: f64, p: usize, upper: bool, alt: bool) -> String {
    if !n.is_finite() {
        return if upper { format!("{:E}", n) } else { format!("{:e}", n) };
    }
    let p = p.max(1);
    let es = format!("{:e}", n);
    let exp: i32 = es.split('e').nth(1).and_then(|x| x.parse().ok()).unwrap_or(0);
    if exp < -4 || exp >= p as i32 {
        edit_e_mant(fmt_e(n, p - 1, upper), upper, alt)
    } else {
        let mut body = format!("{:.*}", (p as i32 - 1 - exp) as usize, n);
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

/// Exact IEEE-754 bit-extracted `%a`/`%A` hex float formatter.
fn fmt_a(n: f64, prec: Option<usize>, upper: bool) -> String {
    if !n.is_finite() {
        return if upper { format!("{:E}", n) } else { format!("{:e}", n) };
    }
    let bits = n.to_bits();
    let neg = (bits >> 63) != 0;
    let raw_exp = ((bits >> 52) & 0x7ff) as i32;
    let raw_mant = bits & ((1u64 << 52) - 1);
    let hex_tbl = if upper { b"0123456789ABCDEF" } else { b"0123456789abcdef" };

    let (mut exp, mut nibbles) = if raw_exp == 0 && raw_mant == 0 {
        (0i32, Vec::new())
    } else {
        let (mut e, mut m) = if raw_exp == 0 {
            let shift = raw_mant.leading_zeros() - 11; // normalize subnormal to bit 52
            (-1022 - shift as i32, (raw_mant << shift) & ((1u64 << 52) - 1))
        } else {
            (raw_exp - 1023, raw_mant)
        };
        let mut nibs = Vec::with_capacity(13);
        for _ in 0..13 {
            nibs.push(((m >> 48) & 0xf) as u8);
            m <<= 4;
        }
        if let Some(p) = prec {
            if p < 13 {
                let half_up = nibs[p] >= 8;
                nibs.truncate(p);
                if half_up {
                    let mut carry = true;
                    for d in nibs.iter_mut().rev() {
                        if *d < 15 {
                            *d += 1;
                            carry = false;
                            break;
                        }
                        *d = 0;
                    }
                    if carry {
                        e += 1;
                    }
                }
            } else {
                nibs.resize(p, 0);
            }
        } else {
            while nibs.last() == Some(&0) {
                nibs.pop();
            }
        }
        let _ = m;
        (e, nibs)
    };
    if raw_exp == 0 && raw_mant == 0 && let Some(p) = prec {
        nibbles.resize(p, 0);
        exp = 0;
    }

    let mut out = String::new();
    if neg {
        out.push('-');
    }
    out.push_str(if upper { "0X" } else { "0x" });
    out.push(if raw_exp == 0 && raw_mant == 0 { '0' } else { '1' });
    if !nibbles.is_empty() {
        out.push('.');
        for d in nibbles {
            out.push(hex_tbl[d as usize] as char);
        }
    }
    out.push(if upper { 'P' } else { 'p' });
    out.push(if exp < 0 { '-' } else { '+' });
    out.push_str(&exp.unsigned_abs().to_string());
    out
}

fn pad_prec(body: &str, p: usize) -> String {
    if body.chars().count() >= p {
        body.to_string()
    } else {
        format!("{:0>width$}", body, width = p)
    }
}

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

pub(super) fn parse_strtonum(s: &str) -> f64 {
    let t = s.trim_start();
    let (neg, rest) = if let Some(r) = t.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = t.strip_prefix('+') {
        (false, r)
    } else {
        (false, t)
    };
    let rb = rest.as_bytes();
    let v = if rb.len() > 2 && rb[0] == b'0' && matches!(rb[1], b'x' | b'X') && rb[2].is_ascii_hexdigit() {
        let mut acc = 0.0;
        for &c in rb[2..].iter().take_while(|c| c.is_ascii_hexdigit()) {
            let d = if c.is_ascii_digit() {
                (c - b'0') as f64
            } else {
                ((c | 0x20) - b'a' + 10) as f64
            };
            acc = acc * 16.0 + d;
        }
        acc
    } else if rb.len() >= 2 && rb[0] == b'0' && rb[1].is_ascii_digit() {
        let digits = rb.iter().take_while(|c| c.is_ascii_digit()).count();
        let run = &rb[..digits];
        if run.iter().all(|c| (b'0'..=b'7').contains(c)) {
            run.iter().fold(0.0, |acc, &c| acc * 8.0 + (c - b'0') as f64)
        } else {
            crate::value::parse_num(rest)
        }
    } else {
        crate::value::parse_num(rest)
    };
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
