// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    append_usage_builtin_warning, format_error, format_missing_operand, format_version,
};
use rustbox_core::extfloat80::{ExtFloat80, FloatConv, FloatFormatSpec, format_extfloat, parse_f80};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mcel::decode_utf8_char;
use rustbox_core::quote::{quote_locale, quote_shell_escape};
use rustbox_sys::primitives::Sys;

use crate::common::{
    StdoutBuf, current_locale, emit_stderr, emit_stdout_exit, is_posixly_correct,
    locale_decimal_point,
};

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_bytes!(
        out,
        b"Usage: ",
        program_name,
        b" FORMAT [ARGUMENT]...\n  or:  ",
        program_name,
        b" OPTION\nPrint ARGUMENT(s) according to FORMAT, or execute according to OPTION:\n\n",
        HELP_OPTION_DESCRIPTION,
        VERSION_OPTION_DESCRIPTION,
        concat!(
            "\nFORMAT controls the output as in C printf.  Interpreted sequences are:\n\n",
            "  \\\"      double quote\n  \\\\      backslash\n  \\a      alert (bell)\n",
            "  \\b      backspace\n  \\c      produce no further output\n  \\e      escape\n",
            "  \\f      form feed\n  \\n      new line\n  \\r      carriage return\n",
            "  \\t      horizontal tab\n  \\v      vertical tab\n",
            "  \\NNN    byte with octal value NNN (1 to 3 digits)\n",
            "  \\xHH    byte with hexadecimal value HH (1 to 2 digits)\n",
            "  \\uHHHH  Unicode (ISO/IEC 10646) character with hex value HHHH (4 digits)\n",
            "  \\UHHHHHHHH  Unicode character with hex value HHHHHHHH (8 digits)\n\n",
            "  %%      a single %\n",
            "  %b      ARGUMENT as a string with '\\' escapes interpreted,\n",
            "          except that octal escapes should have a leading 0 like \\0NNN\n",
            "  %q      ARGUMENT is printed in a format that can be reused as shell input,\n",
            "          escaping non-printable characters with the POSIX $'' syntax\n\n",
            "and all C printf(3) format specifications ending with one of diouxXfaAeEgGcs,\n",
            "with ARGUMENTs converted to proper type first.\n",
            "FORMAT is reused to convert all specified arguments.\n",
            "The following table shows supported conversion specifiers,\n",
            "with examples including usage of width, precision, and flags.\n\n",
            "  CONVERSION  Shell format example        Output\n",
            "  %s          '[%10s]' 'left pad'         [  left pad]\n",
            "  %s          '[%-10s]' 'right pad'       [right pad ]\n",
            "  %c %s       '%c %.3s' un unibyte        u uni\n\n",
            "  %d %i       \"%'d ;%04i\" 1234 '-1'       1,234 ;-001\n",
            "  %o          '%#o' $((2#110100100))      0644\n",
            "  %u          '%u' 0xFFFFFFFF             4294967295\n",
            "  %x          '0x%08x' 11259375           0x00abcdef\n\n",
            "  %a %f       '%1$a %1$f' 0.0009765625    0x8p-13 0.000977\n",
            "  %e %f       '%1$e %1$f' 123.456789      1.234568e+02 123.456789\n",
            "  %g          '%1$g %1$.2g' 1.2345678e3   1234.57 1.2e+03\n\n",
            "  %b          '%bfoo' 'bar\\cbaz' qux      bar\n",
            "  %q          '%q ' 'a' \\;b $'c\\n'        a ';b' 'c'$'\\n'\n",
        )
        .as_bytes(),
    );
    append_usage_builtin_warning(&mut out, "printf");
    append_ancillary_info(&mut out, "printf");
    out
}

fn hex_val(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some(u32::from(b - b'0')),
        b'a'..=b'f' => Some(u32::from(b - b'a' + 10)),
        b'A'..=b'F' => Some(u32::from(b - b'A' + 10)),
        _ => None,
    }
}

fn emit_escape(
    out: &mut StdoutBuf<'_, '_>,
    fmt: &[u8],
    i: usize,
    percent_b: bool,
) -> Result<(usize, bool), i32> {
    if i >= fmt.len() {
        out.push(b'\\')?;
        return Ok((i, false));
    }
    let c = fmt[i];
    if c == b'c' {
        return Ok((i + 1, true));
    }
    if let Some(ch) = match c {
        b'a' => Some(0x07),
        b'b' => Some(0x08),
        b'e' => Some(0x1b),
        b'f' => Some(0x0c),
        b'n' => Some(b'\n'),
        b'r' => Some(b'\r'),
        b't' => Some(b'\t'),
        b'v' => Some(0x0b),
        b'\\' | b'"' => Some(c),
        _ => None,
    } {
        out.push(ch)?;
        return Ok((i + 1, false));
    }
    match c {
        b'x' => {
            let (mut val, mut k, mut cnt) = (0u8, i + 1, 0);
            while k < fmt.len() && cnt < 2 && let Some(d) = hex_val(fmt[k]) {
                val = (val << 4) | (d as u8);
                k += 1;
                cnt += 1;
            }
            if cnt == 0 {
                emit_stderr(out.sys, &format_error(out.program_name, None, b"missing hexadecimal number in escape"));
                return Err(1);
            }
            out.push(val)?;
            Ok((k, false))
        }
        b'0'..=b'7' => {
            let mut k = i + usize::from(percent_b && fmt[i] == b'0');
            let (mut val, mut cnt) = (0u32, 0);
            while k < fmt.len() && cnt < 3 && (b'0'..=b'7').contains(&fmt[k]) {
                val = val * 8 + u32::from(fmt[k] - b'0');
                k += 1;
                cnt += 1;
            }
            out.push((val & 0xff) as u8)?;
            Ok((k, false))
        }
        b'u' | b'U' => {
            let need = if c == b'u' { 4 } else { 8 };
            let (mut val, mut k, mut cnt) = (0u32, i + 1, 0);
            while k < fmt.len() && cnt < need && let Some(d) = hex_val(fmt[k]) {
                val = (val << 4) | d;
                k += 1;
                cnt += 1;
            }
            if cnt < need {
                emit_stderr(out.sys, &format_error(out.program_name, None, b"missing hexadecimal number in escape"));
                return Err(1);
            }
            if (0xd800..=0xdfff).contains(&val) || val > 0x10ffff {
                let m = if c == b'u' {
                    format!("invalid universal character name \\u{val:04x}")
                } else {
                    format!("invalid universal character name \\U{val:08x}")
                };
                emit_stderr(out.sys, &format_error(out.program_name, None, m.as_bytes()));
                return Err(1);
            }
            if let Some(ch) = char::from_u32(val) {
                let mut buf = [0u8; 4];
                out.extend(ch.encode_utf8(&mut buf).as_bytes())?;
            }
            Ok((k, false))
        }
        _ => {
            out.push(b'\\')?;
            out.push(c)?;
            Ok((i + 1, false))
        }
    }
}

fn char_constant_value(arg: &[u8], locale: LocaleKind, posix: bool, prog: &[u8], sys: &mut Sys) -> Option<u32> {
    if arg.len() < 2 || (arg[0] != b'\'' && arg[0] != b'"') {
        return None;
    }
    let rest = &arg[1..];
    let (cp, rem) = match locale {
        LocaleKind::Utf8 => decode_utf8_char(rest).map_or((u32::from(rest[0]), &rest[1..]), |(ch, len)| (u32::from(ch), &rest[len..])),
        LocaleKind::Posix | LocaleKind::Iso88591 => (u32::from(rest[0]), &rest[1..]),
    };
    if !rem.is_empty() && !posix {
        let mut msg = Vec::from(&b"warning: "[..]);
        push_bytes!(msg, rem, b": character(s) following character constant have been ignored");
        emit_stderr(sys, &format_error(prog, None, &msg));
    }
    Some(cp)
}

fn emit_numeric_err(raw: &[u8], msg: &[u8], program_name: &[u8], locale: LocaleKind, sys: &mut Sys) {
    let mut full = quote_locale(raw, locale);
    push_bytes!(full, b": ", msg);
    emit_stderr(sys, &format_error(program_name, None, &full));
}

fn parse_c_int_core(
    arg: &[u8],
    signed: bool,
    posix: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut Sys,
    exit_code: &mut i32,
) -> (u128, bool, bool) {
    if let Some(cp) = char_constant_value(arg, locale, posix, program_name, sys) {
        return (u128::from(cp), false, false);
    }
    let mut i = 0usize;
    while i < arg.len() && arg[i].is_ascii_whitespace() {
        i += 1;
    }
    let neg = if i < arg.len() && (arg[i] == b'+' || arg[i] == b'-') {
        let n = arg[i] == b'-';
        i += 1;
        n
    } else {
        false
    };
    let (radix, mut k) = if arg[i..].starts_with(b"0x") || arg[i..].starts_with(b"0X") {
        (16u128, i + 2)
    } else if arg[i..].starts_with(b"0") {
        (8u128, i)
    } else {
        (10u128, i)
    };
    let limit = if signed {
        (i64::MAX as u128) + u128::from(neg)
    } else {
        u64::MAX as u128
    };
    let (mut val, mut saw, mut overflowed) = (0u128, false, false);
    while k < arg.len() && let Some(d) = hex_val(arg[k]).map(u128::from) && d < radix {
        saw = true;
        match val.checked_mul(radix).and_then(|v| v.checked_add(d)) {
            Some(next) if next <= limit => val = next,
            _ => {
                overflowed = true;
                val = limit;
            }
        }
        k += 1;
    }
    if !saw {
        emit_numeric_err(arg, b"expected a numeric value", program_name, locale, sys);
        *exit_code = 1;
        return (0, false, false);
    }
    if overflowed {
        emit_numeric_err(arg, b"Numerical result out of range", program_name, locale, sys);
        *exit_code = 1;
    } else if k < arg.len() {
        emit_numeric_err(arg, b"value not completely converted", program_name, locale, sys);
        *exit_code = 1;
    }
    (val, neg, overflowed)
}

fn parse_imax(
    arg: &[u8],
    posix: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut Sys,
    exit_code: &mut i32,
) -> (i64, bool) {
    let (val, neg, ovf) = parse_c_int_core(arg, true, posix, program_name, locale, sys, exit_code);
    let res = if neg {
        if val > i64::MAX as u128 { i64::MIN } else { -(val as i64) }
    } else {
        val as i64
    };
    (res, ovf)
}

fn parse_umax(
    arg: &[u8],
    posix: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut Sys,
    exit_code: &mut i32,
) -> u64 {
    let (val, neg, ovf) = parse_c_int_core(arg, false, posix, program_name, locale, sys, exit_code);
    if ovf {
        u64::MAX
    } else if neg {
        (val as u64).wrapping_neg()
    } else {
        val as u64
    }
}

fn parse_ldbl(
    arg: &[u8],
    dec_pt: u8,
    posix: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut Sys,
    exit_code: &mut i32,
) -> ExtFloat80 {
    if let Some(cp) = char_constant_value(arg, locale, posix, program_name, sys) {
        return ExtFloat80::from_u64(u64::from(cp));
    }
    let parsed = match parse_f80(arg, dec_pt) {
        Some(p) if p.consumed == arg.len() => Some(p),
        first if dec_pt != b'.' => parse_f80(arg, b'.').or(first),
        first => first,
    };
    match parsed {
        Some(p) => {
            if p.consumed < arg.len() {
                emit_numeric_err(arg, b"value not completely converted", program_name, locale, sys);
                *exit_code = 1;
            }
            p.value
        }
        None => {
            emit_numeric_err(arg, b"expected a numeric value", program_name, locale, sys);
            *exit_code = 1;
            ExtFloat80::ZERO
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn format_int_field(
    out: &mut StdoutBuf<'_, '_>,
    val: i128,
    radix: u32,
    upper: bool,
    signed: bool,
    left: bool,
    plus: bool,
    space: bool,
    alt: bool,
    zero: bool,
    width: Option<usize>,
    prec: Option<usize>,
) -> Result<(), i32> {
    let neg = signed && val < 0;
    let abs_v = if neg { (-val) as u128 } else { val as u128 };
    let digits = if abs_v == 0 && prec == Some(0) {
        Vec::new()
    } else {
        match (radix, upper) {
            (8, _) => format!("{abs_v:o}").into_bytes(),
            (16, true) => format!("{abs_v:X}").into_bytes(),
            (16, false) => format!("{abs_v:x}").into_bytes(),
            _ => format!("{abs_v}").into_bytes(),
        }
    };
    let mut prefix: Vec<u8> = Vec::new();
    if neg {
        prefix.push(b'-');
    } else if signed && plus {
        prefix.push(b'+');
    } else if signed && space {
        prefix.push(b' ');
    }
    let mut body_prefix = Vec::new();
    if alt && abs_v != 0 {
        if radix == 16 {
            prefix.extend_from_slice(if upper { b"0X" } else { b"0x" });
        } else if radix == 8 && digits.first() != Some(&b'0') {
            body_prefix.push(b'0');
        }
    } else if alt && radix == 8 && prec == Some(0) {
        body_prefix.push(b'0');
    }
    let p_zeros = prec.unwrap_or(0).saturating_sub(digits.len() + body_prefix.len());
    let pad = width.unwrap_or(0).saturating_sub(prefix.len() + body_prefix.len() + p_zeros + digits.len());
    if left {
        out.extend(&prefix)?;
        out.extend(&body_prefix)?;
        out.repeat(b'0', p_zeros)?;
        out.extend(&digits)?;
        out.repeat(b' ', pad)
    } else if zero && prec.is_none() {
        out.extend(&prefix)?;
        out.repeat(b'0', pad)?;
        out.extend(&body_prefix)?;
        out.repeat(b'0', p_zeros)?;
        out.extend(&digits)
    } else {
        out.repeat(b' ', pad)?;
        out.extend(&prefix)?;
        out.extend(&body_prefix)?;
        out.repeat(b'0', p_zeros)?;
        out.extend(&digits)
    }
}

fn emit_float_field(out: &mut StdoutBuf<'_, '_>, v: ExtFloat80, spec: FloatFormatSpec) -> Result<(), i32> {
    let Some(w) = spec.width.filter(|&w| w > 4096) else {
        return out.extend(&format_extfloat(v, &spec));
    };
    let mut bare_spec = spec;
    bare_spec.width = None;
    let formatted = format_extfloat(v, &bare_spec);
    let pad = w.saturating_sub(formatted.len());
    if spec.left_justify {
        out.extend(&formatted)?;
        out.repeat(b' ', pad)
    } else if spec.zero_pad && v.is_finite() {
        let (sign, rest) = if matches!(formatted.first(), Some(b'-' | b'+' | b' ')) {
            (&formatted[..1], &formatted[1..])
        } else {
            (&b""[..], formatted.as_slice())
        };
        out.extend(sign)?;
        out.repeat(b'0', pad)?;
        out.extend(rest)
    } else {
        out.repeat(b' ', pad)?;
        out.extend(&formatted)
    }
}

struct ArgCursor {
    curr_arg: isize,
    curr_s_arg: isize,
    end_arg: isize,
    direc_arg: isize,
}

fn get_curr_arg(pos: u8, fmt: &[u8], i: &mut usize, ac: &mut ArgCursor) {
    let mut arg: i32 = 0;
    let mut k = *i;
    if pos < 3 && k < fmt.len() && fmt[k].is_ascii_digit() {
        let mut overflow = false;
        let mut a = i32::from(fmt[k] - b'0');
        k += 1;
        while k < fmt.len() && fmt[k].is_ascii_digit() {
            match a.checked_mul(10).and_then(|x| x.checked_add(i32::from(fmt[k] - b'0'))) {
                Some(next) => a = next,
                None => overflow = true,
            }
            k += 1;
        }
        if k < fmt.len() && fmt[k] == b'$' {
            arg = if overflow { i32::MAX } else { a };
        }
    }
    let resolved: isize = if arg > 0 {
        *i = k + 1;
        let idx = (arg - 1) as isize;
        if pos == 0 {
            ac.direc_arg = idx;
        }
        idx
    } else if pos == 0 {
        ac.direc_arg = -1;
        -1
    } else if pos < 3 || ac.direc_arg < 0 {
        ac.curr_s_arg += 1;
        ac.curr_s_arg
    } else {
        ac.direc_arg
    };
    if resolved >= 0 {
        ac.curr_arg = resolved;
        if resolved > ac.end_arg {
            ac.end_arg = resolved;
        }
    }
}

fn parse_inline_bound(fmt: &[u8], i: &mut usize) -> Result<usize, ()> {
    let mut val = 0u64;
    while *i < fmt.len() && fmt[*i].is_ascii_digit() {
        val = val.saturating_mul(10).saturating_add(u64::from(fmt[*i] - b'0'));
        if val > i32::MAX as u64 {
            val = (i32::MAX as u64) + 1;
        }
        *i += 1;
    }
    if val > i32::MAX as u64 { Err(()) } else { Ok(val as usize) }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let locale = current_locale(sys);
    let posix = is_posixly_correct(sys);
    let dec_pt = locale_decimal_point(sys);

    if args.len() == 1 {
        if args[0] == b"--help" {
            return emit_stdout_exit(sys, program_name, &help_text(program_name), 1);
        }
        if args[0] == b"--version" {
            return emit_stdout_exit(sys, program_name, &format_version("printf", &["David MacKenzie"]), 1);
        }
    }
    let arg_start = usize::from(args.first() == Some(&b"--".as_slice()));
    if arg_start >= args.len() {
        emit_stderr(sys, &format_missing_operand(program_name));
        return 1;
    }

    let fmt = args[arg_start];
    let operands = &args[arg_start + 1..];
    let mut exit_code = 0i32;
    let mut base = 0usize;
    let mut out = StdoutBuf::new(sys, program_name);

    let fail_flush = |out: &mut StdoutBuf<'_, '_>, msg: &[u8]| -> i32 {
        let _ = out.flush();
        emit_stderr(out.sys, &format_error(program_name, None, msg));
        1
    };

    loop {
        let mut ac = ArgCursor { curr_arg: -1, curr_s_arg: -1, end_arg: -1, direc_arg: -1 };
        let mut i = 0usize;
        let mut stop_all = false;

        while i < fmt.len() {
            if fmt[i] == b'\\' {
                match emit_escape(&mut out, fmt, i + 1, false) {
                    Ok((next_i, stop)) => {
                        i = next_i;
                        if stop {
                            stop_all = true;
                            break;
                        }
                    }
                    Err(code) => {
                        let _ = out.flush();
                        return code;
                    }
                }
                continue;
            }
            if fmt[i] != b'%' {
                if let Err(code) = out.push(fmt[i]) {
                    return code;
                }
                i += 1;
                continue;
            }
            let dir_start = i;
            i += 1;
            if fmt.get(i) == Some(&b'%') {
                if let Err(code) = out.push(b'%') {
                    return code;
                }
                i += 1;
                continue;
            }

            get_curr_arg(0, fmt, &mut i, &mut ac);

            if fmt.get(i) == Some(&b'b') {
                i += 1;
                get_curr_arg(3, fmt, &mut i, &mut ac);
                if let Some(arg_bytes) = operands.get(base + ac.curr_arg as usize).copied() {
                    let mut k = 0usize;
                    while k < arg_bytes.len() {
                        if arg_bytes[k] == b'\\' {
                            match emit_escape(&mut out, arg_bytes, k + 1, true) {
                                Ok((nk, stop)) => {
                                    k = nk;
                                    if stop {
                                        stop_all = true;
                                        break;
                                    }
                                }
                                Err(code) => {
                                    let _ = out.flush();
                                    return code;
                                }
                            }
                        } else {
                            if let Err(code) = out.push(arg_bytes[k]) {
                                return code;
                            }
                            k += 1;
                        }
                    }
                }
                if stop_all {
                    break;
                }
                continue;
            }

            if fmt.get(i) == Some(&b'q') {
                i += 1;
                get_curr_arg(3, fmt, &mut i, &mut ac);
                if let Some(arg_bytes) = operands.get(base + ac.curr_arg as usize).copied()
                    && let Err(code) = out.extend(&quote_shell_escape(arg_bytes, locale))
                {
                    return code;
                }
                continue;
            }

            let mut ok = [false; 256];
            for &c in b"aAcdeEfFgGiosuxX" {
                ok[c as usize] = true;
            }
            let (mut left, mut plus, mut space, mut alt, mut zero) = (false, false, false, false, false);
            while i < fmt.len() {
                match fmt[i] {
                    b'I' | b'\'' => for &c in b"aAceEosxX" { ok[c as usize] = false; },
                    b'-' => left = true,
                    b'+' => plus = true,
                    b' ' => space = true,
                    b'#' => {
                        alt = true;
                        for &c in b"cdisu" { ok[c as usize] = false; }
                    }
                    b'0' => {
                        zero = true;
                        ok[b'c' as usize] = false;
                        ok[b's' as usize] = false;
                    }
                    _ => break,
                }
                i += 1;
            }

            let mut width: Option<usize> = None;
            if fmt.get(i) == Some(&b'*') {
                i += 1;
                get_curr_arg(1, fmt, &mut i, &mut ac);
                if let Some(rw) = operands.get(base + ac.curr_arg as usize).copied() {
                    let (wv, ovf) = parse_imax(rw, posix, program_name, locale, out.sys, &mut exit_code);
                    if ovf || wv < i64::from(i32::MIN) || wv > i64::from(i32::MAX) {
                        let mut msg = Vec::from(&b"invalid field width: "[..]);
                        msg.extend_from_slice(&quote_locale(rw, locale));
                        return fail_flush(&mut out, &msg);
                    }
                    if wv < 0 {
                        left = true;
                    }
                    width = Some(wv.unsigned_abs() as usize);
                } else {
                    width = Some(0);
                }
            } else if i < fmt.len() && fmt[i].is_ascii_digit() {
                let Ok(w) = parse_inline_bound(fmt, &mut i) else {
                    return fail_flush(&mut out, b"invalid conversion specification");
                };
                width = Some(w);
            }

            let mut prec: Option<usize> = None;
            if fmt.get(i) == Some(&b'.') {
                i += 1;
                ok[b'c' as usize] = false;
                if fmt.get(i) == Some(&b'*') {
                    i += 1;
                    get_curr_arg(2, fmt, &mut i, &mut ac);
                    if let Some(rp) = operands.get(base + ac.curr_arg as usize).copied() {
                        let (pv, ovf) = parse_imax(rp, posix, program_name, locale, out.sys, &mut exit_code);
                        if pv >= 0 {
                            if ovf || pv > i64::from(i32::MAX) {
                                let mut msg = Vec::from(&b"invalid precision: "[..]);
                                msg.extend_from_slice(&quote_locale(rp, locale));
                                return fail_flush(&mut out, &msg);
                            }
                            prec = Some(pv as usize);
                        }
                    } else {
                        prec = Some(0);
                    }
                } else if i < fmt.len() && fmt[i].is_ascii_digit() {
                    let Ok(p) = parse_inline_bound(fmt, &mut i) else {
                        return fail_flush(&mut out, b"invalid conversion specification");
                    };
                    prec = Some(p);
                } else {
                    prec = Some(0);
                }
            }

            while i < fmt.len() && matches!(fmt[i], b'l' | b'h' | b'L' | b'j' | b'z' | b't') {
                i += 1;
            }
            if i >= fmt.len() || !ok[fmt[i] as usize] {
                let end = (i + 1).min(fmt.len());
                let mut msg = fmt[dir_start..end].to_vec();
                msg.extend_from_slice(b": invalid conversion specification");
                return fail_flush(&mut out, &msg);
            }
            let conv = fmt[i];
            i += 1;

            get_curr_arg(3, fmt, &mut i, &mut ac);
            let arg_opt = operands.get(base + ac.curr_arg as usize).copied();

            let step_res = match conv {
                b'c' | b's' => {
                    let one = [arg_opt.and_then(|s| s.first().copied()).unwrap_or(0)];
                    let s: &[u8] = if conv == b'c' {
                        &one
                    } else {
                        let raw_s = arg_opt.unwrap_or(b"");
                        &raw_s[..prec.map_or(raw_s.len(), |p| raw_s.len().min(p))]
                    };
                    let pad = width.unwrap_or(0).saturating_sub(s.len());
                    if left { out.extend(s).and_then(|()| out.repeat(b' ', pad)) } else { out.repeat(b' ', pad).and_then(|()| out.extend(s)) }
                }
                b'd' | b'i' => {
                    let v = arg_opt.map_or(0, |a| parse_imax(a, posix, program_name, locale, out.sys, &mut exit_code).0);
                    format_int_field(&mut out, i128::from(v), 10, false, true, left, plus, space, alt, zero, width, prec)
                }
                b'u' | b'o' | b'x' | b'X' => {
                    let v = arg_opt.map_or(0, |a| parse_umax(a, posix, program_name, locale, out.sys, &mut exit_code));
                    let radix = match conv { b'o' => 8, b'x' | b'X' => 16, _ => 10 };
                    format_int_field(&mut out, i128::from(v), radix, conv == b'X', false, left, plus, space, alt, zero, width, prec)
                }
                _ => {
                    let v = arg_opt.map_or(ExtFloat80::ZERO, |a| parse_ldbl(a, dec_pt, posix, program_name, locale, out.sys, &mut exit_code));
                    let fc = match conv {
                        b'f' | b'F' => FloatConv::F,
                        b'e' | b'E' => FloatConv::E,
                        b'g' | b'G' => FloatConv::G,
                        _ => FloatConv::A,
                    };
                    emit_float_field(
                        &mut out,
                        v,
                        FloatFormatSpec {
                            conv: fc,
                            upper: conv.is_ascii_uppercase(),
                            left_justify: left,
                            plus,
                            space,
                            alt_form: alt,
                            zero_pad: zero,
                            width,
                            prec,
                            dec_pt,
                        },
                    )
                }
            };
            if let Err(code) = step_res {
                return code;
            }
        }

        if stop_all {
            if let Err(code) = out.finish() {
                return code;
            }
            return exit_code;
        }
        let args_used = if ac.end_arg < 0 { 0 } else { ((ac.end_arg + 1) as usize).min(operands.len() - base) };
        base += args_used;
        if args_used == 0 || base >= operands.len() {
            break;
        }
    }

    if let Err(code) = out.finish() {
        return code;
    }
    if base < operands.len() {
        let mut msg = Vec::from(&b"warning: ignoring excess arguments, starting with "[..]);
        msg.extend_from_slice(&quote_locale(operands[base], locale));
        emit_stderr(sys, &format_error(program_name, None, &msg));
    }
    exit_code
}
