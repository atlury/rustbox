// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{format_extra_operand, format_missing_operand, format_version};
use rustbox_core::extfloat80::{
    ExtFloat80, FloatConv, FloatFormatSpec, format_extfloat, parse_f80,
};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::quote_locale;
use rustbox_sys::primitives::Sys;

use crate::common::{
    StdoutBuf, current_locale, emit_err, emit_stderr, emit_stdout_exit, err_try_help, gnu_help,
    is_posixly_correct, locale_decimal_point,
};

const SEQ_FAST_STEP_LIMIT: u64 = 200;

const SPECS: [OptSpec<'static>; 3] = [
    OptSpec::req("format", b'f'),
    OptSpec::req("separator", b's'),
    OptSpec::flag("equal-width", b'w'),
];

#[derive(Clone, Copy)]
struct Operand {
    value: ExtFloat80,
    width: usize,
    precision: Option<i32>,
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    gnu_help(
        program_name,
        concat!(
            " [OPTION]... LAST\n",
            "  or:  @PROG@ [OPTION]... FIRST LAST\n",
            "  or:  @PROG@ [OPTION]... FIRST INCREMENT LAST\n",
            "Print numbers from FIRST to LAST, in steps of INCREMENT.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -f, --format=FORMAT\n         use printf style floating-point FORMAT\n",
            "  -s, --separator=STRING\n         use STRING to separate numbers (default: \\n)\n",
            "  -w, --equal-width\n         equalize width by padding with leading zeroes\n",
        )
        .as_bytes(),
        concat!(
            "\nIf FIRST or INCREMENT is omitted, it defaults to 1.  That is, an\n",
            "omitted INCREMENT defaults to 1 even when LAST is smaller than FIRST.\n",
            "The sequence of numbers ends when the sum of the current number and\n",
            "INCREMENT would become greater than LAST.\n",
            "FIRST, INCREMENT, and LAST are interpreted as floating point values.\n",
            "INCREMENT is usually positive if FIRST is smaller than LAST, and\n",
            "INCREMENT is usually negative if FIRST is greater than LAST.\n",
            "INCREMENT must not be 0; none of FIRST, INCREMENT and LAST may be NaN.\n",
            "FORMAT must be suitable for printing one argument of type 'double';\n",
            "it defaults to %.PRECf if FIRST, INCREMENT, and LAST are all fixed point\n",
            "decimal numbers with maximum precision PREC, and to %g otherwise.\n",
        )
        .as_bytes(),
        "seq",
    )
}

fn scan_arg(raw: &[u8], program_name: &[u8], locale: LocaleKind, sys: &mut Sys) -> Option<Operand> {
    let parsed = match parse_f80(raw, b'.') {
        Some(p) if p.consumed == raw.len() => p,
        _ => {
            let mut msg = Vec::from(&b"invalid floating point argument: "[..]);
            msg.extend_from_slice(&quote_locale(raw, locale));
            err_try_help(sys, program_name, &msg);
            return None;
        }
    };
    if parsed.value.is_nan() {
        let mut msg = Vec::from(&b"invalid "[..]);
        push_bytes!(msg, &quote_locale(b"not-a-number", locale), b" argument: ", &quote_locale(raw, locale));
        err_try_help(sys, program_name, &msg);
        return None;
    }
    let mut arg = raw;
    while !arg.is_empty() && (arg[0].is_ascii_whitespace() || arg[0] == b'+') {
        arg = &arg[1..];
    }
    let dec_pos = arg.iter().position(|&b| b == b'.');
    let is_hex = arg.iter().any(|&b| b == b'x' || b == b'X');
    let mut width = 0usize;
    let mut precision = (dec_pos.is_none() && !arg.contains(&b'p') && !arg.contains(&b'P')).then_some(0i32);

    if !is_hex && parsed.value.is_finite() {
        width = arg.len();
        let mut fraction_len = 0usize;
        if let Some(dp) = dec_pos {
            let after_dp = &arg[dp + 1..];
            fraction_len = after_dp.iter().position(|&b| b == b'e' || b == b'E').unwrap_or(after_dp.len());
            precision = Some(fraction_len as i32);
            if fraction_len == 0 {
                width = width.saturating_sub(1);
            } else if dp == 0 || !arg[dp - 1].is_ascii_digit() {
                width += 1;
            }
        }
        if let Some(ep) = arg.iter().position(|&b| b == b'e' || b == b'E') {
            let mut e_val: i128 = 0;
            let mut ei = ep + 1;
            let eneg = if ei < arg.len() && (arg[ei] == b'-' || arg[ei] == b'+') {
                let n = arg[ei] == b'-';
                ei += 1;
                n
            } else {
                false
            };
            while ei < arg.len() && arg[ei].is_ascii_digit() {
                e_val = e_val.saturating_mul(10).saturating_add(i128::from(arg[ei] - b'0')).min(i64::MAX as i128 + 1);
                ei += 1;
            }
            let exponent = if eneg { -e_val } else { e_val };
            if let Some(cp) = precision {
                let cur_p = i128::from(cp);
                let new_p = if exponent < 0 { cur_p + (-exponent) } else { cur_p - cur_p.min(exponent) };
                precision = (new_p < i128::from(i32::MAX)).then_some(new_p as i32);
            }
            width = width.saturating_sub(arg.len() - ep);
            if exponent < 0 {
                if dec_pos.is_none_or(|dp| ep == dp + 1) {
                    width += 1;
                }
                width = width.saturating_add(usize::try_from((-exponent).max(0)).unwrap_or(usize::MAX));
            } else {
                if dec_pos.is_some() && precision == Some(0) && fraction_len > 0 {
                    width = width.saturating_sub(1);
                }
                let rem = (exponent - i128::from((fraction_len as i64).min(exponent as i64))).max(0);
                width = width.saturating_add(usize::try_from(rem).unwrap_or(usize::MAX));
            }
        }
    }
    Some(Operand { value: parsed.value, width, precision })
}

struct SeqFormat {
    prefix: Vec<u8>,
    suffix: Vec<u8>,
    spec: FloatFormatSpec,
}

fn parse_seq_format(
    raw: &[u8],
    dec_pt: u8,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut Sys,
) -> Option<SeqFormat> {
    let fmt_err = |sys: &mut Sys, tail: &[u8]| -> Option<SeqFormat> {
        let mut msg = Vec::from(&b"format "[..]);
        push_bytes!(msg, &quote_locale(raw, locale), tail);
        emit_err(sys, program_name, None, &msg);
        None
    };
    let mut i = 0usize;
    let mut prefix = Vec::new();
    while i < raw.len() {
        if raw[i] == b'%' {
            if raw.get(i + 1) == Some(&b'%') {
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
        return fmt_err(sys, b" has no % directive");
    }
    i += 1;
    let (mut left, mut plus, mut space, mut alt, mut zero) = (false, false, false, false, false);
    while i < raw.len() {
        match raw[i] {
            b'-' => left = true,
            b'+' => plus = true,
            b'#' => alt = true,
            b'0' => zero = true,
            b' ' => space = true,
            b'\'' => {}
            _ => break,
        }
        i += 1;
    }
    let take_num = |i: &mut usize| -> Option<usize> {
        let start = *i;
        let mut v = 0usize;
        while *i < raw.len() && raw[*i].is_ascii_digit() {
            v = v.saturating_mul(10).saturating_add(usize::from(raw[*i] - b'0'));
            *i += 1;
        }
        (*i > start).then_some(v)
    };
    let width = take_num(&mut i);
    let prec = if raw.get(i) == Some(&b'.') {
        i += 1;
        Some(take_num(&mut i).unwrap_or(0))
    } else {
        None
    };
    if raw.get(i) == Some(&b'L') {
        i += 1;
    }
    if i >= raw.len() {
        return fmt_err(sys, b" ends in %");
    }
    let conv_b = raw[i];
    i += 1;
    let conv = match conv_b {
        b'f' | b'F' => FloatConv::F,
        b'e' | b'E' => FloatConv::E,
        b'g' | b'G' => FloatConv::G,
        b'a' | b'A' => FloatConv::A,
        other => return fmt_err(sys, format!(" has unknown %{} directive", char::from(other)).as_bytes()),
    };
    let mut suffix = Vec::new();
    while i < raw.len() {
        if raw[i] == b'%' {
            if raw.get(i + 1) == Some(&b'%') {
                suffix.push(b'%');
                i += 2;
                continue;
            }
            return fmt_err(sys, b" has too many % directives");
        }
        suffix.push(raw[i]);
        i += 1;
    }
    Some(SeqFormat {
        prefix,
        suffix,
        spec: FloatFormatSpec {
            conv,
            upper: conv_b.is_ascii_uppercase(),
            left_justify: left,
            plus,
            space,
            alt_form: alt,
            zero_pad: zero,
            width,
            prec,
            dec_pt,
        },
    })
}

fn trim_leading_zeros_bytes(s: &[u8]) -> &[u8] {
    let i = s.iter().position(|&b| b != b'0').unwrap_or(s.len().saturating_sub(1));
    &s[i..]
}

fn is_plain_uint(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(|b| b.is_ascii_digit())
}

fn incr_decimal(buf: &mut Vec<u8>) {
    for b in buf.iter_mut().rev() {
        if *b < b'9' {
            *b += 1;
            return;
        }
        *b = b'0';
    }
    buf.insert(0, b'1');
}

fn parse_fast_step(s: &[u8]) -> Option<u64> {
    if !is_plain_uint(s) {
        return None;
    }
    let trimmed = trim_leading_zeros_bytes(s);
    if trimmed == b"0" || trimmed.len() > 3 {
        return None;
    }
    let v = trimmed.iter().fold(0u64, |acc, &b| acc * 10 + u64::from(b - b'0'));
    (1..=SEQ_FAST_STEP_LIMIT).contains(&v).then_some(v)
}

fn run_seq_fast(
    first_dec: &[u8],
    last_dec: Option<&[u8]>,
    step_val: u64,
    separator: &[u8],
    program_name: &[u8],
    sys: &mut Sys,
) -> i32 {
    let mut cur = trim_leading_zeros_bytes(first_dec).to_vec();
    let target = last_dec.map(trim_leading_zeros_bytes);
    let cmp_dec = |a: &[u8], b: &[u8]| a.len().cmp(&b.len()).then_with(|| a.cmp(b));
    let mut writer = StdoutBuf::new(sys, program_name);
    let mut first_printed = false;
    while target.is_none_or(|t| cmp_dec(&cur, t) != core::cmp::Ordering::Greater) {
        if first_printed && let Err(c) = writer.extend(separator) {
            return c;
        }
        if let Err(c) = writer.extend(&cur) {
            return c;
        }
        first_printed = true;
        for _ in 0..step_val {
            incr_decimal(&mut cur);
        }
    }
    if first_printed && let Err(c) = writer.extend(b"\n") {
        return c;
    }
    writer.finish().err().unwrap_or(0)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let locale = current_locale(sys);
    let dec_pt = locale_decimal_point(sys);
    let posix = is_posixly_correct(sys);
    let mut format_opt: Option<&[u8]> = None;
    let mut separator: &[u8] = b"\n";
    let mut equal_width = false;
    let mut operands: Vec<&[u8]> = Vec::new();
    let mut idx = 0usize;

    while idx < args.len() {
        let a = args[idx];
        if a == b"--" {
            operands.extend_from_slice(&args[idx + 1..]);
            break;
        }
        if !a.starts_with(b"-") || a == b"-" || (a.len() >= 2 && (a[1].is_ascii_digit() || a[1] == b'.')) {
            operands.extend_from_slice(&args[idx..]);
            break;
        }
        let needs_next_arg = if a.starts_with(b"--") {
            !a.contains(&b'=') && a.len() > 2 && (b"format".starts_with(&a[2..]) || b"separator".starts_with(&a[2..]))
        } else {
            let mut k = 1usize;
            let mut takes_next = false;
            while k < a.len() {
                if a[k] == b'f' || a[k] == b's' {
                    takes_next = k + 1 == a.len();
                    break;
                }
                if a[k] != b'w' {
                    break;
                }
                k += 1;
            }
            takes_next
        };
        let step_end = if needs_next_arg && idx + 1 < args.len() { idx + 2 } else { idx + 1 };
        let parsed = match parse_getopt_long(program_name, &args[idx..step_end], &SPECS, GetoptMode::StopAtFirstNonOpt, posix, locale) {
            Ok(p) => p,
            Err(err) => {
                emit_stderr(sys, &err.stderr);
                return 1;
            }
        };
        for ev in &parsed.events {
            match *ev {
                OptEvent::Help => return emit_stdout_exit(sys, program_name, &help_text(program_name), 1),
                OptEvent::Version => return emit_stdout_exit(sys, program_name, &format_version("seq", &["Ulrich Drepper"]), 1),
                OptEvent::Option { val, arg } => match val {
                    x if x == b'w' as i32 => equal_width = true,
                    x if x == b'f' as i32 => format_opt = arg,
                    x if x == b's' as i32 => separator = arg.unwrap_or(b""),
                    _ => {}
                },
            }
        }
        idx = step_end;
    }

    if operands.is_empty() {
        emit_stderr(sys, &format_missing_operand(program_name));
        return 1;
    }
    if operands.len() > 3 {
        emit_stderr(sys, &format_extra_operand(program_name, operands[3], locale));
        return 1;
    }

    let format_ok_for_fast = format_opt.is_none() && !equal_width && separator.len() == 1;
    if format_ok_for_fast {
        let s1_raw = if operands.len() == 1 { b"1".as_slice() } else { operands[0] };
        let step_ok = if operands.len() <= 2 { Some(1u64) } else { parse_fast_step(operands[1]) };
        let s2_raw = operands[operands.len() - 1];
        if let Some(step_val) = step_ok && is_plain_uint(s1_raw) && is_plain_uint(s2_raw) {
            return run_seq_fast(s1_raw, Some(s2_raw), step_val, separator, program_name, sys);
        }
    }

    let one = Operand { value: ExtFloat80::from_u64(1), width: 1, precision: Some(0) };
    let (mut first, mut step) = (one, one);
    let Some(last) = scan_arg(operands[operands.len() - 1], program_name, locale, sys) else { return 1 };
    if operands.len() >= 2 {
        let Some(o) = scan_arg(operands[0], program_name, locale, sys) else { return 1 };
        first = o;
    }
    if operands.len() == 3 {
        let Some(o) = scan_arg(operands[1], program_name, locale, sys) else { return 1 };
        step = o;
        if step.value.is_zero() {
            let mut msg = Vec::from(&b"invalid Zero increment value: "[..]);
            msg.extend_from_slice(&quote_locale(operands[1], locale));
            return err_try_help(sys, program_name, &msg);
        }
    }

    if format_opt.is_some() && equal_width {
        return err_try_help(sys, program_name, b"format string may not be specified when printing equal width strings");
    }

    if format_ok_for_fast
        && first.precision == Some(0)
        && step.precision == Some(0)
        && last.precision == Some(0)
        && first.value.is_finite()
        && !first.value.is_neg()
        && !last.value.is_neg()
        && !step.value.is_neg()
        && !step.value.is_zero()
    {
        let int_spec = FloatFormatSpec {
            conv: FloatConv::F, upper: false, left_justify: false, plus: false, space: false,
            alt_form: false, zero_pad: false, width: None, prec: Some(0), dec_pt: b'.',
        };
        if let Some(step_val) = parse_fast_step(&format_extfloat(step.value, &int_spec)) {
            let user_start = if operands.len() == 1 { b"1".as_slice() } else { operands[0] };
            let s1_buf;
            let s1: &[u8] = if is_plain_uint(user_start) {
                user_start
            } else {
                s1_buf = format_extfloat(first.value, &int_spec);
                &s1_buf
            };
            let s2_buf;
            let s2_opt: Option<&[u8]> = if !last.value.is_finite() {
                None
            } else {
                s2_buf = format_extfloat(last.value, &int_spec);
                Some(s2_buf.as_slice())
            };
            if !s1.starts_with(b"-") && s2_opt.is_none_or(|s| !s.starts_with(b"-")) {
                return run_seq_fast(s1, s2_opt, step_val, separator, program_name, sys);
            }
        }
    }

    let mut default_eq_spec = None;
    if format_opt.is_none()
        && let (Some(fp), Some(sp), Some(lp)) = (first.precision, step.precision, last.precision)
    {
        let prec = fp.max(sp);
        let eq_width_ok = if equal_width {
            let mut fw = (first.width as isize + (prec - fp) as isize).max(0) as usize;
            let mut lw = (last.width as isize + (prec - lp) as isize).max(0) as usize;
            if lp != 0 && prec == 0 {
                lw = lw.saturating_sub(1);
            } else if lp == 0 && prec != 0 {
                lw += 1;
            }
            if fp == 0 && prec != 0 {
                fw += 1;
            }
            let w = fw.max(lw);
            (w <= i32::MAX as usize).then_some(Some(w))
        } else {
            Some(None)
        };
        if let Some(width) = eq_width_ok {
            default_eq_spec = Some(SeqFormat {
                prefix: Vec::new(),
                suffix: Vec::new(),
                spec: FloatFormatSpec {
                    conv: FloatConv::F, upper: false, left_justify: false, plus: false, space: false,
                    alt_form: false, zero_pad: equal_width, width, prec: Some(prec.max(0) as usize), dec_pt,
                },
            });
        }
    }

    let seq_fmt = if let Some(raw_f) = format_opt {
        let Some(sf) = parse_seq_format(raw_f, dec_pt, program_name, locale, sys) else { return 1 };
        sf
    } else {
        default_eq_spec.unwrap_or(SeqFormat {
            prefix: Vec::new(),
            suffix: Vec::new(),
            spec: FloatFormatSpec {
                conv: FloatConv::G, upper: false, left_justify: false, plus: false, space: false,
                alt_form: false, zero_pad: false, width: None, prec: None, dec_pt,
            },
        })
    };

    let mut writer = StdoutBuf::new(sys, program_name);
    let step_neg = step.value.is_neg();
    let out_of_range = |x: ExtFloat80| if step_neg { x.lt_ieee(last.value) } else { last.value.lt_ieee(x) };

    if !out_of_range(first.value) {
        let mut x = first.value;
        let mut i = 1u64;
        loop {
            let x0 = x;
            let mut buf = Vec::new();
            push_bytes!(buf, &seq_fmt.prefix, &format_extfloat(x, &seq_fmt.spec), &seq_fmt.suffix);
            if let Err(c) = writer.extend(&buf) {
                return c;
            }
            if out_of_range(x) {
                break;
            }
            x = first.value.add(ExtFloat80::from_u64(i).mul(step.value));
            i += 1;
            if out_of_range(x) {
                let mut c_spec = seq_fmt.spec;
                c_spec.dec_pt = b'.';
                let x_txt = format_extfloat(x, &c_spec);
                let extra = parse_f80(&x_txt, b'.').is_some_and(|p| p.value.ieee_eq(last.value))
                    && format_extfloat(x0, &c_spec) != x_txt;
                if !extra {
                    break;
                }
            }
            if let Err(c) = writer.extend(separator) {
                return c;
            }
        }
        if let Err(c) = writer.extend(b"\n") {
            return c;
        }
    }
    writer.finish().err().unwrap_or(0)
}
