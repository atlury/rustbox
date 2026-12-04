// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mcel::scan_mcel;
use rustbox_core::numfmt_scale::{
    InvalidMode, NumParseError, NumfmtConfig, NumericLocale, RoundMethod, ScaleKind,
    display_width, format_one_number, is_blank_or_nbsp, parse_numfmt_format, parse_unit_size,
    skip_newline_or_blank,
};
use rustbox_core::quote::quote_locale;
use rustbox_sys::Sys;

use crate::common::{
    LineStream, current_locale, emit_stderr, is_posixly_correct, write_stdout_checked,
};

const DEBUG_VAL: i32 = 256;
const DEV_DEBUG_VAL: i32 = 270;
const FIELD_VAL: i32 = 257;
const FORMAT_VAL: i32 = 258;
const FROM_VAL: i32 = 259;
const FROM_UNIT_VAL: i32 = 260;
const GROUPING_VAL: i32 = 261;
const HEADER_VAL: i32 = 262;
const INVALID_VAL: i32 = 263;
const PADDING_VAL: i32 = 264;
const ROUND_VAL: i32 = 265;
const SUFFIX_VAL: i32 = 266;
const UNIT_SEP_VAL: i32 = 267;
const TO_VAL: i32 = 268;
const TO_UNIT_VAL: i32 = 269;

const SPECS: [OptSpec<'static>; 17] = [
    OptSpec { long: "debug", short: None, arg_kind: OptArgKind::None, val: DEBUG_VAL },
    OptSpec { long: "-debug", short: None, arg_kind: OptArgKind::None, val: DEV_DEBUG_VAL },
    OptSpec { long: "delimiter", short: Some(b'd'), arg_kind: OptArgKind::Required, val: b'd' as i32 },
    OptSpec { long: "field", short: None, arg_kind: OptArgKind::Required, val: FIELD_VAL },
    OptSpec { long: "format", short: None, arg_kind: OptArgKind::Required, val: FORMAT_VAL },
    OptSpec { long: "from", short: None, arg_kind: OptArgKind::Required, val: FROM_VAL },
    OptSpec { long: "from-unit", short: None, arg_kind: OptArgKind::Required, val: FROM_UNIT_VAL },
    OptSpec { long: "grouping", short: None, arg_kind: OptArgKind::None, val: GROUPING_VAL },
    OptSpec { long: "header", short: None, arg_kind: OptArgKind::Optional, val: HEADER_VAL },
    OptSpec { long: "invalid", short: None, arg_kind: OptArgKind::Required, val: INVALID_VAL },
    OptSpec { long: "padding", short: None, arg_kind: OptArgKind::Required, val: PADDING_VAL },
    OptSpec { long: "round", short: None, arg_kind: OptArgKind::Required, val: ROUND_VAL },
    OptSpec { long: "suffix", short: None, arg_kind: OptArgKind::Required, val: SUFFIX_VAL },
    OptSpec { long: "unit-separator", short: None, arg_kind: OptArgKind::Required, val: UNIT_SEP_VAL },
    OptSpec { long: "to", short: None, arg_kind: OptArgKind::Required, val: TO_VAL },
    OptSpec { long: "to-unit", short: None, arg_kind: OptArgKind::Required, val: TO_UNIT_VAL },
    OptSpec { long: "zero-terminated", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
];

const SCALE_FROM_ENTRIES: [(&[u8], ScaleKind); 5] = [
    (b"none", ScaleKind::None),
    (b"auto", ScaleKind::Auto),
    (b"si", ScaleKind::Si),
    (b"iec", ScaleKind::Iec),
    (b"iec-i", ScaleKind::IecI),
];

const SCALE_TO_ENTRIES: [(&[u8], ScaleKind); 4] = [
    (b"none", ScaleKind::None),
    (b"si", ScaleKind::Si),
    (b"iec", ScaleKind::Iec),
    (b"iec-i", ScaleKind::IecI),
];

const ROUND_ENTRIES: [(&[u8], RoundMethod); 5] = [
    (b"up", RoundMethod::Up),
    (b"down", RoundMethod::Down),
    (b"from-zero", RoundMethod::FromZero),
    (b"towards-zero", RoundMethod::TowardsZero),
    (b"nearest", RoundMethod::Nearest),
];

const INVALID_ENTRIES: [(&[u8], InvalidMode); 4] = [
    (b"abort", InvalidMode::Abort),
    (b"fail", InvalidMode::Fail),
    (b"warn", InvalidMode::Warn),
    (b"ignore", InvalidMode::Ignore),
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [NUMBER]...\n",
            "Reformat NUMBER(s), or the numbers from standard input if none are specified.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "      --debug\n",
            "         print warnings about invalid input\n",
            "  -d, --delimiter=X\n",
            "         use X instead of whitespace for field delimiter\n",
            "      --field=FIELDS\n",
            "         replace the numbers in these input fields (default=1);\n",
            "         see FIELDS below for details\n",
            "      --format=FORMAT\n",
            "         use printf style floating-point FORMAT;\n",
            "         see FORMAT below for details\n",
            "      --from=UNIT\n",
            "         auto-scale input numbers to UNITs; default is 'none';\n",
            "         see UNIT below for details\n",
            "      --from-unit=N\n",
            "         specify the input unit size (instead of the default 1)\n",
            "      --grouping\n",
            "         use locale-defined grouping of digits, e.g. 1,000,000.\n",
            "         This has no effect in the C/POSIX locale\n",
            "      --header[=N]\n",
            "         print (without converting) the first N header lines;\n",
            "         N defaults to 1 if not specified\n",
            "      --invalid=MODE\n",
            "         failure mode for invalid numbers;\n",
            "         MODE can be: abort (default), fail, warn, ignore\n",
            "      --padding=N\n",
            "         pad the output to N characters;\n",
            "         positive N will right-align, negative N will left-align;\n",
            "         padding is ignored if the output is wider than N;\n",
            "         the default is to automatically pad if a whitespace is found\n",
            "      --round=METHOD\n",
            "         use METHOD for rounding when scaling; METHOD can be:\n",
            "         up, down, from-zero (default), towards-zero, nearest\n",
            "      --suffix=SUFFIX\n",
            "         add SUFFIX to output numbers,\n",
            "         and accept an optional SUFFIX in input numbers\n",
            "      --unit-separator=SEP\n",
            "         insert SEP between number and unit on output,\n",
            "         and accept an optional SEP in input numbers\n",
            "      --to=UNIT\n",
            "         auto-scale output numbers to UNITs; see UNIT below\n",
            "      --to-unit=N\n",
            "         the output unit size (instead of the default 1)\n",
            "  -z, --zero-terminated\n",
            "         line delimiter is NUL, not newline\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nUNIT options:\n",
            "  none       no auto-scaling is done; suffixes will trigger an error\n",
            "  auto       accept optional single/two letter suffix:\n",
            "               1K = 1000, 1k = 1000,\n",
            "               1Ki = 1024,\n",
            "               1M = 1000000,\n",
            "               1Mi = 1048576,\n",
            "  si         accept optional single letter suffix:\n",
            "               1k = 1000, 1K = 1000,\n",
            "               1M = 1000000,\n",
            "               ...\n",
            "  iec        accept optional single letter suffix:\n",
            "               1K = 1024, 1k = 1024,\n",
            "               1M = 1048576,\n",
            "               ...\n",
            "  iec-i      accept optional two-letter suffix:\n",
            "               1Ki = 1024, 1ki = 1024,\n",
            "               1Mi = 1048576,\n",
            "               ...\n\n",
            "FIELDS supports cut(1) style field ranges:\n",
            "  N    N'th field, counted from 1\n",
            "  N-   from N'th field, to end of line\n",
            "  N-M  from N'th to M'th field (inclusive)\n",
            "  -M   from first to M'th field (inclusive)\n",
            "  -    all fields\n",
            "Multiple fields/ranges can be separated with commas\n\n",
            "FORMAT must be suitable for printing one floating-point argument '%f'.\n",
            "Optional quote (%'f) will enable --grouping (if supported by current locale).\n",
            "Optional width value (%10f) will pad output. Optional zero (%010f) width\n",
            "will zero pad the number. Optional negative values (%-10f) will left align.\n",
            "Optional precision (%.1f) will override the input determined precision.\n\n",
            "Exit status is 0 if all input numbers were successfully converted.\n",
            "By default, ",
        )
        .as_bytes(),
    );
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " will stop at the first conversion error with exit status 2.\n",
            "With --invalid='fail' a warning is printed for each conversion error\n",
            "and the exit status is 2.  With --invalid='warn' each conversion error is\n",
            "diagnosed, but the exit status is 0.  With --invalid='ignore' conversion\n",
            "errors are not diagnosed and the exit status is 0.\n\n",
            "Examples:\n  $ ",
        )
        .as_bytes(),
    );
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" --to=si 1000\n            -> \"1.0k\"\n  $ ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" --to=iec 2048\n           -> \"2.0K\"\n  $ ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" --to=iec-i 4096\n           -> \"4.0Ki\"\n  $ echo 1K | ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" --from=si\n           -> \"1000\"\n  $ echo 1K | ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" --from=iec\n           -> \"1024\"\n  $ df -B1 | ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" --header --field 2-4 --to=si\n  $ ls -l  | ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" --header --field 5 --to=iec\n  $ ls -lh | ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" --header --field 5 --from=iec --padding=10\n  $ ls -lh | ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" --header --field 5 --from=iec --format %10f\n");
    append_ancillary_info(&mut out, "numfmt");
    out
}

fn emit_numfmt_fatal(program_name: &[u8], msg: &[u8], sys: &mut dyn Sys) -> i32 {
    let mut err = format_error(program_name, None, msg);
    append_try_help(&mut err, program_name);
    emit_stderr(sys, &err);
    1
}

fn parse_field_ranges(
    spec: &[u8],
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<Vec<(u64, u64)>, i32> {
    let mut ranges = Vec::new();
    let mut i = 0usize;
    let mut dash_found = false;
    let mut lhs_specified = false;
    let mut rhs_specified = false;
    let mut initial = 0u64;
    let mut value = 0u64;
    let mut num_start: Option<usize> = None;

    loop {
        if i < spec.len() && spec[i] == b'-' {
            num_start = None;
            if dash_found {
                return Err(emit_numfmt_fatal(program_name, b"invalid field range", sys));
            }
            dash_found = true;
            i += 1;
            if lhs_specified && value == 0 {
                return Err(emit_numfmt_fatal(
                    program_name,
                    b"fields are numbered from 1",
                    sys,
                ));
            }
            initial = if lhs_specified { value } else { 1 };
            value = 0;
        } else if i == spec.len() || spec[i] == b',' || spec[i].is_ascii_whitespace() {
            num_start = None;
            if dash_found {
                dash_found = false;
                if !lhs_specified && !rhs_specified {
                    ranges.push((1, u64::MAX));
                } else if !rhs_specified {
                    ranges.push((initial, u64::MAX));
                } else {
                    if lhs_specified && value < initial {
                        return Err(emit_numfmt_fatal(
                            program_name,
                            b"invalid decreasing range",
                            sys,
                        ));
                    }
                    if value == 0 {
                        return Err(emit_numfmt_fatal(
                            program_name,
                            b"fields are numbered from 1",
                            sys,
                        ));
                    }
                    ranges.push((initial, value));
                }
                value = 0;
            } else {
                if value == 0 {
                    return Err(emit_numfmt_fatal(
                        program_name,
                        b"fields are numbered from 1",
                        sys,
                    ));
                }
                ranges.push((value, value));
                value = 0;
            }
            if i == spec.len() {
                break;
            }
            i += 1;
            lhs_specified = false;
            rhs_specified = false;
        } else if spec[i].is_ascii_digit() {
            if num_start.is_none() {
                num_start = Some(i);
            }
            if dash_found {
                rhs_specified = true;
            } else {
                lhs_specified = true;
            }
            let d = u64::from(spec[i] - b'0');
            match value.checked_mul(10).and_then(|v| v.checked_add(d)) {
                Some(next) if next < u64::MAX => value = next,
                _ => {
                    let ns = num_start.unwrap_or(i);
                    let mut ne = ns;
                    while ne < spec.len() && spec[ne].is_ascii_digit() {
                        ne += 1;
                    }
                    let mut msg = Vec::from(&b"field number "[..]);
                    msg.extend_from_slice(&quote_locale(&spec[ns..ne], locale));
                    msg.extend_from_slice(b" is too large");
                    return Err(emit_numfmt_fatal(program_name, &msg, sys));
                }
            }
            i += 1;
        } else {
            let mut msg = Vec::from(&b"invalid field value "[..]);
            msg.extend_from_slice(&quote_locale(&spec[i..], locale));
            return Err(emit_numfmt_fatal(program_name, &msg, sys));
        }
    }

    if ranges.is_empty() {
        return Err(emit_numfmt_fatal(
            program_name,
            b"fields are numbered from 1",
            sys,
        ));
    }
    Ok(ranges)
}

fn field_selected(idx_1based: u64, ranges: &[(u64, u64)]) -> bool {
    ranges.iter().any(|&(lo, hi)| idx_1based >= lo && idx_1based <= hi)
}

fn parse_header_u64(raw: &[u8]) -> Option<u64> {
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
    if s.is_empty() || !s.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut v = 0u64;
    for &b in s {
        v = v.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    (v > 0).then_some(v)
}

fn parse_padding_isize(raw: &[u8]) -> Option<isize> {
    let mut s = raw;
    while let Some(&b) = s.first() {
        if b.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    if s.is_empty() {
        return None;
    }
    let (neg, rest) = if s[0] == b'-' {
        (true, &s[1..])
    } else if s[0] == b'+' {
        (false, &s[1..])
    } else {
        (false, s)
    };
    if rest.is_empty() || !rest.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut v: isize = 0;
    let mut ovf = false;
    for &b in rest {
        let d = isize::from(b - b'0');
        match v.checked_mul(10).and_then(|x| x.checked_add(d)) {
            Some(next) => v = next,
            None => ovf = true,
        }
    }
    let signed = if ovf {
        if neg { isize::MIN } else { isize::MAX }
    } else if neg {
        -v
    } else {
        v
    };
    (signed != 0).then_some(signed)
}

fn strip_mbs_suffix<'a>(s: &'a [u8], suf: &[u8], locale: LocaleKind) -> Option<&'a [u8]> {
    if suf.is_empty() {
        return Some(s);
    }
    if !s.ends_with(suf) {
        return None;
    }
    let target = s.len() - suf.len();
    let mut idx = 0usize;
    while idx < target {
        idx += scan_mcel(&s[idx..], locale).len.max(1);
    }
    (idx == target).then_some(&s[..target])
}

fn find_delim(hay: &[u8], delim: &[u8], locale: LocaleKind) -> Option<usize> {
    if delim.is_empty() {
        return None;
    }
    let mut idx = 0usize;
    while idx < hay.len() {
        if hay[idx..].starts_with(delim) {
            return Some(idx);
        }
        idx += scan_mcel(&hay[idx..], locale).len.max(1);
    }
    None
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let num_locale = NumericLocale::from_env_vars(
        sys.env_var(b"LC_ALL").as_deref(),
        sys.env_var(b"LC_NUMERIC").as_deref(),
        sys.env_var(b"LANG").as_deref(),
        locale,
    );

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut cfg = NumfmtConfig {
        from_scale: ScaleKind::None,
        from_unit: 1,
        to_scale: ScaleKind::None,
        to_unit: 1,
        round: RoundMethod::FromZero,
        suffix: None,
        unit_sep: None,
        grouping: false,
        padding: 0,
        format: None,
        invalid: InvalidMode::Abort,
        locale: num_locale,
    };
    let mut fields: Vec<(u64, u64)> = alloc::vec![(1, 1)];
    let mut field_seen = false;
    let mut delim: Option<Vec<u8>> = None;
    let mut header_lines: u64 = 0;
    let mut eol: u8 = b'\n';
    let mut debug = false;
    let mut format_raw: Option<Vec<u8>> = None;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("numfmt", &["Assaf Gordon"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                DEBUG_VAL | DEV_DEBUG_VAL => debug = true,
                x if x == b'd' as i32 => {
                    let raw = arg.unwrap_or_default();
                    if raw.is_empty() {
                        delim = Some(Vec::new());
                    } else {
                        let g = scan_mcel(raw, locale);
                        if g.len != raw.len() {
                            emit_stderr(
                                sys,
                                &format_error(
                                    program_name,
                                    None,
                                    b"the delimiter must be a single character",
                                ),
                            );
                            return 1;
                        }
                        delim = Some(raw.to_vec());
                    }
                }
                FIELD_VAL => {
                    if field_seen {
                        emit_stderr(
                            sys,
                            &format_error(program_name, None, b"multiple field specifications"),
                        );
                        return 1;
                    }
                    field_seen = true;
                    let raw = arg.unwrap_or_default();
                    fields = match parse_field_ranges(raw, program_name, locale, sys) {
                        Ok(r) => r,
                        Err(code) => return code,
                    };
                }
                FORMAT_VAL => {
                    format_raw = Some(arg.unwrap_or_default().to_vec());
                }
                FROM_VAL => {
                    let raw = arg.unwrap_or_default();
                    match argmatch(raw, &SCALE_FROM_ENTRIES) {
                        Ok(s) => cfg.from_scale = s,
                        Err(err) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(
                                    program_name,
                                    b"--from",
                                    raw,
                                    &SCALE_FROM_ENTRIES,
                                    err,
                                    locale,
                                ),
                            );
                            return 1;
                        }
                    }
                }
                FROM_UNIT_VAL => {
                    let raw = arg.unwrap_or_default();
                    let Some(u) = parse_unit_size(raw) else {
                        let mut msg = Vec::from(&b"invalid unit size: "[..]);
                        msg.extend_from_slice(&quote_locale(raw, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    };
                    cfg.from_unit = u;
                }
                TO_VAL => {
                    let raw = arg.unwrap_or_default();
                    match argmatch(raw, &SCALE_TO_ENTRIES) {
                        Ok(s) => cfg.to_scale = s,
                        Err(err) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(
                                    program_name,
                                    b"--to",
                                    raw,
                                    &SCALE_TO_ENTRIES,
                                    err,
                                    locale,
                                ),
                            );
                            return 1;
                        }
                    }
                }
                TO_UNIT_VAL => {
                    let raw = arg.unwrap_or_default();
                    let Some(u) = parse_unit_size(raw) else {
                        let mut msg = Vec::from(&b"invalid unit size: "[..]);
                        msg.extend_from_slice(&quote_locale(raw, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    };
                    cfg.to_unit = u;
                }
                ROUND_VAL => {
                    let raw = arg.unwrap_or_default();
                    match argmatch(raw, &ROUND_ENTRIES) {
                        Ok(r) => cfg.round = r,
                        Err(err) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(
                                    program_name,
                                    b"--round",
                                    raw,
                                    &ROUND_ENTRIES,
                                    err,
                                    locale,
                                ),
                            );
                            return 1;
                        }
                    }
                }
                INVALID_VAL => {
                    let raw = arg.unwrap_or_default();
                    match argmatch(raw, &INVALID_ENTRIES) {
                        Ok(im) => cfg.invalid = im,
                        Err(err) => {
                            emit_stderr(
                                sys,
                                &format_argmatch_error(
                                    program_name,
                                    b"--invalid",
                                    raw,
                                    &INVALID_ENTRIES,
                                    err,
                                    locale,
                                ),
                            );
                            return 1;
                        }
                    }
                }
                GROUPING_VAL => cfg.grouping = true,
                HEADER_VAL => {
                    if let Some(raw) = arg {
                        let Some(v) = parse_header_u64(raw) else {
                            let mut msg = Vec::from(&b"invalid header value "[..]);
                            msg.extend_from_slice(&quote_locale(raw, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return 1;
                        };
                        header_lines = v;
                    } else {
                        header_lines = 1;
                    }
                }
                PADDING_VAL => {
                    let raw = arg.unwrap_or_default();
                    let Some(p) = parse_padding_isize(raw) else {
                        let mut msg = Vec::from(&b"invalid padding value "[..]);
                        msg.extend_from_slice(&quote_locale(raw, locale));
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    };
                    cfg.padding = p;
                }
                SUFFIX_VAL => cfg.suffix = arg.map(|s| s.to_vec()),
                UNIT_SEP_VAL => cfg.unit_sep = arg.map(|s| s.to_vec()),
                x if x == b'z' as i32 => eol = 0,
                _ => {}
            },
        }
    }

    if format_raw.is_some() && cfg.grouping {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"--grouping cannot be combined with --format",
            ),
        );
        return 1;
    }

    if debug
        && cfg.from_scale == ScaleKind::None
        && cfg.to_scale == ScaleKind::None
        && !cfg.grouping
        && cfg.padding == 0
        && format_raw.is_none()
    {
        emit_stderr(
            sys,
            &format_error(program_name, None, b"no conversion option specified"),
        );
    }

    if debug && cfg.unit_sep.is_some() && delim.is_none() {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"field delimiters have higher precedence than unit separators",
            ),
        );
    }

    if let Some(fraw) = format_raw {
        match parse_numfmt_format(&fraw, locale) {
            Ok(f) => {
                if f.grouping {
                    cfg.grouping = true;
                }
                if f.pad != 0 {
                    if debug && cfg.padding != 0 && !(f.zero_pad && f.pad > 0) {
                        emit_stderr(
                            sys,
                            &format_error(
                                program_name,
                                None,
                                b"--format padding overriding --padding",
                            ),
                        );
                    }
                    if f.pad < 0 || !f.zero_pad {
                        cfg.padding = isize::try_from(f.pad)
                            .unwrap_or(if f.pad < 0 { isize::MIN } else { isize::MAX });
                    }
                }
                cfg.format = Some(f);
            }
            Err(e) => {
                emit_stderr(sys, &format_error(program_name, None, &e));
                return 1;
            }
        }
    }

    if cfg.grouping {
        if cfg.to_scale != ScaleKind::None {
            emit_stderr(
                sys,
                &format_error(program_name, None, b"grouping cannot be combined with --to"),
            );
            return 1;
        }
        if debug && cfg.locale.thousands_sep.is_empty() {
            emit_stderr(
                sys,
                &format_error(program_name, None, b"grouping has no effect in this locale"),
            );
        }
    }

    let auto_padding = cfg.padding == 0 && delim.is_none();

    let diagnose_err = |sys: &mut dyn Sys, err: NumParseError, raw: &[u8]| {
        if cfg.invalid == InvalidMode::Ignore {
            return;
        }
        let mut msg = Vec::new();
        match err {
            NumParseError::InvalidNumber => {
                msg.extend_from_slice(b"invalid number: ");
                msg.extend_from_slice(&quote_locale(raw, locale));
            }
            NumParseError::InvalidSuffix => {
                msg.extend_from_slice(b"invalid suffix in input: ");
                msg.extend_from_slice(&quote_locale(raw, locale));
            }
            NumParseError::ValidButForbiddenSuffix => {
                msg.extend_from_slice(b"rejecting suffix in input: ");
                msg.extend_from_slice(&quote_locale(raw, locale));
                msg.extend_from_slice(b" (consider using --from)");
            }
            NumParseError::MissingISuffix => {
                msg.extend_from_slice(b"missing 'i' suffix in input: ");
                msg.extend_from_slice(&quote_locale(raw, locale));
                msg.extend_from_slice(b" (e.g Ki/Mi/Gi)");
            }
            NumParseError::TrailingSuffix(idx) => {
                msg.extend_from_slice(b"invalid suffix in input ");
                msg.extend_from_slice(&quote_locale(raw, locale));
                msg.extend_from_slice(b": ");
                msg.extend_from_slice(&quote_locale(&raw[idx..], locale));
            }
            NumParseError::Overflow => {
                msg.extend_from_slice(b"value too large to be converted: ");
                msg.extend_from_slice(&quote_locale(raw, locale));
            }
        }
        emit_stderr(sys, &format_error(program_name, None, &msg));
    };

    let mut out = Vec::new();
    let mut all_valid = true;

    let diagnose_or_err = |all_valid: &mut bool, sys: &mut dyn Sys, e: NumParseError, raw: &[u8]| {
        *all_valid = false;
        diagnose_err(sys, e, raw);
    };

    let process_line = |line: &[u8],
                        has_eol: bool,
                        out: &mut Vec<u8>,
                        all_valid: &mut bool,
                        sys: &mut dyn Sys|
     -> Result<(), i32> {
        let mut cur = if eol != 0 {
            line.split(|&b| b == 0).next().unwrap_or(b"")
        } else {
            line
        };
        let mut field = 0u64;
        loop {
            field += 1;
            let (field_slice, rest_opt): (&[u8], Option<(&[u8], &[u8])>) =
                if let Some(d) = delim.as_deref() {
                    if let Some(pos) = find_delim(cur, d, locale) {
                        (&cur[..pos], Some((d, &cur[pos + d.len()..])))
                    } else {
                        (cur, None)
                    }
                } else {
                    let mut p = skip_newline_or_blank(cur, 0, locale);
                    while p < cur.len() {
                        if cur[p] == b'\n' || is_blank_or_nbsp(&cur[p..], locale).is_some() {
                            break;
                        }
                        p += scan_mcel(&cur[p..], locale).len.max(1);
                    }
                    if p < cur.len() {
                        let sep_len = if cur[p] == b'\n' {
                            1
                        } else {
                            scan_mcel(&cur[p..], locale).len.max(1)
                        };
                        (&cur[..p], Some((&b" "[..], &cur[p + sep_len..])))
                    } else {
                        (cur, None)
                    }
                };

            if field_selected(field, &fields) {
                let trimmed_suf = if let Some(suf) = cfg.suffix.as_deref() {
                    strip_mbs_suffix(field_slice, suf, locale).unwrap_or(field_slice)
                } else {
                    field_slice
                };
                let p_idx = skip_newline_or_blank(trimmed_suf, 0, locale);
                let num_tok = &trimmed_suf[p_idx..];

                let mut field_cfg = cfg.clone();
                if auto_padding && (p_idx > 0 || field > 1) {
                    let w = display_width(trimmed_suf, locale).unwrap_or(trimmed_suf.len());
                    field_cfg.padding = isize::try_from(w).unwrap_or(isize::MAX);
                }

                match format_one_number(num_tok, &field_cfg) {
                    Ok(fmt) => out.extend_from_slice(&fmt),
                    Err(e) => {
                        diagnose_or_err(all_valid, sys, e, num_tok);
                        match cfg.invalid {
                            InvalidMode::Abort => {
                                if !out.is_empty() {
                                    let _ = write_stdout_checked(sys, program_name, out, 1);
                                }
                                return Err(2);
                            }
                            InvalidMode::Fail | InvalidMode::Warn | InvalidMode::Ignore => {
                                out.extend_from_slice(field_slice);
                            }
                        }
                    }
                }
            } else {
                out.extend_from_slice(field_slice);
            }

            if let Some((out_sep, next_cur)) = rest_opt {
                out.extend_from_slice(out_sep);
                cur = next_cur;
            } else {
                break;
            }
        }
        if has_eol {
            out.push(eol);
        }
        Ok(())
    };

    if !parsed.operands.is_empty() {
        if debug && header_lines > 0 {
            emit_stderr(
                sys,
                &format_error(
                    program_name,
                    None,
                    b"--header ignored with command-line input",
                ),
            );
        }
        for &op in &parsed.operands {
            let clean = op.split(|&b| b == 0).next().unwrap_or(b"");
            if let Err(code) = process_line(clean, true, &mut out, &mut all_valid, sys) {
                return code;
            }
            if out.len() >= 4096 {
                if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                    return code;
                }
                out.clear();
            }
        }
    } else {
        let mut stream = match LineStream::open(b"-", sys) {
            Ok(s) => s,
            Err(errno) => {
                emit_stderr(sys, &format_error(program_name, Some(errno), b"standard input"));
                return 1;
            }
        };
        let mut hdr_rem = header_lines;
        let mut rec_buf = Vec::new();
        loop {
            let has_eol = match stream.next_record(eol, &mut rec_buf, sys) {
                Ok(Some(he)) => he,
                Ok(None) => break,
                Err(errno) => {
                    stream.close(sys);
                    emit_stderr(sys, &format_error(program_name, Some(errno), b"standard input"));
                    return 1;
                }
            };
            if hdr_rem > 0 {
                hdr_rem -= 1;
                if eol != 0 {
                    if let Some(nul) = rec_buf.iter().position(|&b| b == 0) {
                        out.extend_from_slice(&rec_buf[..nul]);
                    } else {
                        out.extend_from_slice(&rec_buf);
                        if has_eol {
                            out.push(eol);
                        }
                    }
                } else {
                    out.extend_from_slice(&rec_buf);
                    if has_eol {
                        out.push(eol);
                    }
                }
            } else if let Err(code) = process_line(&rec_buf, has_eol, &mut out, &mut all_valid, sys) {
                stream.close(sys);
                return code;
            }
            if !out.is_empty() && (out.len() >= 4096 || !stream.has_buffered_record(eol)) {
                if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                    stream.close(sys);
                    return code;
                }
                out.clear();
            }
        }
        stream.close(sys);
    }

    if !out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
            return code;
        }
    }

    if debug && !all_valid {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"failed to convert some of the input numbers",
            ),
        );
    }

    if !all_valid && matches!(cfg.invalid, InvalidMode::Abort | InvalidMode::Fail) {
        2
    } else {
        0
    }
}
