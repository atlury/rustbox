// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    append_try_help, append_usage_builtin_warning, format_error, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::quote::quote_locale;
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const EXIT_CANCELED: i32 = 125;
const EXIT_CANNOT_INVOKE: i32 = 126;
const EXIT_ENOENT: i32 = 127;
const MIN_ADJUSTMENT: i64 = -39;
const MAX_ADJUSTMENT: i64 = 39;

const SPECS: [OptSpec<'static>; 1] = [OptSpec {
    long: "adjustment",
    short: Some(b'n'),
    arg_kind: OptArgKind::Required,
    val: b'n' as i32,
}];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(concat!(
        " [OPTION] [COMMAND [ARG]...]\n",
        "Run COMMAND with an adjusted niceness, which affects process scheduling.\n",
        "With no COMMAND, print the current niceness.  Niceness values range from\n",
        "-20 (most favorable to the process) to 19 (least favorable to the process).\n\n",
        "Mandatory arguments to long options are mandatory for short options too.\n",
        "  -n, --adjustment=N\n",
        "         add integer N to the niceness (default 10)\n",
    ).as_bytes());
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_usage_builtin_warning(&mut out, "nice");
    out.extend_from_slice(concat!(
        "\nExit status:\n",
        "  125  if the nice command itself fails\n",
        "  126  if COMMAND is found but cannot be invoked\n",
        "  127  if COMMAND cannot be found\n",
        "  -    the exit status of COMMAND otherwise\n",
    ).as_bytes());
    append_ancillary_info(&mut out, "nice");
    out
}

fn parse_signed_i64(bytes: &[u8]) -> Option<i64> {
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    let mut neg = false;
    if bytes[i] == b'-' {
        neg = true;
        i += 1;
    } else if bytes[i] == b'+' {
        i += 1;
    }
    if i >= bytes.len() || !bytes[i].is_ascii_digit() {
        return None;
    }
    let mut acc: i128 = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc * 10 + (b - b'0') as i128;
        let signed = if neg { -acc } else { acc };
        if signed < i64::MIN as i128 || signed > i64::MAX as i128 {
            return None;
        }
        i += 1;
    }
    Some(if neg { -(acc as i64) } else { acc as i64 })
}

fn is_legacy_nice_arg(arg: &[u8]) -> bool {
    if arg.len() < 2 || arg[0] != b'-' {
        return false;
    }
    let idx = if arg[1] == b'-' || arg[1] == b'+' { 2 } else { 1 };
    idx < arg.len() && arg[idx].is_ascii_digit()
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let posix = is_posixly_correct(sys);
    let mut adjustment_given: Option<&[u8]> = None;

    let mut i = 0;
    while i < args.len() {
        let s = args[i];
        if is_legacy_nice_arg(s) {
            adjustment_given = Some(&s[1..]);
            i += 1;
            continue;
        }
        if !s.starts_with(b"-") || s == b"-" {
            break;
        }
        if s == b"--" {
            i += 1;
            break;
        }
        // Parse one option step using StopAtFirstNonOpt on &args[i..]
        let parsed = match parse_getopt_long(
            program_name,
            &args[i..i + 1],
            &SPECS,
            GetoptMode::StopAtFirstNonOpt,
            posix,
            locale,
        ) {
            Ok(p) => p,
            Err(_) => {
                // Might need next arg if `-n` or `--adjustment` at end without `=`
                match parse_getopt_long(
                    program_name,
                    &args[i..],
                    &SPECS,
                    GetoptMode::StopAtFirstNonOpt,
                    posix,
                    locale,
                ) {
                    Ok(p2) => {
                        for ev in &p2.events {
                            match ev {
                                OptEvent::Help => {
                                    let text = help_text(program_name);
                                    return match write_stdout_checked(sys, program_name, &text, EXIT_CANCELED) {
                                        Ok(()) => 0,
                                        Err(c) => c,
                                    };
                                }
                                OptEvent::Version => {
                                    let text = format_version("nice", &["David MacKenzie"]);
                                    return match write_stdout_checked(sys, program_name, &text, EXIT_CANCELED) {
                                        Ok(()) => 0,
                                        Err(c) => c,
                                    };
                                }
                                OptEvent::Option { val, arg } if *val == b'n' as i32 => {
                                    adjustment_given = *arg;
                                }
                                _ => {}
                            }
                        }
                        i = args.len() - p2.operands.len();
                        break;
                    }
                    Err(err) => {
                        emit_stderr(sys, &err.stderr);
                        return EXIT_CANCELED;
                    }
                }
            }
        };

        let mut handled_all = false;
        for ev in &parsed.events {
            match ev {
                OptEvent::Help => {
                    let text = help_text(program_name);
                    return match write_stdout_checked(sys, program_name, &text, EXIT_CANCELED) {
                        Ok(()) => 0,
                        Err(c) => c,
                    };
                }
                OptEvent::Version => {
                    let text = format_version("nice", &["David MacKenzie"]);
                    return match write_stdout_checked(sys, program_name, &text, EXIT_CANCELED) {
                        Ok(()) => 0,
                        Err(c) => c,
                    };
                }
                OptEvent::Option { val, arg } if *val == b'n' as i32 => {
                    adjustment_given = *arg;
                    handled_all = true;
                }
                _ => {}
            }
        }
        if handled_all {
            i += 1;
        } else {
            break;
        }
    }

    let adjustment: i32 = if let Some(adj_bytes) = adjustment_given {
        let Some(tmp) = parse_signed_i64(adj_bytes) else {
            let mut msg = Vec::from(&b"invalid adjustment "[..]);
            msg.extend_from_slice(&quote_locale(adj_bytes, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return EXIT_CANCELED;
        };
        tmp.clamp(MIN_ADJUSTMENT, MAX_ADJUSTMENT) as i32
    } else {
        10
    };

    if i >= args.len() {
        if adjustment_given.is_some() {
            let mut err = format_error(program_name, None, b"a command must be given with an adjustment");
            append_try_help(&mut err, program_name);
            emit_stderr(sys, &err);
            return EXIT_CANCELED;
        }
        match sys.get_niceness() {
            Ok(cur) => {
                let line = format!("{cur}\n");
                return match write_stdout_checked(sys, program_name, line.as_bytes(), EXIT_CANCELED) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            Err(e) => {
                emit_stderr(sys, &format_error(program_name, Some(e), b"cannot get niceness"));
                return EXIT_CANCELED;
            }
        }
    }

    let cur = match sys.get_niceness() {
        Ok(c) => c,
        Err(e) => {
            emit_stderr(sys, &format_error(program_name, Some(e), b"cannot get niceness"));
            return EXIT_CANCELED;
        }
    };
    if let Err(e) = sys.set_niceness(cur.saturating_add(adjustment)) {
        let perm = e == 1 || e == 13;
        emit_stderr(sys, &format_error(program_name, Some(e), b"cannot set niceness"));
        if !perm {
            return EXIT_CANCELED;
        }
    }

    let cmd_argv = &args[i..];
    let err = sys.execvp(cmd_argv[0], cmd_argv);
    let status = if err == 2 { EXIT_ENOENT } else { EXIT_CANNOT_INVOKE };
    emit_stderr(sys, &format_error(program_name, Some(err), &quote_locale(cmd_argv[0], locale)));
    status
}
