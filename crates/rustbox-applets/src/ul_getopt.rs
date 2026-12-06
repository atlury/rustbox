// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{format_ul_try_help, format_ul_version, format_ul_warnx};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const PARAMETER_EXIT_CODE: i32 = 2;
const TEST_EXIT_CODE: i32 = 4;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShellKind {
    Bash,
    Tcsh,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TargetArgKind {
    None,
    Required,
    Optional,
}

struct TargetLongOpt {
    name: Vec<u8>,
    arg: TargetArgKind,
}

struct Control {
    shell: ShellKind,
    optstr: Vec<u8>,
    name: Vec<u8>,
    long_options: Vec<TargetLongOpt>,
    alternative: bool,
    ignore_unknown: bool,
    posixly_correct: bool,
    quiet_errors: bool,
    quiet_output: bool,
    quote: bool,
}

const SPECS: [OptSpec<'static>; 12] = [
    OptSpec {
        long: "alternative",
        short: Some(b'a'),
        arg_kind: OptArgKind::None,
        val: b'a' as i32,
    },
    OptSpec {
        long: "options",
        short: Some(b'o'),
        arg_kind: OptArgKind::Required,
        val: b'o' as i32,
    },
    OptSpec {
        long: "longoptions",
        short: Some(b'l'),
        arg_kind: OptArgKind::Required,
        val: b'l' as i32,
    },
    OptSpec {
        long: "name",
        short: Some(b'n'),
        arg_kind: OptArgKind::Required,
        val: b'n' as i32,
    },
    OptSpec {
        long: "quiet",
        short: Some(b'q'),
        arg_kind: OptArgKind::None,
        val: b'q' as i32,
    },
    OptSpec {
        long: "quiet-output",
        short: Some(b'Q'),
        arg_kind: OptArgKind::None,
        val: b'Q' as i32,
    },
    OptSpec {
        long: "shell",
        short: Some(b's'),
        arg_kind: OptArgKind::Required,
        val: b's' as i32,
    },
    OptSpec {
        long: "test",
        short: Some(b'T'),
        arg_kind: OptArgKind::None,
        val: b'T' as i32,
    },
    OptSpec {
        long: "unquoted",
        short: Some(b'u'),
        arg_kind: OptArgKind::None,
        val: b'u' as i32,
    },
    OptSpec {
        long: "unknown",
        short: Some(b'U'),
        arg_kind: OptArgKind::None,
        val: b'U' as i32,
    },
    OptSpec {
        long: "version",
        short: Some(b'V'),
        arg_kind: OptArgKind::None,
        val: b'V' as i32,
    },
    OptSpec {
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n");
    for fmt in [
        b" %s <optstring> <parameters>\n".as_slice(),
        b" %s [options] [--] <optstring> <parameters>\n",
        b" %s [options] -o|--options <optstring> [options] [--] <parameters>\n",
    ] {
        let s = core::str::from_utf8(fmt).unwrap_or("");
        let line = s.replace("%s", &String::from_utf8_lossy(short));
        out.extend_from_slice(line.as_bytes());
    }
    out.extend_from_slice(
        b"\nParse command options.\n\nOptions:\n -a, --alternative             allow long options starting with single -\n -l, --longoptions <longopts>  the long options to be recognized\n -n, --name <progname>         the name under which errors are reported\n -o, --options <optstring>     the short options to be recognized\n -q, --quiet                   disable error reporting by getopt(3)\n -Q, --quiet-output            no normal output\n -s, --shell <shell>           set quoting conventions to those of <shell>\n -T, --test                    test for getopt(1) version\n -u, --unquoted                do not quote the output\n -U, --unknown                 leave unknown options as they are (implies -q)\n\n -h, --help                    display this help\n -V, --version                 display version\n\nFor more details see getopt(1).\n",
    );
    out
}

fn parse_error(program_name: &[u8], msg: Option<&[u8]>, sys: &mut dyn Sys) -> i32 {
    if let Some(m) = msg {
        emit_stderr(sys, &format_ul_warnx(program_name, m));
    }
    emit_stderr(sys, &format_ul_try_help(program_name));
    PARAMETER_EXIT_CODE
}

fn push_normalized(out: &mut Vec<u8>, ctl: &Control, arg: &[u8]) {
    out.push(b' ');
    if !ctl.quote {
        out.extend_from_slice(arg);
        return;
    }
    out.push(b'\'');
    for &b in arg {
        if ctl.shell == ShellKind::Tcsh {
            if b == b'\\' {
                out.extend_from_slice(b"\\\\");
                continue;
            }
            if b == b'!' {
                out.extend_from_slice(b"'\\!'");
                continue;
            }
            if b == b'\n' {
                out.extend_from_slice(b"\\n");
                continue;
            }
            if matches!(b, b' ' | b'\t' | b'\r' | 0x0b | 0x0c) {
                out.extend_from_slice(b"'\\");
                out.push(b);
                out.push(b'\'');
                continue;
            }
        }
        if b == b'\'' {
            out.extend_from_slice(b"'\\''");
        } else {
            out.push(b);
        }
    }
    out.push(b'\'');
}

fn find_short(optstr: &[u8], ch: u8) -> Option<TargetArgKind> {
    if ch == b':' || ch == b'+' || ch == b'-' {
        return None;
    }
    let pos = optstr.iter().position(|&b| b == ch)?;
    if optstr.get(pos + 1) == Some(&b':') {
        if optstr.get(pos + 2) == Some(&b':') {
            Some(TargetArgKind::Optional)
        } else {
            Some(TargetArgKind::Required)
        }
    } else {
        Some(TargetArgKind::None)
    }
}

fn match_long<'a>(longs: &'a [TargetLongOpt], name: &[u8]) -> Result<usize, Option<Vec<&'a [u8]>>> {
    if let Some(i) = longs.iter().position(|o| o.name == name) {
        return Ok(i);
    }
    let mut matches: Vec<(usize, &[u8])> = Vec::new();
    for (idx, o) in longs.iter().enumerate() {
        if o.name.starts_with(name) {
            matches.push((idx, o.name.as_slice()));
        }
    }
    if matches.len() == 1 {
        Ok(matches[0].0)
    } else if matches.len() > 1 {
        Err(Some(matches.into_iter().map(|(_, n)| n).collect()))
    } else {
        Err(None)
    }
}

fn emit_target_err(ctl: &Control, body: &[u8], sys: &mut dyn Sys) {
    if !ctl.quiet_errors && !ctl.ignore_unknown {
        let mut msg = ctl.name.clone();
        msg.extend_from_slice(b": ");
        msg.extend_from_slice(body);
        msg.push(b'\n');
        emit_stderr(sys, &msg);
    }
}

fn generate_output(ctl: &Control, target_args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut exit_code = 0i32;
    let mut out = Vec::new();
    let mut nonopts: Vec<&[u8]> = Vec::new();

    let (stop_at_first, return_in_order) = if ctl.optstr.starts_with(b"+") || ctl.posixly_correct {
        (true, false)
    } else if ctl.optstr.starts_with(b"-") {
        (false, true)
    } else {
        (false, false)
    };

    let mut idx = 0usize;
    let mut after_dashdash = false;
    while idx < target_args.len() {
        let arg = target_args[idx];
        if arg == b"--" {
            idx += 1;
            after_dashdash = true;
            break;
        }
        if !arg.starts_with(b"-") || arg == b"-" {
            if stop_at_first {
                break;
            }
            if return_in_order {
                if !ctl.quiet_output {
                    push_normalized(&mut out, ctl, arg);
                }
            } else {
                nonopts.push(arg);
            }
            idx += 1;
            continue;
        }

        let is_double_dash = arg.starts_with(b"--");
        let single_short_match =
            !is_double_dash && arg.len() == 2 && find_short(&ctl.optstr, arg[1]).is_some();
        if is_double_dash || (ctl.alternative && arg.len() > 1 && !single_short_match) {
            let prefix_len = if is_double_dash { 2 } else { 1 };
            let rest = &arg[prefix_len..];
            let (name, inline) = match rest.iter().position(|&b| b == b'=') {
                Some(eq) => (&rest[..eq], Some(&rest[eq + 1..])),
                None => (rest, None),
            };
            match match_long(&ctl.long_options, name) {
                Ok(lidx) => {
                    let lo = &ctl.long_options[lidx];
                    match lo.arg {
                        TargetArgKind::None => {
                            if inline.is_some() {
                                exit_code = 1;
                                if !is_double_dash {
                                    let msg = format!(
                                        "option '-{}' doesn't allow an argument",
                                        String::from_utf8_lossy(&lo.name)
                                    );
                                    emit_target_err(ctl, msg.as_bytes(), sys);
                                } else {
                                    let msg = format!(
                                        "option '--{}' doesn't allow an argument",
                                        String::from_utf8_lossy(&lo.name)
                                    );
                                    emit_target_err(ctl, msg.as_bytes(), sys);
                                }
                            } else if !ctl.quiet_output {
                                out.extend_from_slice(b" --");
                                out.extend_from_slice(&lo.name);
                            }
                        }
                        TargetArgKind::Required => {
                            let val_opt = if let Some(v) = inline {
                                Some(v)
                            } else if idx + 1 < target_args.len() {
                                idx += 1;
                                Some(target_args[idx])
                            } else {
                                None
                            };
                            if let Some(val) = val_opt {
                                if !ctl.quiet_output {
                                    out.extend_from_slice(b" --");
                                    out.extend_from_slice(&lo.name);
                                    push_normalized(&mut out, ctl, val);
                                }
                            } else {
                                exit_code = 1;
                                let msg = format!(
                                    "option '--{}' requires an argument",
                                    String::from_utf8_lossy(&lo.name)
                                );
                                emit_target_err(ctl, msg.as_bytes(), sys);
                            }
                        }
                        TargetArgKind::Optional => {
                            if !ctl.quiet_output {
                                out.extend_from_slice(b" --");
                                out.extend_from_slice(&lo.name);
                                push_normalized(&mut out, ctl, inline.unwrap_or(b""));
                            }
                        }
                    }
                    idx += 1;
                    continue;
                }
                Err(Some(ambig)) => {
                    exit_code = 1;
                    let mut msg = format!("option '{}' is ambiguous; possibilities:", String::from_utf8_lossy(arg)).into_bytes();
                    for cand in ambig {
                        msg.extend_from_slice(b" '--");
                        msg.extend_from_slice(cand);
                        msg.push(b'\'');
                    }
                    emit_target_err(ctl, &msg, sys);
                    idx += 1;
                    continue;
                }
                Err(None) => {
                    if is_double_dash {
                        if ctl.ignore_unknown && !ctl.posixly_correct && !ctl.quiet_output {
                            push_normalized(&mut out, ctl, arg);
                            if idx + 1 < target_args.len() && !target_args[idx + 1].starts_with(b"-") {
                                idx += 1;
                                push_normalized(&mut out, ctl, target_args[idx]);
                            }
                        }
                        exit_code = 1;
                        let msg = format!(
                            "unrecognized option '{}'",
                            String::from_utf8_lossy(arg)
                        );
                        emit_target_err(ctl, msg.as_bytes(), sys);
                        idx += 1;
                        continue;
                    }
                    // When -a is set and -foo doesn't match a long option, fall through to short options.
                }
            }
        }

        // Short options in arg[1..]
        let mut pos = 1usize;
        while pos < arg.len() {
            let ch = arg[pos];
            match find_short(&ctl.optstr, ch) {
                Some(TargetArgKind::None) => {
                    if !ctl.quiet_output {
                        out.extend_from_slice(b" -");
                        out.push(ch);
                    }
                    pos += 1;
                }
                Some(TargetArgKind::Required) => {
                    let rest = &arg[pos + 1..];
                    let val_opt = if !rest.is_empty() {
                        Some(rest)
                    } else if idx + 1 < target_args.len() {
                        idx += 1;
                        Some(target_args[idx])
                    } else {
                        None
                    };
                    if let Some(val) = val_opt {
                        if !ctl.quiet_output {
                            out.extend_from_slice(b" -");
                            out.push(ch);
                            push_normalized(&mut out, ctl, val);
                        }
                    } else {
                        exit_code = 1;
                        let msg = format!("option requires an argument -- '{}'", ch as char);
                        emit_target_err(ctl, msg.as_bytes(), sys);
                    }
                    break;
                }
                Some(TargetArgKind::Optional) => {
                    let rest = &arg[pos + 1..];
                    if !ctl.quiet_output {
                        out.extend_from_slice(b" -");
                        out.push(ch);
                        push_normalized(&mut out, ctl, rest);
                    }
                    break;
                }
                None => {
                    if ctl.ignore_unknown && !ctl.posixly_correct && !ctl.quiet_output {
                        push_normalized(&mut out, ctl, arg);
                        if idx + 1 < target_args.len() && !target_args[idx + 1].starts_with(b"-") {
                            idx += 1;
                            push_normalized(&mut out, ctl, target_args[idx]);
                        }
                        exit_code = 1;
                        break;
                    }
                    exit_code = 1;
                    let msg = format!("invalid option -- '{}'", ch as char);
                    emit_target_err(ctl, msg.as_bytes(), sys);
                    pos += 1;
                }
            }
        }
        idx += 1;
    }

    if !ctl.quiet_output {
        out.extend_from_slice(b" --");
        for &n in &nonopts {
            push_normalized(&mut out, ctl, n);
        }
        let _ = after_dashdash;
        while idx < target_args.len() {
            push_normalized(&mut out, ctl, target_args[idx]);
            idx += 1;
        }
        out.push(b'\n');
        let _ = sys.write_stdout(&out);
        let _ = sys.flush_stdout();
    }
    exit_code
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut ctl = Control {
        shell: ShellKind::Bash,
        optstr: Vec::new(),
        name: program_name.to_vec(),
        long_options: Vec::new(),
        alternative: false,
        ignore_unknown: false,
        posixly_correct: is_posixly_correct(sys),
        quiet_errors: false,
        quiet_output: false,
        quote: true,
    };
    let compatible = sys.env_var(b"GETOPT_COMPATIBLE").is_some();

    if args.is_empty() {
        if compatible {
            let _ = sys.write_stdout(b" --\n");
            let _ = sys.flush_stdout();
            return 0;
        }
        return parse_error(program_name, Some(b"missing optstring argument"), sys);
    }

    if !args[0].starts_with(b"-") || compatible {
        ctl.quote = false;
        let mut s = args[0];
        while let Some(&b) = s.first() {
            if b == b'-' || b == b'+' {
                s = &s[1..];
            } else {
                break;
            }
        }
        ctl.optstr = s.to_vec();
        return generate_output(&ctl, &args[1..], sys);
    }

    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::StopAtFirstNonOpt,
        true,
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return PARAMETER_EXIT_CODE;
        }
    };

    let mut have_optstr = false;
    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return if write_stdout_checked(sys, program_name, &text, 3).is_ok() {
                    0
                } else {
                    3
                };
            }
            OptEvent::Version => {
                let text = format_ul_version(program_name);
                return if write_stdout_checked(sys, program_name, &text, 3).is_ok() {
                    0
                } else {
                    3
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'h' as i32 => {
                    let text = help_text(program_name);
                    return if write_stdout_checked(sys, program_name, &text, 3).is_ok() {
                        0
                    } else {
                        3
                    };
                }
                x if x == b'V' as i32 => {
                    let text = format_ul_version(program_name);
                    return if write_stdout_checked(sys, program_name, &text, 3).is_ok() {
                        0
                    } else {
                        3
                    };
                }
                x if x == b'a' as i32 => ctl.alternative = true,
                x if x == b'o' as i32 => {
                    let raw = arg.unwrap_or_default();
                    if !raw.starts_with(b"+") && ctl.posixly_correct {
                        let mut s = b"+".to_vec();
                        s.extend_from_slice(raw);
                        ctl.optstr = s;
                    } else {
                        ctl.optstr = raw.to_vec();
                    }
                    have_optstr = true;
                }
                x if x == b'l' as i32 => {
                    let raw = arg.unwrap_or_default();
                    for tok in raw.split(|&b| matches!(b, b',' | b' ' | b'\t' | b'\n')) {
                        if tok.is_empty() {
                            continue;
                        }
                        let (name, kind) = if let Some(prefix) = tok.strip_suffix(b"::") {
                            (prefix, TargetArgKind::Optional)
                        } else if let Some(prefix) = tok.strip_suffix(b":") {
                            (prefix, TargetArgKind::Required)
                        } else {
                            (tok, TargetArgKind::None)
                        };
                        if name.is_empty() {
                            return parse_error(
                                program_name,
                                Some(b"empty long option after -l or --long argument"),
                                sys,
                            );
                        }
                        ctl.long_options.push(TargetLongOpt {
                            name: name.to_vec(),
                            arg: kind,
                        });
                    }
                }
                x if x == b'n' as i32 => ctl.name = arg.unwrap_or_default().to_vec(),
                x if x == b'q' as i32 => ctl.quiet_errors = true,
                x if x == b'Q' as i32 => ctl.quiet_output = true,
                x if x == b's' as i32 => {
                    let s = arg.unwrap_or_default();
                    if s == b"bash" || s == b"sh" {
                        ctl.shell = ShellKind::Bash;
                    } else if s == b"tcsh" || s == b"csh" {
                        ctl.shell = ShellKind::Tcsh;
                    } else {
                        return parse_error(
                            program_name,
                            Some(b"unknown shell after -s or --shell argument"),
                            sys,
                        );
                    }
                }
                x if x == b'T' as i32 => return TEST_EXIT_CODE,
                x if x == b'u' as i32 => ctl.quote = false,
                x if x == b'U' as i32 => ctl.ignore_unknown = true,
                _ => return parse_error(program_name, None, sys),
            },
        }
    }

    let mut op_start = 0usize;
    if !have_optstr {
        if parsed.operands.is_empty() {
            return parse_error(program_name, Some(b"missing optstring argument"), sys);
        }
        let raw = parsed.operands[0];
        if !raw.starts_with(b"+") && ctl.posixly_correct {
            let mut s = b"+".to_vec();
            s.extend_from_slice(raw);
            ctl.optstr = s;
        } else {
            ctl.optstr = raw.to_vec();
        }
        op_start = 1;
    }

    generate_output(&ctl, &parsed.operands[op_start..], sys)
}
