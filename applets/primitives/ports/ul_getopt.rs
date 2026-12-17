// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec, parse_getopt_long};
use rustbox_sys::primitives::Sys;

use crate::common::{current_locale, emit_stderr, emit_stdout_exit, is_posixly_correct};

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
    OptSpec::flag("alternative", b'a'),
    OptSpec::req("options", b'o'),
    OptSpec::req("longoptions", b'l'),
    OptSpec::req("name", b'n'),
    OptSpec::flag("quiet", b'q'),
    OptSpec::flag("quiet-output", b'Q'),
    OptSpec::req("shell", b's'),
    OptSpec::flag("test", b'T'),
    OptSpec::flag("unquoted", b'u'),
    OptSpec::flag("unknown", b'U'),
    OptSpec::flag("version", b'V'),
    OptSpec::flag("help", b'h'),
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = String::from_utf8_lossy(short_program_name(program_name));
    format!(
        "\nUsage:\n \
         {short} <optstring> <parameters>\n \
         {short} [options] [--] <optstring> <parameters>\n \
         {short} [options] -o|--options <optstring> [options] [--] <parameters>\n\n\
         Parse command options.\n\n\
         Options:\n \
         -a, --alternative             allow long options starting with single -\n \
         -l, --longoptions <longopts>  the long options to be recognized\n \
         -n, --name <progname>         the name under which errors are reported\n \
         -o, --options <optstring>     the short options to be recognized\n \
         -q, --quiet                   disable error reporting by getopt(3)\n \
         -Q, --quiet-output            no normal output\n \
         -s, --shell <shell>           set quoting conventions to those of <shell>\n \
         -T, --test                    test for getopt(1) version\n \
         -u, --unquoted                do not quote the output\n \
         -U, --unknown                 leave unknown options as they are (implies -q)\n\n \
         -h, --help                    display this help\n \
         -V, --version                 display version\n\n\
         For more details see getopt(1).\n"
    )
    .into_bytes()
}

fn parse_error(program_name: &[u8], msg: Option<&[u8]>, sys: &mut Sys) -> i32 {
    let short = short_program_name(program_name);
    if let Some(m) = msg {
        emit_stderr(sys, &[short, b": ", m, b"\n"].concat());
    }
    emit_stderr(
        sys,
        &[b"Try '", short, b" --help' for more information.\n"].concat(),
    );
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
            match b {
                b'\\' => {
                    out.extend_from_slice(b"\\\\");
                    continue;
                }
                b'!' => {
                    out.extend_from_slice(b"'\\!'");
                    continue;
                }
                b'\n' => {
                    out.extend_from_slice(b"\\n");
                    continue;
                }
                b' ' | b'\t' | b'\r' | 0x0b | 0x0c => {
                    push_bytes!(out, b"'\\", b, b'\'');
                    continue;
                }
                _ => {}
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
    if matches!(ch, b':' | b'+' | b'-') {
        return None;
    }
    let pos = optstr.iter().position(|&b| b == ch)?;
    Some(if optstr.get(pos + 1) == Some(&b':') {
        if optstr.get(pos + 2) == Some(&b':') {
            TargetArgKind::Optional
        } else {
            TargetArgKind::Required
        }
    } else {
        TargetArgKind::None
    })
}

fn match_long<'a>(longs: &'a [TargetLongOpt], name: &[u8]) -> Result<usize, Option<Vec<&'a [u8]>>> {
    if let Some(i) = longs.iter().position(|o| o.name == name) {
        return Ok(i);
    }
    let matches: Vec<(usize, &[u8])> = longs
        .iter()
        .enumerate()
        .filter(|(_, o)| o.name.starts_with(name))
        .map(|(idx, o)| (idx, o.name.as_slice()))
        .collect();
    match matches.as_slice() {
        [(idx, _)] => Ok(*idx),
        [] => Err(None),
        _ => Err(Some(matches.into_iter().map(|(_, n)| n).collect())),
    }
}

fn emit_target_err(ctl: &Control, body: &[u8], sys: &mut Sys) {
    if !ctl.quiet_errors && !ctl.ignore_unknown {
        let mut msg = ctl.name.clone();
        push_bytes!(msg, b": ", body, b'\n');
        emit_stderr(sys, &msg);
    }
}

fn set_optstr(ctl: &mut Control, raw: &[u8]) {
    if !raw.starts_with(b"+") && ctl.posixly_correct {
        let mut s = b"+".to_vec();
        s.extend_from_slice(raw);
        ctl.optstr = s;
    } else {
        ctl.optstr = raw.to_vec();
    }
}

fn generate_output(ctl: &Control, target_args: &[&[u8]], sys: &mut Sys) -> i32 {
    let mut exit_code = 0i32;
    let mut out = Vec::new();
    let mut nonopts: Vec<&[u8]> = Vec::new();

    let (stop_at_first, return_in_order) = if ctl.optstr.starts_with(b"+") || ctl.posixly_correct {
        (true, false)
    } else {
        (false, ctl.optstr.starts_with(b"-"))
    };

    let mut idx = 0usize;
    while idx < target_args.len() {
        let arg = target_args[idx];
        if arg == b"--" {
            idx += 1;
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
            let rest = &arg[if is_double_dash { 2 } else { 1 }..];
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
                                let pfx = if is_double_dash { "--" } else { "-" };
                                let msg = format!(
                                    "option '{pfx}{}' doesn't allow an argument",
                                    String::from_utf8_lossy(&lo.name)
                                );
                                emit_target_err(ctl, msg.as_bytes(), sys);
                            } else if !ctl.quiet_output {
                                push_bytes!(out, b" --", &lo.name);
                            }
                        }
                        TargetArgKind::Required => {
                            let val_opt = inline.or_else(|| {
                                (idx + 1 < target_args.len()).then(|| {
                                    idx += 1;
                                    target_args[idx]
                                })
                            });
                            if let Some(val) = val_opt {
                                if !ctl.quiet_output {
                                    push_bytes!(out, b" --", &lo.name);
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
                                push_bytes!(out, b" --", &lo.name);
                                push_normalized(&mut out, ctl, inline.unwrap_or(b""));
                            }
                        }
                    }
                    idx += 1;
                    continue;
                }
                Err(Some(ambig)) => {
                    exit_code = 1;
                    let mut msg = format!(
                        "option '{}' is ambiguous; possibilities:",
                        String::from_utf8_lossy(arg)
                    )
                    .into_bytes();
                    for cand in ambig {
                        push_bytes!(msg, b" '--", cand, b'\'');
                    }
                    emit_target_err(ctl, &msg, sys);
                    idx += 1;
                    continue;
                }
                Err(None) if is_double_dash => {
                    if ctl.ignore_unknown && !ctl.posixly_correct && !ctl.quiet_output {
                        push_normalized(&mut out, ctl, arg);
                        if idx + 1 < target_args.len() && !target_args[idx + 1].starts_with(b"-") {
                            idx += 1;
                            push_normalized(&mut out, ctl, target_args[idx]);
                        }
                    }
                    exit_code = 1;
                    let msg = format!("unrecognized option '{}'", String::from_utf8_lossy(arg));
                    emit_target_err(ctl, msg.as_bytes(), sys);
                    idx += 1;
                    continue;
                }
                Err(None) => {}
            }
        }

        let mut pos = 1usize;
        while pos < arg.len() {
            let ch = arg[pos];
            match find_short(&ctl.optstr, ch) {
                Some(TargetArgKind::None) => {
                    if !ctl.quiet_output {
                        push_bytes!(out, b" -", ch);
                    }
                    pos += 1;
                }
                Some(TargetArgKind::Required) => {
                    let rest = &arg[pos + 1..];
                    let val_opt = (!rest.is_empty()).then_some(rest).or_else(|| {
                        (idx + 1 < target_args.len()).then(|| {
                            idx += 1;
                            target_args[idx]
                        })
                    });
                    if let Some(val) = val_opt {
                        if !ctl.quiet_output {
                            push_bytes!(out, b" -", ch);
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
                    if !ctl.quiet_output {
                        push_bytes!(out, b" -", ch);
                        push_normalized(&mut out, ctl, &arg[pos + 1..]);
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
        for &n in nonopts.iter().chain(&target_args[idx..]) {
            push_normalized(&mut out, ctl, n);
        }
        out.push(b'\n');
        if emit_stdout_exit(sys, &ctl.name, &out, 3) != 0 {
            return 3;
        }
    }
    exit_code
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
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
            return emit_stdout_exit(sys, program_name, b" --\n", 3);
        }
        return parse_error(program_name, Some(b"missing optstring argument"), sys);
    }

    if !args[0].starts_with(b"-") || compatible {
        ctl.quote = false;
        let mut s = args[0];
        while matches!(s.first(), Some(b'-' | b'+')) {
            s = &s[1..];
        }
        ctl.optstr = s.to_vec();
        return generate_output(&ctl, &args[1..], sys);
    }

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::StopAtFirstNonOpt,
        true,
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return PARAMETER_EXIT_CODE;
        }
    };

    let version_bytes = || {
        [
            short_program_name(program_name),
            b" (Rustbox) ",
            env!("CARGO_PKG_VERSION").as_bytes(),
            b"\n",
        ]
        .concat()
    };

    let mut have_optstr = false;
    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => return emit_stdout_exit(sys, program_name, &help_text(program_name), 3),
            OptEvent::Version => return emit_stdout_exit(sys, program_name, &version_bytes(), 3),
            OptEvent::Option { val, arg } => match val as u8 {
                b'h' => return emit_stdout_exit(sys, program_name, &help_text(program_name), 3),
                b'V' => return emit_stdout_exit(sys, program_name, &version_bytes(), 3),
                b'a' => ctl.alternative = true,
                b'o' => {
                    set_optstr(&mut ctl, arg.unwrap_or_default());
                    have_optstr = true;
                }
                b'l' => {
                    for tok in arg
                        .unwrap_or_default()
                        .split(|&b| matches!(b, b',' | b' ' | b'\t' | b'\n'))
                        .filter(|t| !t.is_empty())
                    {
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
                b'n' => ctl.name = arg.unwrap_or_default().to_vec(),
                b'q' => ctl.quiet_errors = true,
                b'Q' => ctl.quiet_output = true,
                b's' => match arg.unwrap_or_default() {
                    b"bash" | b"sh" => ctl.shell = ShellKind::Bash,
                    b"tcsh" | b"csh" => ctl.shell = ShellKind::Tcsh,
                    _ => {
                        return parse_error(
                            program_name,
                            Some(b"unknown shell after -s or --shell argument"),
                            sys,
                        );
                    }
                },
                b'T' => return TEST_EXIT_CODE,
                b'u' => ctl.quote = false,
                b'U' => ctl.ignore_unknown = true,
                _ => return parse_error(program_name, None, sys),
            },
        }
    }

    let mut op_start = 0usize;
    if !have_optstr {
        let Some(&raw) = parsed.operands.first() else {
            return parse_error(program_name, Some(b"missing optstring argument"), sys);
        };
        set_optstr(&mut ctl, raw);
        op_start = 1;
    }

    generate_output(&ctl, &parsed.operands[op_start..], sys)
}
