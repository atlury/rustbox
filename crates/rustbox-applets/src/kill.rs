// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    append_usage_builtin_warning, format_error, format_version,
};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::quote_locale;
use rustbox_core::signal::{SIGNUM_BOUND, SIGTERM, operand2sig, sig2str, strsignal};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, write_stdout_checked};

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [-s SIGNAL | -SIGNAL] PID...\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" -l [SIGNAL]...\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " -t [SIGNAL]...\n",
            "Send signals to processes, or list signals.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -s, --signal=SIGNAL, -SIGNAL\n",
            "         specify the name or number of the signal to be sent\n",
            "  -l, --list\n",
            "         list signal names, or convert signal names to/from numbers\n",
            "  -t, --table\n",
            "         print a table of signal information\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nSIGNAL may be a signal name like 'HUP', or a signal number like '1',\n",
            "or the exit status of a process terminated by a signal.\n",
            "PID is an integer; if negative it identifies a process group.\n",
        )
        .as_bytes(),
    );
    append_usage_builtin_warning(&mut out, "kill");
    append_ancillary_info(&mut out, "kill");
    out
}

fn emit_getopt_error(program_name: &[u8], body: &[u8], sys: &mut dyn Sys) -> i32 {
    let mut msg = Vec::with_capacity(program_name.len() + body.len() + 64);
    msg.extend_from_slice(program_name);
    msg.extend_from_slice(b": ");
    msg.extend_from_slice(body);
    msg.push(b'\n');
    append_try_help(&mut msg, program_name);
    emit_stderr(sys, &msg);
    1
}

fn emit_try_error(program_name: &[u8], body: &[u8], sys: &mut dyn Sys) -> i32 {
    let mut msg = format_error(program_name, None, body);
    append_try_help(&mut msg, program_name);
    emit_stderr(sys, &msg);
    1
}

fn parse_sig_or_err(
    program_name: &[u8],
    spec: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Option<i32> {
    match operand2sig(spec) {
        Some(n) => Some(n),
        None => {
            let mut msg = quote_locale(spec, locale);
            msg.extend_from_slice(b": invalid signal");
            emit_stderr(sys, &format_error(program_name, None, &msg));
            None
        }
    }
}

fn parse_pid_i32(raw: &[u8]) -> Option<i32> {
    let mut i = 0usize;
    while i < raw.len() && raw[i].is_ascii_whitespace() {
        i += 1;
    }
    let rest = &raw[i..];
    if rest.is_empty() {
        return None;
    }
    let (neg, digits) = if let Some(d) = rest.strip_prefix(b"-") {
        (true, d)
    } else if let Some(d) = rest.strip_prefix(b"+") {
        (false, d)
    } else {
        (false, rest)
    };
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut acc = 0i64;
    for &b in digits {
        acc = acc.checked_mul(10)?.checked_add(i64::from(b - b'0'))?;
    }
    let signed = if neg { -acc } else { acc };
    i32::try_from(signed).ok()
}

fn list_signals(
    program_name: &[u8],
    table: bool,
    operands: &[&[u8]],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> i32 {
    let mut ok = true;
    let mut out = Vec::new();
    if table {
        let mut name_width = 0usize;
        for sig in 0..=SIGNUM_BOUND {
            if let Some(name) = sig2str(sig) {
                name_width = name_width.max(name.len());
            }
        }
        let num_width = 2usize;
        if operands.is_empty() {
            for sig in 0..=SIGNUM_BOUND {
                if let Some(name) = sig2str(sig) {
                    let desc = strsignal(sig).unwrap_or_else(|| b"?".to_vec());
                    let name_s = core::str::from_utf8(&name).unwrap_or("?");
                    let desc_s = core::str::from_utf8(&desc).unwrap_or("?");
                    out.extend_from_slice(
                        format!("{sig:>num_width$} {name_s:<name_width$} {desc_s}\n").as_bytes(),
                    );
                }
            }
        } else {
            for &op in operands {
                let Some(sig) = parse_sig_or_err(program_name, op, locale, sys) else {
                    ok = false;
                    continue;
                };
                let name = sig2str(sig).unwrap_or_else(|| format!("SIG{sig}").into_bytes());
                let desc = strsignal(sig).unwrap_or_else(|| b"?".to_vec());
                let name_s = core::str::from_utf8(&name).unwrap_or("?");
                let desc_s = core::str::from_utf8(&desc).unwrap_or("?");
                out.extend_from_slice(
                    format!("{sig:>num_width$} {name_s:<name_width$} {desc_s}\n").as_bytes(),
                );
            }
        }
    } else if operands.is_empty() {
        for sig in 0..=SIGNUM_BOUND {
            if let Some(name) = sig2str(sig) {
                out.extend_from_slice(&name);
                out.push(b'\n');
            }
        }
    } else {
        for &op in operands {
            let Some(sig) = parse_sig_or_err(program_name, op, locale, sys) else {
                ok = false;
                continue;
            };
            if op.first().is_some_and(|b| b.is_ascii_digit()) {
                if let Some(name) = sig2str(sig) {
                    out.extend_from_slice(&name);
                    out.push(b'\n');
                } else {
                    out.extend_from_slice(format!("{sig}\n").as_bytes());
                }
            } else {
                out.extend_from_slice(format!("{sig}\n").as_bytes());
            }
        }
    }

    if !out.is_empty() && write_stdout_checked(sys, program_name, &out, 1).is_err() {
        return 1;
    }
    if ok { 0 } else { 1 }
}

fn send_signals(
    program_name: &[u8],
    signum: i32,
    operands: &[&[u8]],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> i32 {
    let mut ok = true;
    for &arg in operands {
        let Some(pid) = parse_pid_i32(arg) else {
            let mut msg = quote_locale(arg, locale);
            msg.extend_from_slice(b": invalid process id");
            emit_stderr(sys, &format_error(program_name, None, &msg));
            ok = false;
            continue;
        };
        if let Err(errno) = sys.kill_signal(pid, signum) {
            if errno == 22 {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), format!("{signum}").as_bytes()),
                );
            } else {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_locale(arg, locale)),
                );
            }
            ok = false;
        }
    }
    if ok { 0 } else { 1 }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let mut list = false;
    let mut table = false;
    let mut signum: i32 = -1;
    let mut opt_end = args.len();

    let long_specs: [(&[u8], bool, i32); 5] = [
        (b"list", false, b'l' as i32),
        (b"signal", true, b's' as i32),
        (b"table", false, b't' as i32),
        (b"help", false, -130),
        (b"version", false, -131),
    ];

    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx];
        if arg == b"--" {
            idx += 1;
            opt_end = idx;
            break;
        }
        if !arg.starts_with(b"-") || arg == b"-" {
            opt_end = idx;
            break;
        }
        if arg.starts_with(b"--") {
            let rest = &arg[2..];
            let (name, val_opt) = match rest.iter().position(|&b| b == b'=') {
                Some(p) => (&rest[..p], Some(&rest[p + 1..])),
                None => (rest, None),
            };
            let exact = long_specs.iter().position(|&(l, _, _)| l == name);
            let matched = if let Some(i) = exact {
                Some(i)
            } else {
                let cands: Vec<usize> = long_specs
                    .iter()
                    .enumerate()
                    .filter(|(_, (l, _, _))| l.starts_with(name))
                    .map(|(i, _)| i)
                    .collect();
                if cands.len() == 1 {
                    Some(cands[0])
                } else {
                    if cands.len() > 1 {
                        let mut body = Vec::from(&b"option '--"[..]);
                        body.extend_from_slice(name);
                        body.extend_from_slice(b"' is ambiguous");
                        return emit_getopt_error(program_name, &body, sys);
                    }
                    None
                }
            };
            let Some(m) = matched else {
                let mut body = Vec::from(&b"unrecognized option '"[..]);
                body.extend_from_slice(arg);
                body.push(b'\'');
                return emit_getopt_error(program_name, &body, sys);
            };
            let (lname, needs_arg, val) = long_specs[m];
            if !needs_arg && val_opt.is_some() {
                let mut body = Vec::from(&b"option '--"[..]);
                body.extend_from_slice(lname);
                body.extend_from_slice(b"' doesn't allow an argument");
                return emit_getopt_error(program_name, &body, sys);
            }
            if val == -130 {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            if val == -131 {
                let text = format_version("kill", &["Paul Eggert"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            if val == b'l' as i32 || val == b't' as i32 {
                if list {
                    return emit_try_error(program_name, b"multiple -l or -t options specified", sys);
                }
                list = true;
                if val == b't' as i32 {
                    table = true;
                }
            } else if val == b's' as i32 {
                let sig_arg = if let Some(v) = val_opt {
                    v
                } else if idx + 1 < args.len() {
                    idx += 1;
                    args[idx]
                } else {
                    let mut body = Vec::from(&b"option '--"[..]);
                    body.extend_from_slice(lname);
                    body.extend_from_slice(b"' requires an argument");
                    return emit_getopt_error(program_name, &body, sys);
                };
                if signum >= 0 {
                    let mut body = quote_locale(sig_arg, locale);
                    body.extend_from_slice(b": multiple signals specified");
                    return emit_try_error(program_name, &body, sys);
                }
                let Some(n) = parse_sig_or_err(program_name, sig_arg, locale, sys) else {
                    return 1;
                };
                signum = n;
            }
            idx += 1;
            opt_end = idx;
            continue;
        }

        // Short options
        let c = arg[1];
        if c.is_ascii_digit() {
            if idx != 0 {
                opt_end = idx;
                break;
            }
            let sig_arg = &arg[1..];
            if signum >= 0 {
                let mut body = quote_locale(sig_arg, locale);
                body.extend_from_slice(b": multiple signals specified");
                return emit_try_error(program_name, &body, sys);
            }
            let Some(n) = parse_sig_or_err(program_name, sig_arg, locale, sys) else {
                return 1;
            };
            signum = n;
            idx += 1;
            opt_end = idx;
            continue;
        }
        if c.is_ascii_uppercase() && c != b'L' {
            let sig_arg = &arg[1..];
            if signum >= 0 {
                let mut body = quote_locale(sig_arg, locale);
                body.extend_from_slice(b": multiple signals specified");
                return emit_try_error(program_name, &body, sys);
            }
            let Some(n) = parse_sig_or_err(program_name, sig_arg, locale, sys) else {
                return 1;
            };
            signum = n;
            idx += 1;
            opt_end = idx;
            continue;
        }

        let mut pos = 1usize;
        while pos < arg.len() {
            let ch = arg[pos];
            match ch {
                b'L' | b't' => {
                    if list {
                        return emit_try_error(
                            program_name,
                            b"multiple -l or -t options specified",
                            sys,
                        );
                    }
                    list = true;
                    table = true;
                    pos += 1;
                }
                b'l' => {
                    if list {
                        return emit_try_error(
                            program_name,
                            b"multiple -l or -t options specified",
                            sys,
                        );
                    }
                    list = true;
                    pos += 1;
                }
                b'n' | b's' => {
                    let sig_arg = if pos + 1 < arg.len() {
                        &arg[pos + 1..]
                    } else if idx + 1 < args.len() {
                        idx += 1;
                        args[idx]
                    } else {
                        let body = format!("option requires an argument -- '{}'", ch as char);
                        return emit_getopt_error(program_name, body.as_bytes(), sys);
                    };
                    if signum >= 0 {
                        let mut body = quote_locale(sig_arg, locale);
                        body.extend_from_slice(b": multiple signals specified");
                        return emit_try_error(program_name, &body, sys);
                    }
                    let Some(n) = parse_sig_or_err(program_name, sig_arg, locale, sys) else {
                        return 1;
                    };
                    signum = n;
                    break;
                }
                _ => {
                    let body = format!("invalid option -- '{}'", ch as char);
                    return emit_getopt_error(program_name, body.as_bytes(), sys);
                }
            }
        }
        idx += 1;
        opt_end = idx;
    }

    if signum < 0 {
        signum = SIGTERM;
    } else if list {
        return emit_try_error(program_name, b"cannot combine signal with -l or -t", sys);
    }

    let operands = &args[opt_end..];
    if !list && operands.is_empty() {
        return emit_try_error(program_name, b"no process ID specified", sys);
    }

    if list {
        list_signals(program_name, table, operands, locale, sys)
    } else {
        send_signals(program_name, signum, operands, locale, sys)
    }
}
