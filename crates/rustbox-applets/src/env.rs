// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    append_try_help, format_error, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::{quote_locale, quote_shell_escape_colon, quote_with_style};
use rustbox_core::signal::operand2sig;
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, resolve_quoting_style, write_stdout_checked};

const ENV_CANCELED: i32 = 125;

const ENV0_FROM_VAL: i32 = 256;
const BLOCK_SIGNAL_VAL: i32 = 257;
const DEFAULT_SIGNAL_VAL: i32 = 258;
const IGNORE_SIGNAL_VAL: i32 = 259;
const LIST_SIGNAL_VAL: i32 = 260;

const SPECS: [OptSpec<'static>; 12] = [
    OptSpec { long: "argv0", short: Some(b'a'), arg_kind: OptArgKind::Required, val: b'a' as i32 },
    OptSpec { long: "ignore-environment", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
    OptSpec { long: "env0-from", short: None, arg_kind: OptArgKind::Required, val: ENV0_FROM_VAL },
    OptSpec { long: "null", short: Some(b'0'), arg_kind: OptArgKind::None, val: b'0' as i32 },
    OptSpec { long: "unset", short: Some(b'u'), arg_kind: OptArgKind::Required, val: b'u' as i32 },
    OptSpec { long: "chdir", short: Some(b'C'), arg_kind: OptArgKind::Required, val: b'C' as i32 },
    OptSpec { long: "split-string", short: Some(b'S'), arg_kind: OptArgKind::Required, val: b'S' as i32 },
    OptSpec { long: "block-signal", short: None, arg_kind: OptArgKind::Optional, val: BLOCK_SIGNAL_VAL },
    OptSpec { long: "default-signal", short: None, arg_kind: OptArgKind::Optional, val: DEFAULT_SIGNAL_VAL },
    OptSpec { long: "ignore-signal", short: None, arg_kind: OptArgKind::Optional, val: IGNORE_SIGNAL_VAL },
    OptSpec { long: "list-signal-handling", short: None, arg_kind: OptArgKind::None, val: LIST_SIGNAL_VAL },
    OptSpec { long: "debug", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [-] [NAME=VALUE]... [COMMAND [ARG]...]\n",
            "Set each NAME to VALUE in the environment and run COMMAND.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -a, --argv0=ARG\n",
            "         pass ARG as the zeroth argument of COMMAND\n",
            "  -i, --ignore-environment\n",
            "         start with an empty environment\n",
            "      --env0-from=FILE\n",
            "         read NUL-delimited environment entries from FILE\n",
            "  -0, --null\n",
            "         end each output line with NUL, not newline\n",
            "  -u, --unset=NAME\n",
            "         remove variable from the environment\n",
            "  -C, --chdir=DIR\n",
            "         change working directory to DIR\n",
            "  -S, --split-string=S\n",
            "         process and split S into separate arguments;\n",
            "         used to pass multiple arguments on shebang lines\n",
            "      --block-signal[=SIG]\n",
            "         block delivery of SIG signal(s) to COMMAND\n",
            "      --default-signal[=SIG]\n",
            "         reset handling of SIG signal(s) to the default\n",
            "      --ignore-signal[=SIG]\n",
            "         set handling of SIG signal(s) to do nothing\n",
            "      --list-signal-handling\n",
            "         list non default signal handling to standard error\n",
            "  -v, --debug\n",
            "         print verbose information for each processing step\n",
            "      --help\n",
            "         display this help and exit\n",
            "      --version\n",
            "         output version information and exit\n\n",
            "A mere - implies -i.  If no COMMAND, print the resulting environment.\n\n",
            "SIG may be a signal name like 'PIPE', or a signal number like '13'.\n",
            "Without SIG, all known signals are included.  Multiple signals can be\n",
            "comma-separated.  An empty SIG argument is a no-op.\n\n",
            "Exit status:\n",
            "  125  if the env command itself fails\n",
            "  126  if COMMAND is found but cannot be invoked\n",
            "  127  if COMMAND cannot be found\n",
            "  -    the exit status of COMMAND otherwise\n\n",
            "Report bugs to: <bug-coreutils@gnu.org>.\n",
            "GNU coreutils home page: <https://www.gnu.org/software/coreutils/>\n",
            "General help using GNU software: <https://www.gnu.org/gethelp/>\n",
            "Full documentation <https://www.gnu.org/software/coreutils/env>\n",
            "or available locally via: info '(coreutils) env invocation'\n",
        )
        .as_bytes(),
    );
    out
}

fn split_string_args(
    s: &[u8],
    env_vars: &[(Vec<u8>, Vec<u8>)],
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<Vec<Vec<u8>>, i32> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    let mut sq = false;
    let mut dq = false;
    let mut sep = true;
    let mut i = 0usize;

    let flush_if_started = |out: &mut Vec<Vec<u8>>, cur: &mut Vec<u8>, sep: &mut bool| {
        if !*sep {
            out.push(core::mem::take(cur));
        } else {
            // Started inside quotes with empty prior token.
        }
        *sep = false;
    };
    let _ = flush_if_started;

    let mut has_token = false;
    while i < s.len() {
        let b = s[i];
        match b {
            b'\'' if !dq => {
                sq = !sq;
                if sep {
                    if has_token {
                        out.push(core::mem::take(&mut cur));
                    }
                    has_token = true;
                    sep = false;
                }
                i += 1;
                continue;
            }
            b'"' if !sq => {
                dq = !dq;
                if sep {
                    if has_token {
                        out.push(core::mem::take(&mut cur));
                    }
                    has_token = true;
                    sep = false;
                }
                i += 1;
                continue;
            }
            b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r' if !sq && !dq => {
                sep = true;
                while i < s.len()
                    && matches!(s[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
                {
                    i += 1;
                }
                continue;
            }
            b'#' if sep => {
                break;
            }
            b'\\' => {
                if sq && s.get(i + 1).copied() != Some(b'\\') && s.get(i + 1).copied() != Some(b'\'') {
                    if sep {
                        if has_token {
                            out.push(core::mem::take(&mut cur));
                        }
                        has_token = true;
                        sep = false;
                    }
                    cur.push(b'\\');
                    i += 1;
                    continue;
                }
                if i + 1 >= s.len() {
                    emit_stderr(
                        sys,
                        &format_error(program_name, None, b"invalid backslash at end of string in -S"),
                    );
                    return Err(ENV_CANCELED);
                }
                i += 1;
                let esc = s[i];
                let ch = match esc {
                    b'"' | b'#' | b'$' | b'\'' | b'\\' => esc,
                    b'_' => {
                        if !dq {
                            sep = true;
                            i += 1;
                            continue;
                        }
                        b' '
                    }
                    b'c' => {
                        if dq {
                            emit_stderr(
                                sys,
                                &format_error(
                                    program_name,
                                    None,
                                    b"'\\c' must not appear in double-quoted -S string",
                                ),
                            );
                            return Err(ENV_CANCELED);
                        }
                        break;
                    }
                    b'f' => 0x0c,
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'v' => 0x0b,
                    other => {
                        let m = format!("invalid sequence '\\{}' in -S", char::from(other));
                        emit_stderr(sys, &format_error(program_name, None, m.as_bytes()));
                        return Err(ENV_CANCELED);
                    }
                };
                if sep {
                    if has_token {
                        out.push(core::mem::take(&mut cur));
                    }
                    has_token = true;
                    sep = false;
                }
                cur.push(ch);
                i += 1;
                continue;
            }
            b'$' if !sq => {
                if s.get(i + 1) == Some(&b'{') {
                    let mut j = i + 2;
                    if j < s.len() && (s[j].is_ascii_alphabetic() || s[j] == b'_') {
                        j += 1;
                        while j < s.len() && (s[j].is_ascii_alphanumeric() || s[j] == b'_') {
                            j += 1;
                        }
                        if j < s.len() && s[j] == b'}' {
                            let name = &s[i + 2..j];
                            if let Some((_, val)) = env_vars.iter().rfind(|(k, _)| k.as_slice() == name) {
                                if sep {
                                    if has_token {
                                        out.push(core::mem::take(&mut cur));
                                    }
                                    has_token = true;
                                    sep = false;
                                }
                                cur.extend_from_slice(val);
                            }
                            i = j + 1;
                            continue;
                        }
                    }
                }
                emit_stderr(
                    sys,
                    &format_error(
                        program_name,
                        None,
                        &[b"only ${VARNAME} expansion is supported, error at: ", &s[i..]].concat(),
                    ),
                );
                return Err(ENV_CANCELED);
            }
            other => {
                if sep {
                    if has_token {
                        out.push(core::mem::take(&mut cur));
                    }
                    has_token = true;
                    sep = false;
                }
                cur.push(other);
                i += 1;
            }
        }
    }
    if dq || sq {
        emit_stderr(
            sys,
            &format_error(program_name, None, b"no terminating quote in -S string"),
        );
        return Err(ENV_CANCELED);
    }
    if has_token {
        out.push(cur);
    }
    let _ = locale;
    Ok(out)
}

fn expand_split_args(
    args: &[&[u8]],
    env_vars: &[(Vec<u8>, Vec<u8>)],
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<Vec<Vec<u8>>, i32> {
    let mut result = Vec::new();
    let mut i = 0usize;
    let mut stop_opts = false;
    while i < args.len() {
        let a = args[i];
        if !stop_opts {
            if a == b"--" || a == b"-" || !a.starts_with(b"-") {
                stop_opts = true;
                result.push(a.to_vec());
                i += 1;
                continue;
            }
            if let Some(rest) = a.strip_prefix(b"--split-string=") {
                result.extend(split_string_args(rest, env_vars, program_name, locale, sys)?);
                i += 1;
                continue;
            }
            if a == b"--split-string" || a == b"-S" {
                let Some(&val) = args.get(i + 1) else {
                    result.push(a.to_vec());
                    i += 1;
                    continue;
                };
                result.extend(split_string_args(val, env_vars, program_name, locale, sys)?);
                i += 2;
                continue;
            }
            if let Some(rest) = a.strip_prefix(b"-S") {
                result.extend(split_string_args(rest, env_vars, program_name, locale, sys)?);
                i += 1;
                continue;
            }
        }
        result.push(a.to_vec());
        i += 1;
    }
    Ok(result)
}

fn parse_sig_list(
    arg: Option<&[u8]>,
    dest: &mut Vec<i32>,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    let Some(raw) = arg else {
        for sig in 1..=64 {
            dest.push(sig);
        }
        return Ok(());
    };
    if raw.is_empty() {
        return Ok(());
    }
    for part in raw.split(|&b| b == b',') {
        if part.is_empty() {
            continue;
        }
        let Some(sig) = operand2sig(part) else {
            let mut msg = quote_locale(part, locale);
            msg.extend_from_slice(b": invalid signal");
            let mut err = format_error(program_name, None, &msg);
            append_try_help(&mut err, program_name);
            emit_stderr(sys, &err);
            return Err(ENV_CANCELED);
        };
        if sig == 0 {
            let mut msg = quote_locale(part, locale);
            msg.extend_from_slice(b": invalid signal");
            let mut err = format_error(program_name, None, &msg);
            append_try_help(&mut err, program_name);
            emit_stderr(sys, &err);
            return Err(ENV_CANCELED);
        }
        dest.push(sig);
    }
    Ok(())
}

fn set_env_var(env: &mut Vec<(Vec<u8>, Vec<u8>)>, key: &[u8], val: &[u8]) {
    if let Some((_, v)) = env.iter_mut().find(|(k, _)| k.as_slice() == key) {
        v.clear();
        v.extend_from_slice(val);
    } else {
        env.push((key.to_vec(), val.to_vec()));
    }
}

fn unset_env_var(env: &mut Vec<(Vec<u8>, Vec<u8>)>, key: &[u8]) {
    env.retain(|(k, _)| k.as_slice() != key);
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let initial_env = sys.env_vars();

    let expanded_vecs = match expand_split_args(args, &initial_env, program_name, locale, sys) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let expanded_slices: Vec<&[u8]> = expanded_vecs.iter().map(Vec::as_slice).collect();

    let parsed = match parse_getopt_long(
        program_name,
        &expanded_slices,
        &SPECS,
        GetoptMode::StopAtFirstNonOpt,
        true,
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            let mut stderr = err.stderr;
            let _ = &mut stderr;
            emit_stderr(sys, &stderr);
            return ENV_CANCELED;
        }
    };

    let mut env = initial_env;
    let mut env0_from: Option<&[u8]> = None;
    let mut nul_term = false;
    let mut chdir_target: Option<&[u8]> = None;
    let mut argv0_override: Option<&[u8]> = None;
    let mut default_sigs = Vec::new();
    let mut ignore_sigs = Vec::new();
    let mut block_sigs = Vec::new();

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, ENV_CANCELED) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version(
                    "env",
                    &["Richard Mlynarik", "David MacKenzie", "Assaf Gordon"],
                );
                return match write_stdout_checked(sys, program_name, &text, ENV_CANCELED) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'a' as i32 => argv0_override = arg,
                x if x == b'i' as i32 => env.clear(),
                ENV0_FROM_VAL => env0_from = arg,
                x if x == b'0' as i32 => nul_term = true,
                x if x == b'u' as i32 => {
                    let u = arg.unwrap_or_default();
                    if u.is_empty() || u.contains(&b'=') {
                        let mut msg = Vec::from(&b"cannot unset "[..]);
                        msg.extend_from_slice(&quote_locale(u, locale));
                        msg.extend_from_slice(b": Invalid argument");
                        let mut err = format_error(program_name, None, &msg);
                        append_try_help(&mut err, program_name);
                        emit_stderr(sys, &err);
                        return ENV_CANCELED;
                    }
                    unset_env_var(&mut env, u);
                }
                x if x == b'C' as i32 => chdir_target = arg,
                DEFAULT_SIGNAL_VAL => {
                    if let Err(c) = parse_sig_list(arg, &mut default_sigs, program_name, locale, sys) {
                        return c;
                    }
                }
                IGNORE_SIGNAL_VAL => {
                    if let Err(c) = parse_sig_list(arg, &mut ignore_sigs, program_name, locale, sys) {
                        return c;
                    }
                }
                BLOCK_SIGNAL_VAL => {
                    if let Err(c) = parse_sig_list(arg, &mut block_sigs, program_name, locale, sys) {
                        return c;
                    }
                }
                LIST_SIGNAL_VAL | _ => {}
            },
        }
    }

    if let Some(f0) = env0_from {
        env.clear();
        let data = match sys.read_file(f0) {
            Ok(d) => d,
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_shell_escape_colon(f0, locale)),
                );
                return ENV_CANCELED;
            }
        };
        for rec in data.split(|&b| b == 0) {
            if rec.is_empty() {
                continue;
            }
            if let Some(eq) = rec.iter().position(|&b| b == b'=') {
                set_env_var(&mut env, &rec[..eq], &rec[eq + 1..]);
            }
        }
    }

    let mut op_idx = 0usize;
    if parsed.operands.get(op_idx) == Some(&b"-".as_slice()) {
        env.clear();
        op_idx += 1;
    }

    while op_idx < parsed.operands.len() {
        let op = parsed.operands[op_idx];
        if let Some(eq) = op.iter().position(|&b| b == b'=') {
            set_env_var(&mut env, &op[..eq], &op[eq + 1..]);
            op_idx += 1;
        } else {
            break;
        }
    }

    if op_idx >= parsed.operands.len() {
        if chdir_target.is_some() {
            let mut err = format_error(
                program_name,
                None,
                b"must specify command with --chdir (-C)",
            );
            append_try_help(&mut err, program_name);
            emit_stderr(sys, &err);
            return ENV_CANCELED;
        }
        let style = resolve_quoting_style(program_name, locale, sys, nul_term, true);
        let mut out = Vec::new();
        let term = if nul_term { 0u8 } else { b'\n' };
        for (k, v) in &env {
            out.extend_from_slice(k);
            out.push(b'=');
            if let Some(st) = style {
                out.extend_from_slice(&quote_with_style(v, st, locale));
            } else {
                out.extend_from_slice(v);
            }
            out.push(term);
        }
        if !out.is_empty() {
            if let Err(code) = write_stdout_checked(sys, program_name, &out, ENV_CANCELED) {
                return code;
            }
        }
        return 0;
    }

    if nul_term {
        let mut err = format_error(program_name, None, b"cannot specify --null (-0) with command");
        append_try_help(&mut err, program_name);
        emit_stderr(sys, &err);
        return ENV_CANCELED;
    }

    if let Some(dir) = chdir_target {
        if let Err(errno) = sys.chdir(dir) {
            let mut msg = Vec::from(&b"cannot change directory to "[..]);
            msg.extend_from_slice(&quote_locale(dir, locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            return ENV_CANCELED;
        }
    }

    let cmd = parsed.operands[op_idx];
    let mut exec_argv: Vec<&[u8]> = Vec::with_capacity(parsed.operands.len() - op_idx);
    exec_argv.push(argv0_override.unwrap_or(cmd));
    for &arg in &parsed.operands[op_idx + 1..] {
        exec_argv.push(arg);
    }
    let env_refs: Vec<(&[u8], &[u8])> = env
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_slice()))
        .collect();
    if sys.take_stderr_error() {
        return ENV_CANCELED;
    }
    let errno = sys.execvp_env_full(
        cmd,
        &exec_argv,
        &env_refs,
        &default_sigs,
        &ignore_sigs,
        &block_sigs,
    );
    emit_stderr(
        sys,
        &format_error(program_name, Some(errno), &quote_shell_escape_colon(cmd, locale)),
    );
    if errno == 2 { 127 } else { 126 }
}
