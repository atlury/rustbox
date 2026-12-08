// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    append_try_help, format_error, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::{QuotingStyle, quote_locale, quote_with_style};
use rustbox_core::signal::{operand2sig, sig2str};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, resolve_quoting_style, write_stdout_checked};

const ENV_CANCELED: i32 = 125;

const ENV0_FROM_VAL: i32 = 256;
const BLOCK_SIGNAL_VAL: i32 = 257;
const DEFAULT_SIGNAL_VAL: i32 = 258;
const IGNORE_SIGNAL_VAL: i32 = 259;
const LIST_SIGNAL_VAL: i32 = 260;

const SPECS: [OptSpec<'static>; 18] = [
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
    OptSpec { long: "", short: Some(b' '), arg_kind: OptArgKind::None, val: b' ' as i32 },
    OptSpec { long: "", short: Some(b'\t'), arg_kind: OptArgKind::None, val: b'\t' as i32 },
    OptSpec { long: "", short: Some(b'\n'), arg_kind: OptArgKind::None, val: b'\n' as i32 },
    OptSpec { long: "", short: Some(0x0b), arg_kind: OptArgKind::None, val: 0x0bi32 },
    OptSpec { long: "", short: Some(0x0c), arg_kind: OptArgKind::None, val: 0x0ci32 },
    OptSpec { long: "", short: Some(b'\r'), arg_kind: OptArgKind::None, val: b'\r' as i32 },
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

fn vmsg(debug: bool, sys: &mut dyn Sys, bytes: &[u8]) {
    if debug {
        emit_stderr(sys, bytes);
    }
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
    let mut seen_debug = false;
    while i < args.len() {
        let a = args[i];
        if !stop_opts {
            if a == b"--" || a == b"-" || !a.starts_with(b"-") {
                stop_opts = true;
                result.push(a.to_vec());
                i += 1;
                continue;
            }
            if a == b"-v" || a == b"--debug" {
                seen_debug = true;
            }
            if let Some(rest) = a.strip_prefix(b"--split-string=") {
                let parts = split_string_args(rest, env_vars, program_name, locale, sys)?;
                if seen_debug && !parts.is_empty() {
                    let mut msg = Vec::from(&b"split -S:  "[..]);
                    msg.extend_from_slice(&quote_locale(rest, locale));
                    msg.push(b'\n');
                    msg.extend_from_slice(b" into:     ");
                    msg.extend_from_slice(&quote_locale(&parts[0], locale));
                    msg.push(b'\n');
                    for p in &parts[1..] {
                        msg.extend_from_slice(b"     &     ");
                        msg.extend_from_slice(&quote_locale(p, locale));
                        msg.push(b'\n');
                    }
                    emit_stderr(sys, &msg);
                }
                result.extend(parts);
                i += 1;
                continue;
            }
            if a == b"--split-string" || a == b"-S" {
                let Some(&val) = args.get(i + 1) else {
                    result.push(a.to_vec());
                    i += 1;
                    continue;
                };
                let parts = split_string_args(val, env_vars, program_name, locale, sys)?;
                if seen_debug && !parts.is_empty() {
                    let mut msg = Vec::from(&b"split -S:  "[..]);
                    msg.extend_from_slice(&quote_locale(val, locale));
                    msg.push(b'\n');
                    msg.extend_from_slice(b" into:     ");
                    msg.extend_from_slice(&quote_locale(&parts[0], locale));
                    msg.push(b'\n');
                    for p in &parts[1..] {
                        msg.extend_from_slice(b"     &     ");
                        msg.extend_from_slice(&quote_locale(p, locale));
                        msg.push(b'\n');
                    }
                    emit_stderr(sys, &msg);
                }
                result.extend(parts);
                i += 2;
                continue;
            }
            if let Some(rest) = a.strip_prefix(b"-S") {
                let parts = split_string_args(rest, env_vars, program_name, locale, sys)?;
                if seen_debug && !parts.is_empty() {
                    let mut msg = Vec::from(&b"split -S:  "[..]);
                    msg.extend_from_slice(&quote_locale(rest, locale));
                    msg.push(b'\n');
                    msg.extend_from_slice(b" into:     ");
                    msg.extend_from_slice(&quote_locale(&parts[0], locale));
                    msg.push(b'\n');
                    for p in &parts[1..] {
                        msg.extend_from_slice(b"     &     ");
                        msg.extend_from_slice(&quote_locale(p, locale));
                        msg.push(b'\n');
                    }
                    emit_stderr(sys, &msg);
                }
                result.extend(parts);
                i += 1;
                continue;
            }
        }
        result.push(a.to_vec());
        i += 1;
    }
    Ok(result)
}

fn parse_sig_csv(
    raw: &[u8],
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<Vec<i32>, i32> {
    let mut out = Vec::new();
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
        out.push(sig);
    }
    Ok(out)
}

fn entry_has_name(entry: &[u8], name: &[u8]) -> bool {
    let Some(eq) = entry.iter().position(|&b| b == b'=') else {
        return false;
    };
    &entry[..eq] == name
}

fn set_raw_assignment(env: &mut Vec<Vec<u8>>, assignment: &[u8], eq: usize) {
    let name = &assignment[..eq];
    for slot in env.iter_mut() {
        if entry_has_name(slot, name) {
            *slot = assignment.to_vec();
            return;
        }
    }
    env.push(assignment.to_vec());
}

fn read_env0_records(
    file: &[u8],
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<Vec<Vec<u8>>, i32> {
    let data = if file == b"-" {
        let mut all = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match sys.read_fd(0, &mut buf) {
                Ok(0) => break,
                Ok(n) => all.extend_from_slice(&buf[..n]),
                Err(4) => continue,
                Err(errno) => {
                    let mut msg = Vec::from(&b"cannot read "[..]);
                    msg.extend_from_slice(&quote_locale(file, locale));
                    emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                    return Err(ENV_CANCELED);
                }
            }
        }
        all
    } else {
        match sys.read_file(file) {
            Ok(d) => d,
            Err(errno) => {
                let mut msg = Vec::from(&b"cannot read "[..]);
                msg.extend_from_slice(&quote_locale(file, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                return Err(ENV_CANCELED);
            }
        }
    };
    if !data.is_empty() && data[data.len() - 1] != 0 {
        let mut msg = quote_locale(file, locale);
        msg.extend_from_slice(b": file must end with a NUL byte");
        emit_stderr(sys, &format_error(program_name, None, &msg));
        return Err(ENV_CANCELED);
    }
    if data.is_empty() {
        return Ok(Vec::new());
    }
    Ok(data[..data.len() - 1]
        .split(|&b| b == 0)
        .map(|s| s.to_vec())
        .collect())
}

fn print_env_entry(out: &mut Vec<u8>, entry: &[u8], style: Option<QuotingStyle>, term: u8, locale: LocaleKind) {
    if let Some(st) = style {
        if let Some(eq) = entry.iter().position(|&b| b == b'=') {
            out.extend_from_slice(&quote_with_style(&entry[..eq], st, locale));
            out.push(b'=');
            let val = &entry[eq + 1..];
            if !val.is_empty() {
                out.extend_from_slice(&quote_with_style(val, st, locale));
            }
        } else {
            out.extend_from_slice(&quote_with_style(entry, st, locale));
        }
    } else {
        out.extend_from_slice(entry);
    }
    out.push(term);
}

fn is_c_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let initial_env_pairs = sys.env_vars();

    let expanded_vecs = match expand_split_args(args, &initial_env_pairs, program_name, locale, sys) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let expanded_slices: Vec<&[u8]> = expanded_vecs.iter().map(Vec::as_slice).collect();

    {
        let mut idx = 0usize;
        while idx < expanded_slices.len() {
            let a = expanded_slices[idx];
            if a == b"--" || a == b"-" || !a.starts_with(b"-") {
                break;
            }
            if a.starts_with(b"--") {
                let takes_next = !a.contains(&b'=')
                    && (b"--argv0".starts_with(a)
                        || b"--env0-from".starts_with(a)
                        || b"--unset".starts_with(a)
                        || b"--chdir".starts_with(a)
                        || b"--split-string".starts_with(a));
                idx += if takes_next && idx + 1 < expanded_slices.len() { 2 } else { 1 };
                continue;
            }
            let mut k = 1usize;
            let mut took_arg = false;
            while k < a.len() {
                let ch = a[k];
                if matches!(ch, b'a' | b'u' | b'C' | b'S') {
                    took_arg = k + 1 == a.len();
                    break;
                }
                if is_c_space(ch) {
                    let mut m1 = Vec::from(&b"invalid option -- "[..]);
                    m1.extend_from_slice(&quote_locale(&[ch], locale));
                    let mut err = format_error(program_name, None, &m1);
                    err.extend_from_slice(&format_error(
                        program_name,
                        None,
                        b"use -[v]S to pass options in shebang lines",
                    ));
                    append_try_help(&mut err, program_name);
                    emit_stderr(sys, &err);
                    return ENV_CANCELED;
                }
                if !matches!(ch, b'i' | b'v' | b'0') {
                    break;
                }
                k += 1;
            }
            idx += if took_arg && idx + 1 < expanded_slices.len() { 2 } else { 1 };
        }
    }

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
            emit_stderr(sys, &err.stderr);
            return ENV_CANCELED;
        }
    };

    let mut ignore_env = false;
    let mut env0_from: Option<&[u8]> = None;
    let mut unsets: Vec<&[u8]> = Vec::new();
    let mut nul_term = false;
    let mut chdir_target: Option<&[u8]> = None;
    let mut argv0_override: Option<&[u8]> = None;
    let mut dev_debug = false;
    let mut list_signal_handling = false;
    let mut sig_actions = [0u8; 65];
    let mut block_mask = 0u64;
    let mut unblock_mask = 0u64;
    let mut sig_mask_changed = false;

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
                x if x == b'i' as i32 => ignore_env = true,
                ENV0_FROM_VAL => env0_from = arg,
                x if x == b'0' as i32 => nul_term = true,
                x if x == b'u' as i32 => unsets.push(arg.unwrap_or_default()),
                x if x == b'C' as i32 => chdir_target = arg,
                x if x == b'v' as i32 => dev_debug = true,
                DEFAULT_SIGNAL_VAL => {
                    if let Some(raw) = arg {
                        let sigs = match parse_sig_csv(raw, program_name, locale, sys) {
                            Ok(s) => s,
                            Err(c) => return c,
                        };
                        if !sig_mask_changed {
                            block_mask = 0;
                            unblock_mask = 0;
                        }
                        sig_mask_changed = true;
                        for sig in sigs {
                            if (1..=64).contains(&sig) {
                                sig_actions[sig as usize] = 1;
                                let bit = 1u64 << ((sig - 1) as u32);
                                unblock_mask |= bit;
                                block_mask &= !bit;
                            }
                        }
                    } else {
                        for slot in sig_actions[1..=64].iter_mut() {
                            *slot = 3;
                        }
                        block_mask = 0;
                        unblock_mask = u64::MAX;
                        sig_mask_changed = true;
                    }
                }
                IGNORE_SIGNAL_VAL => {
                    if let Some(raw) = arg {
                        let sigs = match parse_sig_csv(raw, program_name, locale, sys) {
                            Ok(s) => s,
                            Err(c) => return c,
                        };
                        for sig in sigs {
                            if (1..=64).contains(&sig) {
                                sig_actions[sig as usize] = 2;
                            }
                        }
                    } else {
                        for slot in sig_actions[1..=64].iter_mut() {
                            *slot = 4;
                        }
                    }
                }
                BLOCK_SIGNAL_VAL => {
                    if let Some(raw) = arg {
                        let sigs = match parse_sig_csv(raw, program_name, locale, sys) {
                            Ok(s) => s,
                            Err(c) => return c,
                        };
                        if !sig_mask_changed {
                            block_mask = 0;
                            unblock_mask = 0;
                        }
                        sig_mask_changed = true;
                        for sig in sigs {
                            if (1..=64).contains(&sig) {
                                let bit = 1u64 << ((sig - 1) as u32);
                                block_mask |= bit;
                                unblock_mask &= !bit;
                            }
                        }
                    } else {
                        block_mask = u64::MAX;
                        unblock_mask = 0;
                        sig_mask_changed = true;
                    }
                }
                LIST_SIGNAL_VAL => list_signal_handling = true,
                x if (0..=255).contains(&x) && is_c_space(x as u8) => {
                    let ch = x as u8;
                    let mut m1 = Vec::from(&b"invalid option -- "[..]);
                    m1.extend_from_slice(&quote_locale(&[ch], locale));
                    let mut err = format_error(program_name, None, &m1);
                    err.extend_from_slice(&format_error(
                        program_name,
                        None,
                        b"use -[v]S to pass options in shebang lines",
                    ));
                    append_try_help(&mut err, program_name);
                    emit_stderr(sys, &err);
                    return ENV_CANCELED;
                }
                _ => {}
            },
        }
    }

    let mut op_idx = 0usize;
    if parsed.operands.get(op_idx) == Some(&b"-".as_slice()) {
        ignore_env = true;
        op_idx += 1;
    }

    let quoting_style = resolve_quoting_style(program_name, locale, sys, nul_term, true);
    let mut env_entries: Vec<Vec<u8>> = sys.env_raw_entries();

    if ignore_env {
        vmsg(dev_debug, sys, b"clearing environment\n");
        if let Some(f0) = env0_from {
            let records = match read_env0_records(f0, program_name, locale, sys) {
                Ok(r) => r,
                Err(c) => return c,
            };
            env_entries.clear();
            for rec in records {
                if dev_debug {
                    let prefix: &[u8] = if rec.contains(&b'=') {
                        b"setting:   "
                    } else {
                        b"adding:    "
                    };
                    let mut m = Vec::from(prefix);
                    m.extend_from_slice(&quote_locale(&rec, locale));
                    m.push(b'\n');
                    emit_stderr(sys, &m);
                }
                env_entries.push(rec);
            }
        } else {
            env_entries.clear();
        }
    } else if let Some(f0) = env0_from {
        let records = match read_env0_records(f0, program_name, locale, sys) {
            Ok(r) => r,
            Err(c) => return c,
        };
        if !records.is_empty() {
            let inherited_end = env_entries.len();
            let mut slot_names: Vec<(Vec<u8>, usize)> = Vec::new();
            for (i, entry) in env_entries[..inherited_end].iter().enumerate() {
                if let Some(eq) = entry.iter().position(|&b| b == b'=') {
                    let name = &entry[..eq];
                    if !slot_names.iter().any(|(n, _)| n.as_slice() == name) {
                        slot_names.push((name.to_vec(), i));
                    }
                }
            }
            for rec in records {
                if let Some(eq) = rec.iter().position(|&b| b == b'=') {
                    if dev_debug {
                        let mut m = Vec::from(&b"setting:   "[..]);
                        m.extend_from_slice(&quote_locale(&rec, locale));
                        m.push(b'\n');
                        emit_stderr(sys, &m);
                    }
                    let name = &rec[..eq];
                    if let Some((_, idx)) = slot_names.iter().find(|(n, _)| n.as_slice() == name) {
                        env_entries[*idx] = rec;
                    } else {
                        let new_idx = env_entries.len();
                        slot_names.push((name.to_vec(), new_idx));
                        env_entries.push(rec);
                    }
                } else {
                    if dev_debug {
                        let mut m = Vec::from(&b"adding:    "[..]);
                        m.extend_from_slice(&quote_locale(&rec, locale));
                        m.push(b'\n');
                        emit_stderr(sys, &m);
                    }
                    env_entries.push(rec);
                }
            }
        }
    }

    if !ignore_env || env0_from.is_some() {
        for u in unsets {
            if dev_debug {
                let mut m = Vec::from(&b"unsetting: "[..]);
                m.extend_from_slice(&quote_locale(u, locale));
                m.push(b'\n');
                emit_stderr(sys, &m);
            }
            if u.is_empty() || u.contains(&b'=') {
                let mut msg = Vec::from(&b"cannot unset "[..]);
                msg.extend_from_slice(&quote_locale(u, locale));
                msg.extend_from_slice(b": Invalid argument");
                let mut err = format_error(program_name, None, &msg);
                append_try_help(&mut err, program_name);
                emit_stderr(sys, &err);
                return ENV_CANCELED;
            }
            env_entries.retain(|entry| !entry_has_name(entry, u));
        }
    }

    while op_idx < parsed.operands.len() {
        let op = parsed.operands[op_idx];
        if let Some(eq) = op.iter().position(|&b| b == b'=') {
            if dev_debug {
                let mut m = Vec::from(&b"setting:   "[..]);
                m.extend_from_slice(&quote_locale(op, locale));
                m.push(b'\n');
                emit_stderr(sys, &m);
            }
            set_raw_assignment(&mut env_entries, op, eq);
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
        if argv0_override.is_some() {
            let mut err = format_error(
                program_name,
                None,
                b"must specify command with --argv0 (-a)",
            );
            append_try_help(&mut err, program_name);
            emit_stderr(sys, &err);
            return ENV_CANCELED;
        }
        let mut out = Vec::new();
        let term = if nul_term { 0u8 } else { b'\n' };
        for entry in &env_entries {
            print_env_entry(&mut out, entry, quoting_style, term, locale);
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

    let mut actions = Vec::new();
    for sig in 1i32..=64 {
        let m = sig_actions[sig as usize];
        if m != 0 {
            actions.push((sig, m));
        }
    }
    let mut block_sigs = Vec::new();
    let mut unblock_sigs = Vec::new();
    if sig_mask_changed {
        for sig in 1i32..=64 {
            let bit = 1u64 << ((sig - 1) as u32);
            if (block_mask & bit) != 0 {
                block_sigs.push(sig);
            } else if (unblock_mask & bit) != 0 {
                unblock_sigs.push(sig);
            }
        }
    }

    match sys.env_apply_signals(&actions, &block_sigs, &unblock_sigs) {
        Ok(sig_status) => {
            if list_signal_handling {
                for (sig, blocked, ignored) in sig_status {
                    if !blocked && !ignored {
                        continue;
                    }
                    let name = sig2str(sig).unwrap_or_else(|| format!("SIG{sig}").into_bytes());
                    let name_s = core::str::from_utf8(&name).unwrap_or("SIG?");
                    let act = match (blocked, ignored) {
                        (true, true) => "BLOCK,IGNORE",
                        (true, false) => "BLOCK",
                        (false, true) => "IGNORE",
                        (false, false) => "",
                    };
                    let line = format!("{name_s:<10} ({sig:>2}): {act}\n");
                    emit_stderr(sys, line.as_bytes());
                }
            }
        }
        Err((errno, sig, is_mask)) => {
            let msg = if is_mask {
                format!("failed to set signal process mask")
            } else {
                format!("failed to set signal action for signal {sig}")
            };
            emit_stderr(sys, &format_error(program_name, Some(errno), msg.as_bytes()));
            return ENV_CANCELED;
        }
    }

    if let Some(dir) = chdir_target {
        if dev_debug {
            let mut m = Vec::from(&b"change dir: "[..]);
            m.extend_from_slice(&quote_locale(dir, locale));
            m.push(b'\n');
            emit_stderr(sys, &m);
        }
        if let Err(errno) = sys.chdir(dir) {
            let mut msg = Vec::from(&b"cannot change directory to "[..]);
            msg.extend_from_slice(&quote_locale(dir, locale));
            emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
            return ENV_CANCELED;
        }
    }

    let cmd = parsed.operands[op_idx];
    let mut exec_argv: Vec<&[u8]> = Vec::with_capacity(parsed.operands.len() - op_idx);
    if let Some(a0) = argv0_override {
        if dev_debug {
            let mut m = Vec::from(&b"argv0:     "[..]);
            m.extend_from_slice(&quote_locale(a0, locale));
            m.push(b'\n');
            emit_stderr(sys, &m);
        }
        exec_argv.push(a0);
    } else {
        exec_argv.push(cmd);
    }
    for &arg in &parsed.operands[op_idx + 1..] {
        exec_argv.push(arg);
    }
    if dev_debug {
        let mut m = Vec::from(&b"executing: "[..]);
        m.extend_from_slice(&quote_locale(cmd, locale));
        m.push(b'\n');
        emit_stderr(sys, &m);
        for (idx, &a) in exec_argv.iter().enumerate() {
            let mut am = Vec::from(format!("   arg[{idx}]= ").as_bytes());
            am.extend_from_slice(&quote_locale(a, locale));
            am.push(b'\n');
            emit_stderr(sys, &am);
        }
    }
    // Cooperative recursion loop-guard monotonic floor (N83): when already executing inside
    // a nested Rustbox depth chain (`RUSTBOX_EXEC_DEPTH` present in parent env), preserve the
    // incremented floor across `env -u`/`env -i` before execing a child command.
    if let Some(parent_depth) = sys.env_var(crate::security_gate::EXEC_DEPTH_ENV) {
        let min_next = crate::security_gate::next_exec_depth_bytes(Some(&parent_depth));
        let mut entry = Vec::with_capacity(crate::security_gate::EXEC_DEPTH_ENV.len() + 1 + min_next.len());
        entry.extend_from_slice(crate::security_gate::EXEC_DEPTH_ENV);
        entry.push(b'=');
        entry.extend_from_slice(&min_next);
        set_raw_assignment(&mut env_entries, &entry, crate::security_gate::EXEC_DEPTH_ENV.len());
    }
    let env_refs: Vec<&[u8]> = env_entries.iter().map(Vec::as_slice).collect();
    let _ = sys.take_stderr_error();
    let errno = sys.execvp_raw_env(cmd, &exec_argv, &env_refs);
    emit_stderr(
        sys,
        &format_error(program_name, Some(errno), &quote_locale(cmd, locale)),
    );
    if errno == 2 && cmd.iter().any(|&b| is_c_space(b)) {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"use -[v]S to pass options in shebang lines",
            ),
        );
    }
    if errno == 2 { 127 } else { 126 }
}
