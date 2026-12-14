// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{append_try_help, format_error, format_version};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::{QuotingStyle, quote_locale, quote_with_style};
use rustbox_core::signal::{operand2sig, sig2str};
use rustbox_sys::primitives::Sys;

use crate::common::{
    current_locale, emit_stderr, emit_stdout_exit, resolve_quoting_style, write_stdout_checked,
};

const ENV_CANCELED: i32 = 125;

const ENV0_FROM_VAL: i32 = 256;
const BLOCK_SIGNAL_VAL: i32 = 257;
const DEFAULT_SIGNAL_VAL: i32 = 258;
const IGNORE_SIGNAL_VAL: i32 = 259;
const LIST_SIGNAL_VAL: i32 = 260;

const SPECS: [OptSpec<'static>; 18] = [
    OptSpec::req("argv0", b'a'),
    OptSpec::flag("ignore-environment", b'i'),
    OptSpec::long_req("env0-from", ENV0_FROM_VAL),
    OptSpec::flag("null", b'0'),
    OptSpec::req("unset", b'u'),
    OptSpec::req("chdir", b'C'),
    OptSpec::req("split-string", b'S'),
    OptSpec::long_opt("block-signal", BLOCK_SIGNAL_VAL),
    OptSpec::long_opt("default-signal", DEFAULT_SIGNAL_VAL),
    OptSpec::long_opt("ignore-signal", IGNORE_SIGNAL_VAL),
    OptSpec::long_flag("list-signal-handling", LIST_SIGNAL_VAL),
    OptSpec::flag("debug", b'v'),
    OptSpec::short_flag(b' '),
    OptSpec::short_flag(b'\t'),
    OptSpec::short_flag(b'\n'),
    OptSpec::new("", Some(0x0b), OptArgKind::None, 0x0bi32),
    OptSpec::new("", Some(0x0c), OptArgKind::None, 0x0ci32),
    OptSpec::short_flag(b'\r'),
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_bytes!(
        out,
        b"Usage: ",
        program_name,
        concat!(
            " [OPTION]... [-] [NAME=VALUE]... [COMMAND [ARG]...]\n",
            "Set each NAME to VALUE in the environment and run COMMAND.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -a, --argv0=ARG\n         pass ARG as the zeroth argument of COMMAND\n",
            "  -i, --ignore-environment\n         start with an empty environment\n",
            "      --env0-from=FILE\n         read NUL-delimited environment entries from FILE\n",
            "  -0, --null\n         end each output line with NUL, not newline\n",
            "  -u, --unset=NAME\n         remove variable from the environment\n",
            "  -C, --chdir=DIR\n         change working directory to DIR\n",
            "  -S, --split-string=S\n         process and split S into separate arguments;\n",
            "         used to pass multiple arguments on shebang lines\n",
            "      --block-signal[=SIG]\n         block delivery of SIG signal(s) to COMMAND\n",
            "      --default-signal[=SIG]\n         reset handling of SIG signal(s) to the default\n",
            "      --ignore-signal[=SIG]\n         set handling of SIG signal(s) to do nothing\n",
            "      --list-signal-handling\n         list non default signal handling to standard error\n",
            "  -v, --debug\n         print verbose information for each processing step\n",
            "      --help\n         display this help and exit\n",
            "      --version\n         output version information and exit\n\n",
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

fn env_try_help(sys: &mut Sys, prog: &[u8], msg: &[u8]) -> i32 {
    let mut err = format_error(prog, None, msg);
    append_try_help(&mut err, prog);
    emit_stderr(sys, &err);
    ENV_CANCELED
}

fn emit_ws_opt_err(sys: &mut Sys, prog: &[u8], ch: u8, locale: LocaleKind) -> i32 {
    let mut m1 = Vec::from(&b"invalid option -- "[..]);
    m1.extend_from_slice(&quote_locale(&[ch], locale));
    let mut err = format_error(prog, None, &m1);
    err.extend_from_slice(&format_error(prog, None, b"use -[v]S to pass options in shebang lines"));
    append_try_help(&mut err, prog);
    emit_stderr(sys, &err);
    ENV_CANCELED
}

fn is_c_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

fn split_string_args(
    s: &[u8],
    env_vars: &[(Vec<u8>, Vec<u8>)],
    program_name: &[u8],
    sys: &mut Sys,
) -> Result<Vec<Vec<u8>>, i32> {
    let (mut out, mut cur) = (Vec::new(), Vec::new());
    let (mut sq, mut dq, mut sep, mut has_token) = (false, false, true, false);
    let mut i = 0usize;

    macro_rules! ensure_tok {
        () => {
            if sep {
                if has_token {
                    out.push(core::mem::take(&mut cur));
                }
                has_token = true;
                sep = false;
            }
        };
    }

    while i < s.len() {
        match s[i] {
            b'\'' if !dq => {
                sq = !sq;
                ensure_tok!();
                i += 1;
            }
            b'"' if !sq => {
                dq = !dq;
                ensure_tok!();
                i += 1;
            }
            c if is_c_space(c) && !sq && !dq => {
                sep = true;
                while i < s.len() && is_c_space(s[i]) {
                    i += 1;
                }
            }
            b'#' if sep => break,
            b'\\' => {
                if sq && !matches!(s.get(i + 1), Some(b'\\' | b'\'')) {
                    ensure_tok!();
                    cur.push(b'\\');
                    i += 1;
                    continue;
                }
                if i + 1 >= s.len() {
                    emit_stderr(sys, &format_error(program_name, None, b"invalid backslash at end of string in -S"));
                    return Err(ENV_CANCELED);
                }
                i += 1;
                let ch = match s[i] {
                    esc @ (b'"' | b'#' | b'$' | b'\'' | b'\\') => esc,
                    b'_' if !dq => {
                        sep = true;
                        i += 1;
                        continue;
                    }
                    b'_' => b' ',
                    b'c' if dq => {
                        emit_stderr(sys, &format_error(program_name, None, b"'\\c' must not appear in double-quoted -S string"));
                        return Err(ENV_CANCELED);
                    }
                    b'c' => break,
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
                ensure_tok!();
                cur.push(ch);
                i += 1;
            }
            b'$' if !sq => {
                if s.get(i + 1) == Some(&b'{') {
                    let mut j = i + 2;
                    if j < s.len() && (s[j].is_ascii_alphabetic() || s[j] == b'_') {
                        j += 1;
                        while j < s.len() && (s[j].is_ascii_alphanumeric() || s[j] == b'_') {
                            j += 1;
                        }
                        if s.get(j) == Some(&b'}') {
                            let name = &s[i + 2..j];
                            if let Some((_, val)) = env_vars.iter().rfind(|(k, _)| k.as_slice() == name) {
                                ensure_tok!();
                                cur.extend_from_slice(val);
                            }
                            i = j + 1;
                            continue;
                        }
                    }
                }
                emit_stderr(
                    sys,
                    &format_error(program_name, None, &[b"only ${VARNAME} expansion is supported, error at: ", &s[i..]].concat()),
                );
                return Err(ENV_CANCELED);
            }
            other => {
                ensure_tok!();
                cur.push(other);
                i += 1;
            }
        }
    }
    if dq || sq {
        emit_stderr(sys, &format_error(program_name, None, b"no terminating quote in -S string"));
        return Err(ENV_CANCELED);
    }
    if has_token {
        out.push(cur);
    }
    Ok(out)
}

fn expand_split_args(
    args: &[&[u8]],
    env_vars: &[(Vec<u8>, Vec<u8>)],
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut Sys,
) -> Result<Vec<Vec<u8>>, i32> {
    let mut result = Vec::new();
    let mut i = 0usize;
    let (mut stop_opts, mut seen_debug) = (false, false);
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
            let split_target = if let Some(rest) = a.strip_prefix(b"--split-string=") {
                Some((rest, 1usize))
            } else if a == b"--split-string" || a == b"-S" {
                args.get(i + 1).map(|&val| (val, 2usize))
            } else {
                a.strip_prefix(b"-S").map(|rest| (rest, 1usize))
            };
            if let Some((raw, step)) = split_target {
                let parts = split_string_args(raw, env_vars, program_name, sys)?;
                if seen_debug && !parts.is_empty() {
                    let mut msg = Vec::from(&b"split -S:  "[..]);
                    push_bytes!(msg, &quote_locale(raw, locale), b"\n into:     ", &quote_locale(&parts[0], locale), b'\n');
                    for p in &parts[1..] {
                        push_bytes!(msg, b"     &     ", &quote_locale(p, locale), b'\n');
                    }
                    emit_stderr(sys, &msg);
                }
                result.extend(parts);
                i += step;
                continue;
            }
        }
        result.push(a.to_vec());
        i += 1;
    }
    Ok(result)
}

fn parse_sig_csv(raw: &[u8], program_name: &[u8], locale: LocaleKind, sys: &mut Sys) -> Result<Vec<i32>, i32> {
    let mut out = Vec::new();
    for part in raw.split(|&b| b == b',') {
        if part.is_empty() {
            continue;
        }
        let Some(sig) = operand2sig(part).filter(|&s| s != 0) else {
            let mut msg = quote_locale(part, locale);
            msg.extend_from_slice(b": invalid signal");
            return Err(env_try_help(sys, program_name, &msg));
        };
        out.push(sig);
    }
    Ok(out)
}

fn entry_has_name(entry: &[u8], name: &[u8]) -> bool {
    entry.iter().position(|&b| b == b'=').is_some_and(|eq| &entry[..eq] == name)
}

fn set_raw_assignment(env: &mut Vec<Vec<u8>>, assignment: &[u8], eq: usize) {
    let name = &assignment[..eq];
    if let Some(slot) = env.iter_mut().find(|s| entry_has_name(s, name)) {
        *slot = assignment.to_vec();
    } else {
        env.push(assignment.to_vec());
    }
}

fn read_env0_records(file: &[u8], program_name: &[u8], locale: LocaleKind, sys: &mut Sys) -> Result<Vec<Vec<u8>>, i32> {
    let data = sys.env_file(file).map_err(|errno| {
        emit_stderr(sys, &format_error(program_name, Some(errno), &quote_locale(file, locale)));
        ENV_CANCELED
    })?;
    if data.is_empty() {
        return Ok(Vec::new());
    }
    if *data.last().unwrap() != 0 {
        let mut msg = quote_locale(file, locale);
        msg.extend_from_slice(b": file must end with a NUL byte");
        emit_stderr(sys, &format_error(program_name, None, &msg));
        return Err(ENV_CANCELED);
    }
    Ok(data[..data.len() - 1].split(|&b| b == 0).map(|s| s.to_vec()).collect())
}

fn print_env_entry(out: &mut Vec<u8>, entry: &[u8], style: Option<QuotingStyle>, term: u8, locale: LocaleKind) {
    if let Some(st) = style {
        if let Some(eq) = entry.iter().position(|&b| b == b'=') {
            push_bytes!(out, &quote_with_style(&entry[..eq], st, locale), b'=');
            if eq + 1 < entry.len() {
                out.extend_from_slice(&quote_with_style(&entry[eq + 1..], st, locale));
            }
        } else {
            out.extend_from_slice(&quote_with_style(entry, st, locale));
        }
    } else {
        out.extend_from_slice(entry);
    }
    out.push(term);
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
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
                    && [b"--argv0".as_slice(), b"--env0-from", b"--unset", b"--chdir", b"--split-string"]
                        .iter()
                        .any(|opt| opt.starts_with(a));
                idx += if takes_next && idx + 1 < expanded_slices.len() { 2 } else { 1 };
                continue;
            }
            let (mut k, mut took_arg) = (1usize, false);
            while k < a.len() {
                let ch = a[k];
                if matches!(ch, b'a' | b'u' | b'C' | b'S') {
                    took_arg = k + 1 == a.len();
                    break;
                }
                if is_c_space(ch) {
                    return emit_ws_opt_err(sys, program_name, ch, locale);
                }
                if !matches!(ch, b'i' | b'v' | b'0') {
                    break;
                }
                k += 1;
            }
            idx += if took_arg && idx + 1 < expanded_slices.len() { 2 } else { 1 };
        }
    }

    let parsed = match parse_getopt_long(program_name, &expanded_slices, &SPECS, GetoptMode::StopAtFirstNonOpt, true, locale) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return ENV_CANCELED;
        }
    };

    let (mut ignore_env, mut nul_term, mut dev_debug, mut list_signal_handling, mut sig_mask_changed) =
        (false, false, false, false, false);
    let (mut env0_from, mut chdir_target, mut argv0_override) = (None, None, None);
    let mut unsets: Vec<&[u8]> = Vec::new();
    let mut sig_actions = [0u8; 65];
    let (mut block_mask, mut unblock_mask) = (0u64, 0u64);

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => return emit_stdout_exit(sys, program_name, &help_text(program_name), ENV_CANCELED),
            OptEvent::Version => {
                let text = format_version("env", &["Richard Mlynarik", "David MacKenzie", "Assaf Gordon"]);
                return emit_stdout_exit(sys, program_name, &text, ENV_CANCELED);
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'a' as i32 => argv0_override = arg,
                x if x == b'i' as i32 => ignore_env = true,
                ENV0_FROM_VAL => env0_from = arg,
                x if x == b'0' as i32 => nul_term = true,
                x if x == b'u' as i32 => unsets.push(arg.unwrap_or_default()),
                x if x == b'C' as i32 => chdir_target = arg,
                x if x == b'v' as i32 => dev_debug = true,
                DEFAULT_SIGNAL_VAL | IGNORE_SIGNAL_VAL | BLOCK_SIGNAL_VAL => {
                    if let Some(raw) = arg {
                        let sigs = match parse_sig_csv(raw, program_name, locale, sys) {
                            Ok(s) => s,
                            Err(c) => return c,
                        };
                        if val != IGNORE_SIGNAL_VAL {
                            if !sig_mask_changed {
                                (block_mask, unblock_mask) = (0, 0);
                            }
                            sig_mask_changed = true;
                        }
                        for sig in sigs.into_iter().filter(|s| (1..=64).contains(s)) {
                            let bit = 1u64 << ((sig - 1) as u32);
                            if val == DEFAULT_SIGNAL_VAL {
                                sig_actions[sig as usize] = 1;
                                unblock_mask |= bit;
                                block_mask &= !bit;
                            } else if val == IGNORE_SIGNAL_VAL {
                                sig_actions[sig as usize] = 2;
                            } else {
                                block_mask |= bit;
                                unblock_mask &= !bit;
                            }
                        }
                    } else if val == DEFAULT_SIGNAL_VAL {
                        sig_actions[1..=64].fill(3);
                        (block_mask, unblock_mask, sig_mask_changed) = (0, u64::MAX, true);
                    } else if val == IGNORE_SIGNAL_VAL {
                        sig_actions[1..=64].fill(4);
                    } else {
                        (block_mask, unblock_mask, sig_mask_changed) = (u64::MAX, 0, true);
                    }
                }
                LIST_SIGNAL_VAL => list_signal_handling = true,
                x if (0..=255).contains(&x) && is_c_space(x as u8) => {
                    return emit_ws_opt_err(sys, program_name, x as u8, locale);
                }
                _ => {}
            },
        }
    }

    let mut op_idx = usize::from(parsed.operands.first() == Some(&b"-".as_slice()));
    if op_idx == 1 {
        ignore_env = true;
    }

    let dbg_kv = |sys: &mut Sys, prefix: &[u8], val: &[u8]| {
        if dev_debug {
            let mut m = Vec::from(prefix);
            push_bytes!(m, &quote_locale(val, locale), b'\n');
            emit_stderr(sys, &m);
        }
    };

    let quoting_style = resolve_quoting_style(program_name, locale, sys, nul_term, true);
    let mut env_entries: Vec<Vec<u8>> = sys.env_raw_entries();

    if ignore_env {
        if dev_debug {
            emit_stderr(sys, b"clearing environment\n");
        }
        env_entries.clear();
        if let Some(f0) = env0_from {
            let records = match read_env0_records(f0, program_name, locale, sys) {
                Ok(r) => r,
                Err(c) => return c,
            };
            for rec in records {
                dbg_kv(sys, if rec.contains(&b'=') { b"setting:   " } else { b"adding:    " }, &rec);
                env_entries.push(rec);
            }
        }
    } else if let Some(f0) = env0_from {
        let records = match read_env0_records(f0, program_name, locale, sys) {
            Ok(r) => r,
            Err(c) => return c,
        };
        if !records.is_empty() {
            let mut slot_names: Vec<(Vec<u8>, usize)> = Vec::new();
            for (i, entry) in env_entries.iter().enumerate() {
                if let Some(eq) = entry.iter().position(|&b| b == b'=') {
                    let name = &entry[..eq];
                    if !slot_names.iter().any(|(n, _)| n.as_slice() == name) {
                        slot_names.push((name.to_vec(), i));
                    }
                }
            }
            for rec in records {
                if let Some(eq) = rec.iter().position(|&b| b == b'=') {
                    dbg_kv(sys, b"setting:   ", &rec);
                    let name = &rec[..eq];
                    if let Some((_, idx)) = slot_names.iter().find(|(n, _)| n.as_slice() == name) {
                        env_entries[*idx] = rec;
                    } else {
                        slot_names.push((name.to_vec(), env_entries.len()));
                        env_entries.push(rec);
                    }
                } else {
                    dbg_kv(sys, b"adding:    ", &rec);
                    env_entries.push(rec);
                }
            }
        }
    }

    if !ignore_env || env0_from.is_some() {
        for u in unsets {
            dbg_kv(sys, b"unsetting: ", u);
            if u.is_empty() || u.contains(&b'=') {
                let mut msg = Vec::from(&b"cannot unset "[..]);
                push_bytes!(msg, &quote_locale(u, locale), b": Invalid argument");
                return env_try_help(sys, program_name, &msg);
            }
            env_entries.retain(|entry| !entry_has_name(entry, u));
        }
    }

    while let Some(&op) = parsed.operands.get(op_idx) && let Some(eq) = op.iter().position(|&b| b == b'=') {
        dbg_kv(sys, b"setting:   ", op);
        set_raw_assignment(&mut env_entries, op, eq);
        op_idx += 1;
    }

    if op_idx >= parsed.operands.len() {
        if chdir_target.is_some() {
            return env_try_help(sys, program_name, b"must specify command with --chdir (-C)");
        }
        if argv0_override.is_some() {
            return env_try_help(sys, program_name, b"must specify command with --argv0 (-a)");
        }
        let mut out = Vec::new();
        let term = if nul_term { 0u8 } else { b'\n' };
        for entry in &env_entries {
            print_env_entry(&mut out, entry, quoting_style, term, locale);
        }
        if !out.is_empty() && let Err(code) = write_stdout_checked(sys, program_name, &out, ENV_CANCELED) {
            return code;
        }
        return 0;
    }

    if nul_term {
        return env_try_help(sys, program_name, b"cannot specify --null (-0) with command");
    }

    let actions: Vec<(i32, u8)> = (1i32..=64).filter_map(|s| (sig_actions[s as usize] != 0).then_some((s, sig_actions[s as usize]))).collect();
    let (mut block_sigs, mut unblock_sigs) = (Vec::new(), Vec::new());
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

    let sig_res = if list_signal_handling {
        sys.env_apply_signals(&actions, &block_sigs, &unblock_sigs).map(Some)
    } else {
        sys.env_change_signals(&actions, &block_sigs, &unblock_sigs).map(|()| None)
    };
    match sig_res {
        Ok(Some(sig_status)) => {
            for (sig, blocked, ignored) in sig_status {
                if !blocked && !ignored {
                    continue;
                }
                let name = sig2str(sig).unwrap_or_else(|| format!("SIG{sig}").into_bytes());
                let act = match (blocked, ignored) {
                    (true, true) => "BLOCK,IGNORE",
                    (true, false) => "BLOCK",
                    _ => "IGNORE",
                };
                emit_stderr(sys, format!("{:<10} ({sig:>2}): {act}\n", core::str::from_utf8(&name).unwrap_or("SIG?")).as_bytes());
            }
        }
        Ok(None) => {}
        Err((errno, sig, is_mask)) => {
            let msg = if is_mask {
                alloc::string::String::from("failed to set signal process mask")
            } else {
                format!("failed to set signal action for signal {sig}")
            };
            emit_stderr(sys, &format_error(program_name, Some(errno), msg.as_bytes()));
            return ENV_CANCELED;
        }
    }

    if let Some(dir) = chdir_target {
        dbg_kv(sys, b"change dir: ", dir);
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
        dbg_kv(sys, b"argv0:     ", a0);
        exec_argv.push(a0);
    } else {
        exec_argv.push(cmd);
    }
    exec_argv.extend_from_slice(&parsed.operands[op_idx + 1..]);
    if dev_debug {
        dbg_kv(sys, b"executing: ", cmd);
        for (idx, &a) in exec_argv.iter().enumerate() {
            dbg_kv(sys, format!("   arg[{idx}]= ").as_bytes(), a);
        }
    }
    let env_refs: Vec<&[u8]> = env_entries.iter().map(Vec::as_slice).collect();
    let errno = sys.execvp_raw_env(cmd, &exec_argv, &env_refs);
    emit_stderr(sys, &format_error(program_name, Some(errno), &quote_locale(cmd, locale)));
    if errno == 2 && cmd.iter().any(|&b| is_c_space(b)) {
        emit_stderr(sys, &format_error(program_name, None, b"use -[v]S to pass options in shebang lines"));
    }
    if errno == 2 { 127 } else { 126 }
}
