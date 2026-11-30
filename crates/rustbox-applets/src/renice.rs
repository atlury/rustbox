// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::passwd::lookup_passwd_by_name;
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx,
};
use rustbox_sys::Sys;

use crate::common::{emit_stderr, is_posixly_correct, write_stdout_checked};

const PRIO_PROCESS: i32 = 0;
const PRIO_PGRP: i32 = 1;
const PRIO_USER: i32 = 2;

fn idtype_name(which: i32) -> &'static str {
    match which {
        PRIO_PGRP => "process group ID",
        PRIO_USER => "user ID",
        _ => "process ID",
    }
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(b" [-n|--priority|--relative] <priority> [-p|--pid] <pid>...\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(b" [-n|--priority|--relative] <priority>  -g|--pgrp <pgid>...\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [-n|--priority|--relative] <priority>  -u|--user <user>...\n\nAlter the priority of running processes.\n\nOptions:\n -n <num>               specify the 'absolute' nice value,\n                          but 'relative' when POSIXLY_CORRECT is set\n --priority <num>       specify the 'absolute' nice value\n --relative <num>       specify the 'relative' nice value\n -p, --pid              interpret arguments as process ID (default)\n -g, --pgrp             interpret arguments as process group ID\n -u, --user             interpret arguments as username or user ID\n\n -h, --help             display this help\n -V, --version          display version\n\nFor more details see renice(1).\n",
    );
    out
}

fn parse_c_strtol_10(s: &[u8]) -> Option<i32> {
    let mut t = s;
    while let Some(&b) = t.first() {
        if b.is_ascii_whitespace() {
            t = &t[1..];
        } else {
            break;
        }
    }
    if t.is_empty() {
        return None;
    }
    let (neg, digits) = if let Some(r) = t.strip_prefix(b"-") {
        (true, r)
    } else if let Some(r) = t.strip_prefix(b"+") {
        (false, r)
    } else {
        (false, t)
    };
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut acc = 0i64;
    for &b in digits {
        acc = acc.saturating_mul(10).saturating_add((b - b'0') as i64);
    }
    let v = if neg { -acc } else { acc };
    Some(v as i32)
}

fn donice(
    program_name: &[u8],
    which: i32,
    who: u32,
    prio: i32,
    relative: bool,
    sys: &mut dyn Sys,
) -> i32 {
    let oldprio = match sys.getpriority_who(which, who) {
        Ok(p) => p,
        Err(errno) => {
            let msg = format!("failed to get priority for {who} ({})", idtype_name(which));
            emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
            return 1;
        }
    };
    let target = if relative { oldprio + prio } else { prio };
    if let Err(errno) = sys.setpriority_who(which, who, target) {
        let msg = format!("failed to set priority for {who} ({})", idtype_name(which));
        emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
        return 1;
    }
    let newprio = match sys.getpriority_who(which, who) {
        Ok(p) => p,
        Err(errno) => {
            let msg = format!("failed to get priority for {who} ({})", idtype_name(which));
            emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
            return 1;
        }
    };
    let line = format!(
        "{who} ({}) old priority {oldprio}, new priority {newprio}\n",
        idtype_name(which)
    );
    let _ = write_stdout_checked(sys, program_name, line.as_bytes(), 1);
    0
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut idx = 0usize;
    if args.len() == 1 {
        if args[0] == b"-h" || args[0] == b"--help" {
            let text = help_text(program_name);
            return match write_stdout_checked(sys, program_name, &text, 1) {
                Ok(()) => 0,
                Err(code) => code,
            };
        }
        if args[0] == b"-v" || args[0] == b"-V" || args[0] == b"--version" {
            let text = format_ul_version(program_name);
            return match write_stdout_checked(sys, program_name, &text, 1) {
                Ok(()) => 0,
                Err(code) => code,
            };
        }
    }

    let mut relative = false;
    if idx < args.len() {
        if args[idx] == b"-n" {
            relative = is_posixly_correct(sys);
            idx += 1;
        } else if args[idx] == b"--relative" {
            relative = true;
            idx += 1;
        } else if args[idx] == b"--priority" {
            relative = false;
            idx += 1;
        }
    }

    if args.len().saturating_sub(idx) < 2 {
        emit_stderr(sys, &format_ul_warnx(program_name, b"not enough arguments"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let prio_arg = args[idx];
    let Some(prio) = parse_c_strtol_10(prio_arg) else {
        let mut msg = Vec::from(&b"invalid priority '"[..]);
        msg.extend_from_slice(prio_arg);
        msg.push(b'\'');
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    };
    idx += 1;

    let mut which = PRIO_PROCESS;
    let mut errs = 0i32;
    let passwd_cache = sys.read_file(b"/etc/passwd").unwrap_or_default();

    while idx < args.len() {
        let tok = args[idx];
        idx += 1;
        if tok == b"-g" || tok == b"--pgrp" {
            which = PRIO_PGRP;
            continue;
        }
        if tok == b"-u" || tok == b"--user" {
            which = PRIO_USER;
            continue;
        }
        if tok == b"-p" || tok == b"--pid" {
            which = PRIO_PROCESS;
            continue;
        }

        let who: u32 = if which == PRIO_USER {
            if let Some(pw) = lookup_passwd_by_name(&passwd_cache, tok) {
                pw.uid
            } else if let Some(v) = parse_c_strtol_10(tok).filter(|&v| v >= 0) {
                v as u32
            } else {
                let mut msg = Vec::from(&b"unknown user "[..]);
                msg.extend_from_slice(tok);
                emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                errs = 1;
                continue;
            }
        } else if let Some(v) = parse_c_strtol_10(tok).filter(|&v| v >= 0) {
            v as u32
        } else {
            let mut msg = format!("bad {} value: ", idtype_name(which)).into_bytes();
            msg.extend_from_slice(tok);
            emit_stderr(sys, &format_ul_warnx(program_name, &msg));
            errs = 1;
            continue;
        };

        errs |= donice(program_name, which, who, prio, relative, sys);
    }

    if errs != 0 { 1 } else { 0 }
}
