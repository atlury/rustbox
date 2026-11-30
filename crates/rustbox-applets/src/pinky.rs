// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::passwd::lookup_passwd_by_name;
use rustbox_core::quote::quote_shell_escape;
use rustbox_core::utmp::{
    MONTH_ABBR, UTMP_USER_PROCESS, UtmpEntry, parse_utmp_records, unix_to_ymd_hms_utc,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const LOOKUP_VAL: i32 = 256;

const SPECS: [OptSpec<'static>; 10] = [
    OptSpec { long: "lookup", short: None, arg_kind: OptArgKind::None, val: LOOKUP_VAL },
    OptSpec { long: "", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
    OptSpec { long: "", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "", short: Some(b'w'), arg_kind: OptArgKind::None, val: b'w' as i32 },
    OptSpec { long: "", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
    OptSpec { long: "", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [USER]...\n\n",
            "  -l     produce long format output for the specified USERs\n",
            "  -b     omit the user's home directory and shell in long format\n",
            "  -h     omit the user's project file in long format\n",
            "  -p     omit the user's plan file in long format\n",
            "  -s     do short format output, this is the default\n",
            "  -f     omit the line of column headings in short format\n",
            "  -w     omit the user's full name in short format\n",
            "  -i     omit the user's full name and remote host in short format\n",
            "  -q     omit the user's full name, remote host and idle time in short format\n",
            "      --lookup\n",
            "         attempt to canonicalize hostnames via DNS\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        b"\nA lightweight 'finger' program;  print user information.\nThe utmp file will be /var/run/utmp.\n",
    );
    append_ancillary_info(&mut out, "pinky");
    out
}

fn push_left_padded(out: &mut Vec<u8>, s: &[u8], width: usize) {
    out.extend_from_slice(s);
    for _ in s.len()..width {
        out.push(b' ');
    }
}

fn create_fullname(gecos: &[u8], user_name: &[u8]) -> Vec<u8> {
    let gecos_name = match gecos.iter().position(|&b| b == b',') {
        Some(pos) => &gecos[..pos],
        None => gecos,
    };
    let mut result = Vec::with_capacity(gecos_name.len());
    for &b in gecos_name {
        if b == b'&' {
            if let Some((&first, rest)) = user_name.split_first() {
                result.push(first.to_ascii_uppercase());
                result.extend_from_slice(rest);
            }
        } else {
            result.push(b);
        }
    }
    result
}

fn is_hard_lc_time(sys: &dyn Sys) -> bool {
    let val = sys
        .env_var(b"LC_ALL")
        .filter(|v| !v.is_empty())
        .or_else(|| sys.env_var(b"LC_TIME").filter(|v| !v.is_empty()))
        .or_else(|| sys.env_var(b"LANG").filter(|v| !v.is_empty()));
    let Some(loc) = val else {
        return false;
    };
    loc != b"C" && loc != b"POSIX"
}

fn format_idle(when: i64, now: i64) -> Vec<u8> {
    let diff = now.saturating_sub(when);
    if diff < 60 {
        b"     ".to_vec()
    } else if diff < 86400 {
        let hours = diff / 3600;
        let mins = (diff % 3600) / 60;
        format!("{hours:02}:{mins:02}").into_bytes()
    } else {
        let days = diff / 86400;
        format!("{days}d").into_bytes()
    }
}

fn format_when(tv_sec: i64, hard_time: bool) -> Vec<u8> {
    let (y, m, d, hh, mm, _) = unix_to_ymd_hms_utc(tv_sec);
    if hard_time {
        format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}").into_bytes()
    } else {
        let mon = MONTH_ABBR[(m as usize).saturating_sub(1).min(11)];
        let mon_str = core::str::from_utf8(mon).unwrap_or("Jan");
        format!("{mon_str} {d:2} {hh:02}:{mm:02}").into_bytes()
    }
}

fn print_entry(
    ent: &UtmpEntry,
    passwd_bytes: Option<&[u8]>,
    include_fullname: bool,
    include_idle: bool,
    include_where: bool,
    hard_time: bool,
    now_sec: i64,
    sys: &dyn Sys,
    out: &mut Vec<u8>,
) {
    let line_after_space = match ent.line.iter().position(|&b| b == b' ') {
        Some(pos) => &ent.line[pos + 1..],
        None => &ent.line,
    };
    let dev_path: Vec<u8> = if line_after_space.starts_with(b"/") {
        line_after_space.to_vec()
    } else {
        let mut p = Vec::from(&b"/dev/"[..]);
        p.extend_from_slice(line_after_space);
        p
    };
    let (mesg, last_change) = match sys.stat(&dev_path, true) {
        Ok(st) => (if (st.mode & 0o020) != 0 { b' ' } else { b'*' }, st.atime_sec),
        Err(_) => (b'?', 0),
    };

    push_left_padded(out, &ent.user, 8);

    if include_fullname {
        let pw = passwd_bytes.and_then(|pb| lookup_passwd_by_name(pb, &ent.user));
        match pw {
            None => out.extend_from_slice(b"         ???        "),
            Some(rec) => {
                out.push(b' ');
                let full = create_fullname(rec.gecos, rec.name);
                let trunc = &full[..full.len().min(19)];
                push_left_padded(out, trunc, 19);
            }
        }
    }

    out.push(b' ');
    out.push(mesg);
    push_left_padded(out, &ent.line, 8);

    if include_idle {
        out.push(b' ');
        let idle = if last_change != 0 {
            format_idle(last_change, now_sec)
        } else {
            b"?????".to_vec()
        };
        push_left_padded(out, &idle, 6);
    }

    out.push(b' ');
    out.extend_from_slice(&format_when(ent.tv_sec, hard_time));

    if include_where && !ent.host.is_empty() {
        out.push(b' ');
        out.extend_from_slice(&ent.host);
    }

    out.push(b'\n');
}

fn append_dotfile(home: &[u8], name: &[u8], header: &[u8], sys: &dyn Sys, out: &mut Vec<u8>) {
    let mut full = Vec::with_capacity(home.len() + 1 + name.len());
    full.extend_from_slice(home);
    if !home.ends_with(b"/") {
        full.push(b'/');
    }
    full.extend_from_slice(name);
    if let Ok(bytes) = sys.read_file(&full) {
        out.extend_from_slice(header);
        out.extend_from_slice(&bytes);
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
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

    let mut include_idle = true;
    let mut include_heading = true;
    let mut include_fullname = true;
    let mut include_project = true;
    let mut include_plan = true;
    let mut include_home_and_shell = true;
    let mut do_short_format = true;
    let mut include_where = true;

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version(
                    "pinky",
                    &["Joseph Arceneaux", "David MacKenzie", "Kaveh Ghazi"],
                );
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, .. } => match *val {
                x if x == b's' as i32 => do_short_format = true,
                x if x == b'l' as i32 => do_short_format = false,
                x if x == b'f' as i32 => include_heading = false,
                x if x == b'w' as i32 => include_fullname = false,
                x if x == b'i' as i32 => {
                    include_fullname = false;
                    include_where = false;
                }
                x if x == b'q' as i32 => {
                    include_fullname = false;
                    include_where = false;
                    include_idle = false;
                }
                x if x == b'h' as i32 => include_project = false,
                x if x == b'p' as i32 => include_plan = false,
                x if x == b'b' as i32 => include_home_and_shell = false,
                LOOKUP_VAL => {}
                _ => {}
            },
        }
    }

    if !do_short_format && parsed.operands.is_empty() {
        let mut msg = format_error(
            program_name,
            None,
            b"no username specified; at least one must be specified when using -l",
        );
        append_try_help(&mut msg, program_name);
        emit_stderr(sys, &msg);
        return 1;
    }

    let passwd_bytes = sys.read_file(b"/etc/passwd").ok();
    let mut out = Vec::new();

    if do_short_format {
        let hard_time = is_hard_lc_time(sys);
        let time_format_width = if hard_time { 16 } else { 12 };

        let entries = match sys.read_file(b"/var/run/utmp") {
            Ok(bytes) => parse_utmp_records(&bytes),
            Err(2) => Vec::new(),
            Err(errno) => {
                let q = quote_shell_escape(b"/var/run/utmp", locale);
                emit_stderr(sys, &format_error(program_name, Some(errno), &q));
                return 1;
            }
        };

        if include_heading {
            push_left_padded(&mut out, b"Login", 8);
            if include_fullname {
                out.push(b' ');
                push_left_padded(&mut out, b"Name", 19);
            }
            out.push(b' ');
            push_left_padded(&mut out, b" TTY", 9);
            if include_idle {
                out.push(b' ');
                push_left_padded(&mut out, b"Idle", 6);
            }
            out.push(b' ');
            push_left_padded(&mut out, b"When", time_format_width);
            if include_where {
                out.extend_from_slice(b" Where");
            }
            out.push(b'\n');
        }

        let now_sec = sys.clock_realtime_sec().unwrap_or(0);
        for ent in &entries {
            if ent.ut_type != UTMP_USER_PROCESS || ent.user.is_empty() {
                continue;
            }
            if !parsed.operands.is_empty()
                && !parsed.operands.iter().any(|&op| op == ent.user.as_slice())
            {
                continue;
            }
            print_entry(
                ent,
                passwd_bytes.as_deref(),
                include_fullname,
                include_idle,
                include_where,
                hard_time,
                now_sec,
                sys,
                &mut out,
            );
        }
    } else {
        for &user in &parsed.operands {
            out.extend_from_slice(b"Login name: ");
            push_left_padded(&mut out, user, 28);
            out.extend_from_slice(b"In real life: ");
            let pw = passwd_bytes
                .as_deref()
                .and_then(|pb| lookup_passwd_by_name(pb, user));
            let Some(rec) = pw else {
                out.extend_from_slice(b" ???\n");
                continue;
            };
            let full = create_fullname(rec.gecos, rec.name);
            out.push(b' ');
            out.extend_from_slice(&full);
            out.push(b'\n');

            if include_home_and_shell {
                out.extend_from_slice(b"Directory: ");
                push_left_padded(&mut out, rec.dir, 29);
                out.extend_from_slice(b"Shell:  ");
                out.extend_from_slice(rec.shell);
                out.push(b'\n');
            }
            if include_project {
                append_dotfile(rec.dir, b".project", b"Project: ", sys, &mut out);
            }
            if include_plan {
                append_dotfile(rec.dir, b".plan", b"Plan:\n", sys, &mut out);
            }
            out.push(b'\n');
        }
    }

    match write_stdout_checked(sys, program_name, &out, 1) {
        Ok(()) => 0,
        Err(code) => code,
    }
}
