// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    format_extra_operand, format_error, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::quote::quote_shell_escape;
use rustbox_core::utmp::{
    UTMP_BOOT_TIME, UTMP_DEAD_PROCESS, UTMP_INIT_PROCESS, UTMP_LOGIN_PROCESS, UTMP_NEW_TIME,
    UTMP_RUN_LVL, UTMP_USER_PROCESS, UtmpEntry, parse_utmp_records,
};
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, format_utmp_time, is_hard_lc_time, is_posixly_correct,
    push_left_padded, write_stdout_checked,
};

const LOOKUP_VAL: i32 = 256;

const SPECS: [OptSpec<'static>; 16] = [
    OptSpec { long: "all", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "boot", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "count", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
    OptSpec { long: "dead", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "heading", short: Some(b'H'), arg_kind: OptArgKind::None, val: b'H' as i32 },
    OptSpec { long: "login", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "lookup", short: None, arg_kind: OptArgKind::None, val: LOOKUP_VAL },
    OptSpec { long: "message", short: Some(b'T'), arg_kind: OptArgKind::None, val: b'T' as i32 },
    OptSpec { long: "mesg", short: None, arg_kind: OptArgKind::None, val: b'T' as i32 },
    OptSpec { long: "process", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
    OptSpec { long: "runlevel", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "short", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "time", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
    OptSpec { long: "users", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
    OptSpec { long: "writable", short: Some(b'w'), arg_kind: OptArgKind::None, val: b'T' as i32 },
    OptSpec { long: "", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [ FILE | ARG1 ARG2 ]\n",
            "Print information about users who are currently logged in.\n\n",
            "  -a, --all         same as -b -d --login -p -r -t -T -u\n",
            "  -b, --boot        time of last system boot\n",
            "  -d, --dead        print dead processes\n",
            "  -H, --heading     print line of column headings\n",
            "  -l, --login       print system login processes\n",
            "      --lookup      attempt to canonicalize hostnames via DNS\n",
            "  -m                only hostname and user associated with standard input\n",
            "  -p, --process     print active processes spawned by init\n",
            "  -q, --count       all login names and number of users logged on\n",
            "  -r, --runlevel    print current runlevel\n",
            "  -s, --short       print only name, line, and time (default)\n",
            "  -t, --time        print last system clock change\n",
            "  -T, -w, --mesg    add user's message status as +, - or ?\n",
            "  -u, --users       list users logged in, including idle time\n",
            "      --message     same as -T\n",
            "      --writable    same as -T\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nIf FILE is not specified, use /var/run/utmp.  /var/log/wtmp as FILE is common.\n",
            "If ARG1 ARG2 given, -m presumed: 'am i' or 'mom likes' are usual.\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "who");
    out
}

#[derive(Default)]
struct WhoConfig {
    short_list: bool,
    short_output: bool,
    include_idle: bool,
    include_heading: bool,
    include_mesg: bool,
    include_exit: bool,
    need_boottime: bool,
    need_deadprocs: bool,
    need_login: bool,
    need_initspawn: bool,
    need_clockchange: bool,
    need_runlevel: bool,
    need_users: bool,
    my_line_only: bool,
    time_width: usize,
    hard_time: bool,
}

fn idle_string(when: i64, boottime: Option<i64>, now: i64) -> Vec<u8> {
    if boottime.is_none_or(|b| b < when) && when <= now {
        let diff = now - when;
        if diff < 86400 {
            if diff < 60 {
                return b"  .  ".to_vec();
            }
            let h = diff / 3600;
            let m = (diff % 3600) / 60;
            return format!("{h:02}:{m:02}").into_bytes();
        }
    }
    b" old ".to_vec()
}

#[allow(clippy::too_many_arguments)]
fn print_line(
    cfg: &WhoConfig,
    user: Option<&[u8]>,
    state: u8,
    line: &[u8],
    time_str: &[u8],
    idle: &[u8],
    pid: &[u8],
    comment: &[u8],
    exitstr: &[u8],
    out: &mut Vec<u8>,
) {
    let mut row = Vec::with_capacity(96);
    push_left_padded(&mut row, user.unwrap_or(b"   ."), 8);
    if cfg.include_mesg {
        row.push(b' ');
        row.push(state);
    }
    row.push(b' ');
    push_left_padded(&mut row, line, 12);
    row.push(b' ');
    push_left_padded(&mut row, time_str, cfg.time_width);
    if cfg.include_idle && !cfg.short_output && idle.len() < 7 {
        row.push(b' ');
        push_left_padded(&mut row, idle, 6);
    }
    if !cfg.short_output && pid.len() < 22 {
        row.push(b' ');
        for _ in pid.len()..10 {
            row.push(b' ');
        }
        row.extend_from_slice(pid);
    }
    row.push(b' ');
    push_left_padded(&mut row, comment, 8);
    if cfg.include_exit {
        row.push(b' ');
        push_left_padded(&mut row, exitstr, 12);
    }
    while row.last() == Some(&b' ') {
        row.pop();
    }
    out.extend_from_slice(&row);
    out.push(b'\n');
}

fn format_pid(pid: i32) -> Vec<u8> {
    format!("{pid}").into_bytes()
}

fn print_user(
    ent: &UtmpEntry,
    boottime: Option<i64>,
    now_sec: i64,
    cfg: &WhoConfig,
    sys: &dyn Sys,
    out: &mut Vec<u8>,
) {
    let line_part = match ent.line.iter().position(|&b| b == b' ') {
        Some(pos) => &ent.line[pos + 1..],
        None => &ent.line,
    };
    let dev_path = if line_part.starts_with(b"/") {
        line_part.to_vec()
    } else {
        let mut p = Vec::from(&b"/dev/"[..]);
        p.extend_from_slice(line_part);
        p
    };
    let (mesg, last_change) = match sys.stat(&dev_path, true) {
        Ok(st) => (if (st.mode & 0o020) != 0 { b'+' } else { b'-' }, Some(st.atime_sec)),
        Err(_) => (b'?', None),
    };
    let idlestr = match last_change.filter(|&t| t != 0) {
        Some(t) => idle_string(t, boottime, now_sec),
        None => b"  ?".to_vec(),
    };
    let hoststr = if ent.host.is_empty() {
        Vec::new()
    } else {
        let mut h = Vec::with_capacity(ent.host.len() + 2);
        h.push(b'(');
        h.extend_from_slice(&ent.host);
        h.push(b')');
        h
    };
    let pid = format_pid(ent.pid);
    let tstr = format_utmp_time(ent.tv_sec, cfg.hard_time);
    print_line(
        cfg,
        Some(&ent.user),
        mesg,
        &ent.line,
        &tstr,
        &idlestr,
        &pid,
        &hoststr,
        b"",
        out,
    );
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

    let mut cfg = WhoConfig::default();
    let mut assumptions = true;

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
                let text = format_version(
                    "who",
                    &["Joseph Arceneaux", "David MacKenzie", "Michael Stone"],
                );
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, .. } => match val {
                x if x == b'a' as i32 => {
                    cfg.need_boottime = true;
                    cfg.need_deadprocs = true;
                    cfg.need_login = true;
                    cfg.need_initspawn = true;
                    cfg.need_runlevel = true;
                    cfg.need_clockchange = true;
                    cfg.need_users = true;
                    cfg.include_mesg = true;
                    cfg.include_idle = true;
                    cfg.include_exit = true;
                    assumptions = false;
                }
                x if x == b'b' as i32 => {
                    cfg.need_boottime = true;
                    assumptions = false;
                }
                x if x == b'd' as i32 => {
                    cfg.need_deadprocs = true;
                    cfg.include_idle = true;
                    cfg.include_exit = true;
                    assumptions = false;
                }
                x if x == b'H' as i32 => cfg.include_heading = true,
                x if x == b'l' as i32 => {
                    cfg.need_login = true;
                    cfg.include_idle = true;
                    assumptions = false;
                }
                x if x == b'm' as i32 => cfg.my_line_only = true,
                x if x == b'p' as i32 => {
                    cfg.need_initspawn = true;
                    assumptions = false;
                }
                x if x == b'q' as i32 => cfg.short_list = true,
                x if x == b'r' as i32 => {
                    cfg.need_runlevel = true;
                    cfg.include_idle = true;
                    assumptions = false;
                }
                x if x == b's' as i32 => cfg.short_output = true,
                x if x == b't' as i32 => {
                    cfg.need_clockchange = true;
                    assumptions = false;
                }
                x if x == b'T' as i32 || x == b'w' as i32 => cfg.include_mesg = true,
                x if x == b'u' as i32 => {
                    cfg.need_users = true;
                    cfg.include_idle = true;
                    assumptions = false;
                }
                LOOKUP_VAL => {}
                _ => {}
            },
        }
    }

    if assumptions {
        cfg.need_users = true;
        cfg.short_output = true;
    }
    if cfg.include_exit {
        cfg.short_output = false;
    }
    cfg.hard_time = is_hard_lc_time(sys);
    cfg.time_width = if cfg.hard_time { 16 } else { 12 };

    let (utmp_file, check_pids): (&[u8], bool) = match parsed.operands.len() {
        0 => (b"/var/run/utmp", true),
        1 => (parsed.operands[0], false),
        2 => {
            cfg.my_line_only = true;
            (b"/var/run/utmp", true)
        }
        _ => {
            emit_stderr(sys, &format_extra_operand(program_name, parsed.operands[2], locale));
            return 1;
        }
    };

    let mut entries = match sys.read_file(utmp_file) {
        Ok(bytes) => parse_utmp_records(&bytes)
            .into_iter()
            .filter(|ent| {
                !check_pids
                    || ent.ut_type != UTMP_USER_PROCESS
                    || ent.pid <= 0
                    || sys.process_exists(ent.pid)
            })
            .collect::<Vec<_>>(),
        Err(2) if utmp_file == b"/var/run/utmp" => Vec::new(),
        Err(errno) => {
            emit_stderr(
                sys,
                &format_error(program_name, Some(errno), &quote_shell_escape(utmp_file, locale)),
            );
            return 1;
        }
    };

    if utmp_file == b"/var/run/utmp"
        && !cfg.short_list
        && (cfg.need_boottime || cfg.include_idle)
        && !entries.iter().any(|e| e.ut_type == UTMP_BOOT_TIME)
    {
        let boot_touched = [
            b"/var/lib/urandom/random-seed".as_slice(),
            b"/var/lib/random-seed".as_slice(),
            b"/var/run/utmp".as_slice(),
        ];
        let mut boot_sec: Option<i64> = None;
        for path in boot_touched {
            if let Ok(st) = sys.stat(path, true) {
                if st.mtime_sec >= 1_122_334_455 {
                    boot_sec = Some(st.mtime_sec);
                    break;
                }
            }
        }
        if boot_sec.is_none() {
            if let (Ok((rt_s, rt_ns)), Ok((bt_s, bt_ns))) =
                (sys.clock_realtime_timespec(), sys.clock_boottime_timespec())
            {
                boot_sec = Some(if rt_ns < bt_ns {
                    rt_s - bt_s - 1
                } else {
                    rt_s - bt_s
                });
            }
        }
        if let Some(tv_sec) = boot_sec {
            entries.push(UtmpEntry {
                ut_type: UTMP_BOOT_TIME,
                pid: 0,
                line: b"~".to_vec(),
                id: Vec::new(),
                user: b"reboot".to_vec(),
                host: Vec::new(),
                tv_sec,
                exit_termination: 0,
                exit_status: 0,
            });
        }
    }

    let mut out = Vec::new();
    if cfg.short_list {
        let mut count = 0usize;
        for ent in &entries {
            if ent.ut_type == UTMP_USER_PROCESS && !ent.user.is_empty() {
                if count > 0 {
                    out.push(b' ');
                }
                out.extend_from_slice(&ent.user);
                count += 1;
            }
        }
        out.extend_from_slice(format!("\n# users={count}\n").as_bytes());
    } else {
        if cfg.include_heading {
            print_line(
                &cfg,
                Some(b"NAME"),
                b' ',
                b"LINE",
                b"TIME",
                b"IDLE",
                b"PID",
                b"COMMENT",
                b"EXIT",
                &mut out,
            );
        }
        let tty_line = if cfg.my_line_only {
            let Ok(tn) = sys.tty_name(0) else {
                return match write_stdout_checked(sys, program_name, &out, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            };
            Some(tn.strip_prefix(b"/dev/").unwrap_or(&tn).to_vec())
        } else {
            None
        };

        let now_sec = sys.clock_realtime_sec().unwrap_or(0);
        let mut boottime: Option<i64> = None;

        for ent in &entries {
            let line_ok = match &tty_line {
                None => true,
                Some(t) => ent.line.ends_with(t),
            };
            if line_ok {
                if cfg.need_users && ent.ut_type == UTMP_USER_PROCESS && !ent.user.is_empty() {
                    print_user(ent, boottime, now_sec, &cfg, sys, &mut out);
                } else if cfg.need_runlevel && ent.ut_type == UTMP_RUN_LVL {
                    let last = ((ent.pid >> 8) & 0xff) as u8;
                    let curr = (ent.pid & 0xff) as u8;
                    let runlev = alloc::vec![
                        b'r', b'u', b'n', b'-', b'l', b'e', b'v', b'e', b'l', b' ', curr,
                    ];
                    let comment = if last.is_ascii_graphic() || last == b' ' {
                        alloc::vec![
                            b'l', b'a', b's', b't', b'=',
                            if last == b'N' { b'S' } else { last },
                        ]
                    } else {
                        Vec::new()
                    };
                    let tstr = format_utmp_time(ent.tv_sec, cfg.hard_time);
                    print_line(&cfg, Some(b""), b' ', &runlev, &tstr, b"", b"", &comment, b"", &mut out);
                } else if cfg.need_boottime && ent.ut_type == UTMP_BOOT_TIME {
                    let tstr = format_utmp_time(ent.tv_sec, cfg.hard_time);
                    print_line(&cfg, Some(b""), b' ', b"system boot", &tstr, b"", b"", b"", b"", &mut out);
                } else if cfg.need_clockchange && ent.ut_type == UTMP_NEW_TIME {
                    let tstr = format_utmp_time(ent.tv_sec, cfg.hard_time);
                    print_line(&cfg, Some(b""), b' ', b"clock change", &tstr, b"", b"", b"", b"", &mut out);
                } else if cfg.need_initspawn && ent.ut_type == UTMP_INIT_PROCESS {
                    let mut comment = Vec::from(&b"id="[..]);
                    comment.extend_from_slice(&ent.id);
                    let pid = format_pid(ent.pid);
                    let tstr = format_utmp_time(ent.tv_sec, cfg.hard_time);
                    print_line(&cfg, Some(b""), b' ', &ent.line, &tstr, b"", &pid, &comment, b"", &mut out);
                } else if cfg.need_login && ent.ut_type == UTMP_LOGIN_PROCESS {
                    let mut comment = Vec::from(&b"id="[..]);
                    comment.extend_from_slice(&ent.id);
                    let pid = format_pid(ent.pid);
                    let tstr = format_utmp_time(ent.tv_sec, cfg.hard_time);
                    print_line(&cfg, Some(b"LOGIN"), b' ', &ent.line, &tstr, b"", &pid, &comment, b"", &mut out);
                } else if cfg.need_deadprocs && ent.ut_type == UTMP_DEAD_PROCESS {
                    let mut comment = Vec::from(&b"id="[..]);
                    comment.extend_from_slice(&ent.id);
                    let pid = format_pid(ent.pid);
                    let tstr = format_utmp_time(ent.tv_sec, cfg.hard_time);
                    let exitstr = format!("term={} exit={}", ent.exit_termination, ent.exit_status).into_bytes();
                    print_line(&cfg, Some(b""), b' ', &ent.line, &tstr, b"", &pid, &comment, &exitstr, &mut out);
                }
            }
            if ent.ut_type == UTMP_BOOT_TIME {
                boottime = Some(ent.tv_sec);
            }
        }
    }

    match write_stdout_checked(sys, program_name, &out, 1) {
        Ok(()) => 0,
        Err(code) => code,
    }
}
