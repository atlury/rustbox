// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::passwd::lookup_uid_in_passwd;
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx, fputs_careful_append,
    mode_file_type, utc_parts_from_unix,
};
use rustbox_core::utmp::{UTMP_USER_PROCESS, parse_utmp_records};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const S_IWGRP: u32 = 0o020;

const SPECS: [OptSpec<'static>; 2] = [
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
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] <user> [<ttyname>]\n\nSend a message to another user.\n\nOptions:\n -h, --help     display this help\n -V, --version  display version\n\nFor more details see write(1).\n",
    );
    out
}

fn check_tty(
    program_name: &[u8],
    tty_path: &[u8],
    showerror: bool,
    sys: &mut dyn Sys,
) -> Option<(bool, i64)> {
    let st = match sys.stat(tty_path, true) {
        Ok(s) => s,
        Err(errno) => {
            if showerror {
                emit_stderr(sys, &format_ul_warn(program_name, tty_path, errno));
            }
            return None;
        }
    };
    if mode_file_type(st.mode) != 0o020000 {
        if showerror {
            let msg = format!("{}: not a character device", String::from_utf8_lossy(tty_path));
            emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
        }
        return None;
    }
    let writeable = if sys.getuid() == 0 {
        true
    } else {
        if sys.getegid() != st.gid {
            let msg = format!(
                "effective gid does not match group of {}",
                String::from_utf8_lossy(tty_path)
            );
            emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
            return None;
        }
        (st.mode & S_IWGRP) != 0
    };
    Some((writeable, st.atime_sec))
}

fn load_utmp(sys: &dyn Sys) -> Vec<rustbox_core::utmp::UtmpEntry> {
    let bytes = sys
        .read_file(b"/var/run/utmp")
        .or_else(|_| sys.read_file(b"/run/utmp"))
        .unwrap_or_default();
    parse_utmp_records(&bytes)
}

fn normalize_tty_path(arg: &[u8]) -> (Vec<u8>, Vec<u8>) {
    if let Some(rest) = arg.strip_prefix(b"/dev/") {
        (arg.to_vec(), rest.to_vec())
    } else {
        let mut full = b"/dev/".to_vec();
        full.extend_from_slice(arg);
        (full, arg.to_vec())
    }
}

fn do_write(
    program_name: &[u8],
    src_uid: u32,
    src_tty_name: &[u8],
    dst_tty_path: &[u8],
    sys: &mut dyn Sys,
) -> i32 {
    let fd = match sys.open_wr_only_existing(dst_tty_path) {
        Ok(fd) => fd,
        Err(errno) => {
            emit_stderr(sys, &format_ul_warn(program_name, dst_tty_path, errno));
            return 1;
        }
    };

    let pwuid = sys
        .read_file(b"/etc/passwd")
        .ok()
        .and_then(|passwd| lookup_uid_in_passwd(&passwd, src_uid).map(|s| s.to_vec()))
        .unwrap_or_else(|| b"???".to_vec());
    let login = sys
        .env_var(b"LOGNAME")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| pwuid.clone());
    let host = sys
        .uname()
        .map(|u| u.nodename)
        .unwrap_or_else(|_| b"???".to_vec());
    let now = sys.clock_realtime_sec().unwrap_or(0);
    let (_, _, _, hh, mm, _, _) = utc_parts_from_unix(now);

    let greeting = if login != pwuid {
        format!(
            "Message from {}@{} (as {}) on {} at {:02}:{:02} ...",
            String::from_utf8_lossy(&login),
            String::from_utf8_lossy(&host),
            String::from_utf8_lossy(&pwuid),
            String::from_utf8_lossy(src_tty_name),
            hh,
            mm
        )
    } else {
        format!(
            "Message from {}@{} on {} at {:02}:{:02} ...",
            String::from_utf8_lossy(&login),
            String::from_utf8_lossy(&host),
            String::from_utf8_lossy(src_tty_name),
            hh,
            mm
        )
    };

    let mut out = b"\r\n\x07\x07\x07".to_vec();
    fputs_careful_append(&mut out, greeting.as_bytes(), b'^', true, 0);
    out.extend_from_slice(b"\r\n");
    if let Err(errno) = sys.write_fd(fd, &out) {
        let _ = sys.close_fd(fd);
        emit_stderr(sys, &format_ul_warn(program_name, b"carefulputc failed", errno));
        return 1;
    }

    let mut buf = [0u8; 4096];
    let mut line = Vec::new();
    loop {
        match sys.read_stdin(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                for &b in &buf[..n] {
                    line.push(b);
                    if b == b'\n' {
                        let mut rendered = Vec::new();
                        fputs_careful_append(&mut rendered, &line, b'^', true, 0);
                        line.clear();
                        if let Err(errno) = sys.write_fd(fd, &rendered) {
                            let _ = sys.close_fd(fd);
                            emit_stderr(
                                sys,
                                &format_ul_warn(program_name, b"carefulputc failed", errno),
                            );
                            return 1;
                        }
                    }
                }
            }
            Err(_) => break,
        }
    }
    if !line.is_empty() {
        let mut rendered = Vec::new();
        fputs_careful_append(&mut rendered, &line, b'^', true, 0);
        if let Err(errno) = sys.write_fd(fd, &rendered) {
            let _ = sys.close_fd(fd);
            emit_stderr(sys, &format_ul_warn(program_name, b"carefulputc failed", errno));
            return 1;
        }
    }

    let _ = sys.write_fd(fd, b"EOF\r\n");
    let _ = sys.close_fd(fd);
    0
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

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                    0
                } else {
                    1
                };
            }
            OptEvent::Version => {
                let text = format_ul_version(program_name);
                return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                    0
                } else {
                    1
                };
            }
            OptEvent::Option { val, .. } => match val {
                x if x == b'h' as i32 => {
                    let text = help_text(program_name);
                    return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                        0
                    } else {
                        1
                    };
                }
                x if x == b'V' as i32 => {
                    let text = format_ul_version(program_name);
                    return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                        0
                    } else {
                        1
                    };
                }
                _ => return 1,
            },
        }
    }

    let mut src_tty_path: Option<Vec<u8>> = None;
    for fd in [0, 1, 2] {
        if let Ok(name) = sys.tty_name(fd) {
            if !name.is_empty() {
                src_tty_path = Some(name);
                break;
            }
        }
    }
    let src_tty_name: Vec<u8> = if let Some(ref p) = src_tty_path {
        let Some((writeable, _)) = check_tty(program_name, p, true, sys) else {
            return 1;
        };
        if !writeable {
            emit_stderr(
                sys,
                &format_ul_warnx(program_name, b"you have write permission turned off"),
            );
            return 1;
        }
        p.strip_prefix(b"/dev/").unwrap_or(p).to_vec()
    } else {
        b"<no tty>".to_vec()
    };

    let src_uid = sys.getuid();
    match parsed.operands.len() {
        1 => {
            let dst_login = parsed.operands[0];
            let entries = load_utmp(sys);
            let mut num_ttys = 0usize;
            let mut valid_ttys = 0usize;
            let mut user_is_me = false;
            let mut best_atime = i64::MIN;
            let mut best_path: Option<Vec<u8>> = None;

            for ent in entries {
                if ent.user != dst_login {
                    continue;
                }
                num_ttys += 1;
                let (path, _) = normalize_tty_path(&ent.line);
                let Some((writeable, atime)) = check_tty(program_name, &path, false, sys) else {
                    continue;
                };
                if src_uid != 0 && !writeable {
                    continue;
                }
                if ent.line == src_tty_name {
                    user_is_me = true;
                    continue;
                }
                if ent.ut_type != UTMP_USER_PROCESS {
                    continue;
                }
                valid_ttys += 1;
                if best_path.is_none() || best_atime < atime {
                    best_atime = atime;
                    best_path = Some(path);
                }
            }

            if num_ttys == 0 {
                let msg = format!("{} is not logged in", String::from_utf8_lossy(dst_login));
                emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                return 1;
            }
            let dst_path = if valid_ttys == 0 {
                if user_is_me {
                    let Some(p) = src_tty_path else {
                        emit_stderr(
                            sys,
                            &format_ul_warnx(program_name, b"can't find your tty's name"),
                        );
                        return 1;
                    };
                    p
                } else {
                    let msg = format!("{} has messages disabled", String::from_utf8_lossy(dst_login));
                    emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                    return 1;
                }
            } else {
                let path = best_path.unwrap_or_default();
                if valid_ttys > 1 {
                    let tty_short = path.strip_prefix(b"/dev/").unwrap_or(&path);
                    let msg = format!(
                        "{} is logged in more than once; writing to {}",
                        String::from_utf8_lossy(dst_login),
                        String::from_utf8_lossy(tty_short)
                    );
                    emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                }
                path
            };
            do_write(program_name, src_uid, &src_tty_name, &dst_path, sys)
        }
        2 => {
            let dst_login = parsed.operands[0];
            let (dst_path, dst_name) = normalize_tty_path(parsed.operands[1]);
            let entries = load_utmp(sys);
            let logged_in = entries
                .iter()
                .any(|e| e.user == dst_login && e.line == dst_name);
            if !logged_in {
                let msg = format!(
                    "{} is not logged in on {}",
                    String::from_utf8_lossy(dst_login),
                    String::from_utf8_lossy(&dst_name)
                );
                emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                return 1;
            }
            let Some((writeable, _)) = check_tty(program_name, &dst_path, true, sys) else {
                return 1;
            };
            if src_uid != 0 && !writeable {
                let msg = format!(
                    "{} has messages disabled on {}",
                    String::from_utf8_lossy(dst_login),
                    String::from_utf8_lossy(&dst_name)
                );
                emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                return 1;
            }
            do_write(program_name, src_uid, &src_tty_name, &dst_path, sys)
        }
        _ => {
            emit_stderr(sys, &format_ul_try_help(program_name));
            1
        }
    }
}
