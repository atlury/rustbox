// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::crypt_sha::verify_crypt;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::passwd::lookup_passwd_by_uid;
use rustbox_core::util_linux::{
    format_ul_errexec, format_ul_version, format_ul_warn, format_ul_warnx,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};
use crate::shadow::read_password_noecho;

fn zeroize_secret(buf: &mut [u8]) {
    for slot in buf.iter_mut() {
        *slot = 0;
    }
    core::hint::black_box(buf);
}

fn parse_group_line<'a>(line: &'a [u8]) -> Option<(&'a [u8], &'a [u8], u32, Vec<&'a [u8]>)> {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.is_empty() || line.starts_with(b"#") {
        return None;
    }
    let mut parts = line.splitn(4, |&b| b == b':');
    let name = parts.next()?;
    let passwd = parts.next()?;
    let gid_raw = parts.next()?;
    let gid = core::str::from_utf8(gid_raw).ok()?.parse::<u32>().ok()?;
    let members = parts
        .next()
        .unwrap_or(b"")
        .split(|&b| b == b',')
        .filter(|m| !m.is_empty())
        .collect();
    Some((name, passwd, gid, members))
}

fn lookup_gshadow_entry<'a>(gshadow: &'a [u8], group_name: &[u8]) -> Option<(&'a [u8], Vec<&'a [u8]>)> {
    for raw in gshadow.split(|&b| b == b'\n') {
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let mut parts = line.splitn(4, |&b| b == b':');
        let name = parts.next()?;
        if name != group_name {
            continue;
        }
        let passwd = parts.next().unwrap_or(b"");
        let _admins = parts.next();
        let members = parts
            .next()
            .unwrap_or(b"")
            .split(|&b| b == b',')
            .filter(|m| !m.is_empty())
            .collect();
        return Some((passwd, members));
    }
    None
}

const SPECS: [OptSpec<'static>; 4] = [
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
    OptSpec {
        long: "command",
        short: Some(b'c'),
        arg_kind: OptArgKind::Required,
        val: b'c' as i32,
    },
    OptSpec {
        long: "login",
        short: Some(b'l'),
        arg_kind: OptArgKind::None,
        val: b'l' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" <group> [[-c] <command>]\n\nLog in to a new group; optionally executing a shell command.\n\nOptions:\n -c, --command <command>  pass a command to the user's shell with -c\n\n -h, --help               display this help\n -V, --version            display version\n\nFor more details see newgrp(1).\n",
    );
    out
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

    let mut command: Option<&[u8]> = None;
    let mut login_env = false;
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
                let text = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'h' as i32 => {
                    let text = help_text(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(code) => code,
                    };
                }
                x if x == b'V' as i32 => {
                    let text = format_ul_version(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(code) => code,
                    };
                }
                x if x == b'c' as i32 => command = arg,
                x if x == b'l' as i32 => login_env = true,
                _ => {}
            },
        }
    }

    let uid = sys.getuid();
    let passwd_bytes = sys.read_file(b"/etc/passwd").unwrap_or_default();
    let Some(pw) = lookup_passwd_by_uid(&passwd_bytes, uid) else {
        emit_stderr(sys, &format_ul_warnx(program_name, b"who are you?"));
        return 1;
    };

    let mut op_idx = 0usize;
    if parsed.operands.get(op_idx).copied() == Some(b"-") {
        login_env = true;
        op_idx += 1;
    }
    if op_idx >= parsed.operands.len() {
        if let Err(errno) = sys.setgid(pw.gid) {
            emit_stderr(sys, &format_ul_warn(program_name, b"setgid() failed", errno));
            return 1;
        }
    } else {
        let group_name = parsed.operands[op_idx];
        op_idx += 1;
        let group_bytes = sys.read_file(b"/etc/group").unwrap_or_default();
        let Some((gr_name, gr_passwd, gr_gid, gr_members)) = group_bytes
            .split(|&b| b == b'\n')
            .find_map(|line| parse_group_line(line).filter(|(n, _, _, _)| *n == group_name))
        else {
            emit_stderr(sys, &format_ul_warnx(program_name, b"no such group"));
            return 1;
        };
        let mut gshadow_bytes = sys.read_file(b"/etc/gshadow").unwrap_or_default();
        let gs_entry = lookup_gshadow_entry(&gshadow_bytes, gr_name);
        let gs_is_member = gs_entry
            .as_ref()
            .is_some_and(|(_, mems)| mems.contains(&pw.name));
        let allowed = uid == 0 || gr_gid == pw.gid || gr_members.contains(&pw.name) || gs_is_member;
        if !allowed {
            // N18: Support password-authorized group transitions via /etc/gshadow or /etc/group,
            // wiping entered secrets unconditionally after verification.
            let mut stored_pw = if gr_passwd == b"x" {
                gs_entry.map(|(p, _)| p.to_vec()).unwrap_or_default()
            } else {
                gr_passwd.to_vec()
            };
            zeroize_secret(&mut gshadow_bytes);
            let locked_or_empty = stored_pw.is_empty()
                || stored_pw.starts_with(b"!")
                || stored_pw == b"*";
            if locked_or_empty {
                zeroize_secret(&mut stored_pw);
                emit_stderr(sys, &format_ul_warnx(program_name, b"permission denied"));
                return 1;
            }
            let Some(mut attempt) = read_password_noecho(sys, Some(b"Password: "), true) else {
                zeroize_secret(&mut stored_pw);
                emit_stderr(sys, &format_ul_warnx(program_name, b"permission denied"));
                return 1;
            };
            let ok = verify_crypt(&attempt, &stored_pw);
            zeroize_secret(&mut attempt);
            zeroize_secret(&mut stored_pw);
            if !ok {
                emit_stderr(sys, &format_ul_warnx(program_name, b"permission denied"));
                return 1;
            }
        } else {
            zeroize_secret(&mut gshadow_bytes);
        }
        if let Err(errno) = sys.setgid(gr_gid) {
            emit_stderr(sys, &format_ul_warn(program_name, b"setgid() failed", errno));
            return 1;
        }
    }

    if let Err(errno) = sys.setuid(uid) {
        emit_stderr(sys, &format_ul_warn(program_name, b"setuid() failed", errno));
        return 1;
    }

    let shell = if !pw.shell.is_empty() {
        pw.shell
    } else {
        b"/bin/sh"
    };
    let cmd = command.or_else(|| parsed.operands.get(op_idx).copied());
    let errno = if let Some(c) = cmd {
        sys.execv_direct(shell, &[shell, b"-c", c])
    } else if login_env {
        sys.execv_direct(shell, &[shell, b"-l"])
    } else {
        sys.execv_direct(shell, &[shell])
    };
    let (_status, err) = format_ul_errexec(program_name, shell, errno);
    emit_stderr(sys, &err);
    127
}
