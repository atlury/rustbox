// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::passwd::{
    lookup_group_by_gid, lookup_group_record_by_name, lookup_passwd_by_name, lookup_passwd_by_uid,
    user_groups_from_etc_group,
};
use rustbox_core::util_linux::{
    format_ctime_utc, format_ul_version, format_ul_warn, format_ul_warnx, fputs_careful_append,
    parse_ul_u32_or_err,
};
use rustbox_core::utmp::{UTMP_USER_PROCESS, parse_utmp_records};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const TERM_WIDTH: usize = 79;

const SPECS: [OptSpec<'static>; 5] = [
    OptSpec {
        long: "nobanner",
        short: Some(b'n'),
        arg_kind: OptArgKind::None,
        val: b'n' as i32,
    },
    OptSpec {
        long: "timeout",
        short: Some(b't'),
        arg_kind: OptArgKind::Required,
        val: b't' as i32,
    },
    OptSpec {
        long: "group",
        short: Some(b'g'),
        arg_kind: OptArgKind::Required,
        val: b'g' as i32,
    },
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
        b" [options] [<file> | <message>]\n\nWrite a message to all users.\n\nOptions:\n -g, --group <group>     only send message to group\n -n, --nobanner          do not print banner, works only for root\n -t, --timeout <timeout> write timeout in seconds\n\n -h, --help              display this help\n -V, --version           display version\n\nFor more details see wall(1).\n",
    );
    out
}

fn read_all_stdin(sys: &mut dyn Sys) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match sys.read_stdin(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(4) => continue,
            Err(_) => break,
        }
    }
    out
}

fn push_padded_crlf(out: &mut Vec<u8>, leading_cr: bool) {
    if leading_cr {
        out.push(b'\r');
    }
    out.resize(out.len() + TERM_WIDTH, b' ');
    out.extend_from_slice(b"\r\n");
}

fn build_message(
    program_name: &[u8],
    fname: Option<&[u8]>,
    mvec: Option<&[&[u8]]>,
    print_banner: bool,
    sys: &mut dyn Sys,
) -> Result<Vec<u8>, i32> {
    let mut out = Vec::new();
    if print_banner {
        let host = sys
            .uname()
            .map(|u| u.nodename)
            .unwrap_or_else(|_| b"localhost".to_vec());
        let passwd = sys.read_file(b"/etc/passwd").unwrap_or_default();
        let whom = match lookup_passwd_by_uid(&passwd, sys.getuid()) {
            Some(rec) => rec.name.to_vec(),
            None => {
                emit_stderr(
                    sys,
                    &format_ul_warnx(program_name, b"cannot get passwd uid"),
                );
                b"<someone>".to_vec()
            }
        };
        let tty = sys
            .tty_name(1)
            .unwrap_or_else(|_| b"somewhere".to_vec());
        let where_s = tty.strip_prefix(b"/dev/").unwrap_or(&tty);
        let now = sys.clock_realtime_sec().unwrap_or(0);
        let date = format_ctime_utc(now);

        push_padded_crlf(&mut out, true);
        let mut banner = Vec::new();
        banner.extend_from_slice(b"Broadcast message from ");
        banner.extend_from_slice(&whom);
        banner.push(b'@');
        banner.extend_from_slice(&host);
        banner.extend_from_slice(b" (");
        banner.extend_from_slice(where_s);
        banner.extend_from_slice(b") (");
        banner.extend_from_slice(&date);
        banner.extend_from_slice(b"):");
        fputs_careful_append(&mut out, &banner, b'^', true, TERM_WIDTH);
        out.extend_from_slice(b"\x07\x07\r\n");
    }
    push_padded_crlf(&mut out, false);

    if let Some(words) = mvec {
        for (i, w) in words.iter().enumerate() {
            fputs_careful_append(&mut out, w, b'^', true, TERM_WIDTH);
            if i + 1 < words.len() {
                out.push(b' ');
            }
        }
        out.extend_from_slice(b"\r\n");
    } else {
        let input = if let Some(path) = fname {
            match sys.read_file(path) {
                Ok(b) => b,
                Err(errno) => {
                    let mut msg = b"cannot open ".to_vec();
                    msg.extend_from_slice(path);
                    emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                    return Err(1);
                }
            }
        } else {
            read_all_stdin(sys)
        };
        for line in input.split_inclusive(|&b| b == b'\n') {
            fputs_careful_append(&mut out, line, b'^', true, TERM_WIDTH);
        }
    }

    push_padded_crlf(&mut out, false);
    Ok(out)
}

fn is_group_member(login: &[u8], target_gid: u32, passwd: &[u8], group: &[u8]) -> bool {
    let Some(pw) = lookup_passwd_by_name(passwd, login) else {
        return false;
    };
    if pw.gid == target_gid {
        return true;
    }
    let gids = user_groups_from_etc_group(group, login, pw.gid);
    gids.contains(&target_gid)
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

    let mut print_banner = true;
    let mut target_gid: Option<u32> = None;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Version => {
                let text = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'h' as i32 => {
                    let text = help_text(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(c) => c,
                    };
                }
                x if x == b'V' as i32 => {
                    let text = format_ul_version(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(c) => c,
                    };
                }
                x if x == b'n' as i32 => {
                    if sys.geteuid() == 0 {
                        print_banner = false;
                    } else {
                        emit_stderr(
                            sys,
                            &format_ul_warnx(
                                program_name,
                                b"--nobanner is available only for root",
                            ),
                        );
                    }
                }
                x if x == b't' as i32 => {
                    let a = arg.unwrap_or_default();
                    let t = match parse_ul_u32_or_err(program_name, a, b"invalid timeout") {
                        Ok(v) => v,
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return 1;
                        }
                    };
                    if t < 1 {
                        let mut msg = b"invalid timeout: ".to_vec();
                        msg.extend_from_slice(a);
                        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                        return 1;
                    }
                }
                x if x == b'g' as i32 => {
                    let g_arg = arg.unwrap_or_default();
                    let group_bytes = sys.read_file(b"/etc/group").unwrap_or_default();
                    if let Some(rec) = lookup_group_record_by_name(&group_bytes, g_arg) {
                        target_gid = Some(rec.gid);
                    } else {
                        let gid = match parse_ul_u32_or_err(
                            program_name,
                            g_arg,
                            b"invalid group argument",
                        ) {
                            Ok(v) => v,
                            Err(e) => {
                                emit_stderr(sys, &e);
                                return 1;
                            }
                        };
                        if lookup_group_by_gid(&group_bytes, gid).is_none() {
                            let mut msg = g_arg.to_vec();
                            msg.extend_from_slice(b": unknown gid");
                            emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                            return 1;
                        }
                        target_gid = Some(gid);
                    }
                }
                _ => return 1,
            },
        }
    }

    let (fname, mvec) = if parsed.operands.len() == 1 && sys.euidaccess(parsed.operands[0], 0).is_ok() {
        (Some(parsed.operands[0]), None)
    } else if !parsed.operands.is_empty() {
        (None, Some(parsed.operands.as_slice()))
    } else {
        (None, None)
    };

    let mbuf = match build_message(program_name, fname, mvec, print_banner, sys) {
        Ok(b) => b,
        Err(c) => return c,
    };

    let utmp_bytes = sys
        .read_file(b"/var/run/utmp")
        .or_else(|_| sys.read_file(b"/run/utmp"))
        .unwrap_or_default();
    let entries = parse_utmp_records(&utmp_bytes);

    let (passwd, group) = if target_gid.is_some() {
        (
            sys.read_file(b"/etc/passwd").unwrap_or_default(),
            sys.read_file(b"/etc/group").unwrap_or_default(),
        )
    } else {
        (Vec::new(), Vec::new())
    };

    let mut ttys: Vec<Vec<u8>> = Vec::new();
    for ent in entries {
        if ent.user.is_empty() || ent.ut_type != UTMP_USER_PROCESS {
            continue;
        }
        if ent.line.is_empty() || ent.line[0] == b':' {
            continue;
        }
        if let Some(gid) = target_gid {
            if !is_group_member(&ent.user, gid, &passwd, &group) {
                continue;
            }
        }
        if !ttys.iter().any(|t| t == &ent.line) {
            ttys.push(ent.line);
        }
    }

    let is_root = sys.geteuid() == 0;
    let dev_dfd = sys.open_dir_at(rustbox_sys::AT_FDCWD, b"/dev", false).ok();
    for line in ttys {
        if line.is_empty()
            || line.starts_with(b"/")
            || line.contains(&0)
            || line.split(|&b| b == b'/').any(|seg| seg.is_empty() || seg == b"." || seg == b"..")
        {
            continue;
        }
        let mut dev = b"/dev/".to_vec();
        dev.extend_from_slice(&line);
        let open_res = if let Some(dfd) = dev_dfd {
            match sys.open_tty_at(dfd, &line, true, true) {
                Err(38) => sys.open_tty_wr_nonblock(&dev),
                other => other,
            }
        } else {
            sys.open_tty_wr_nonblock(&dev)
        };
        match open_res {
            Ok(fd) => {
                let allow_write = match sys.fstat_fd(fd) {
                    Ok(st) => {
                        let is_chr = (st.mode & 0o170000) == 0o020000;
                        let group_wr = is_root || (st.mode & 0o020) != 0;
                        is_chr && sys.is_tty(fd) && group_wr
                    }
                    Err(38) => true,
                    Err(_) => false,
                };
                if allow_write {
                    let _ = sys.write_fd(fd, &mbuf);
                }
                let _ = sys.close_fd(fd);
            }
            Err(16 | 13 | 2 | 40) => {}
            Err(errno) => {
                let msg = format!("{}", core::str::from_utf8(&dev).unwrap_or("/dev/tty"));
                emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
            }
        }
    }
    if let Some(dfd) = dev_dfd {
        let _ = sys.close_fd(dfd);
    }

    0
}
