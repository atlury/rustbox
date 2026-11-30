// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_errexec, format_ul_version, format_ul_warn, format_ul_warnx,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const PATH_PASSWD: &[u8] = b"/etc/passwd";
const PATH_GROUP: &[u8] = b"/etc/group";
const PATH_SHADOW: &[u8] = b"/etc/shadow";
const PATH_GSHADOW: &[u8] = b"/etc/gshadow";
const PATH_VI: &[u8] = b"/usr/bin/vi";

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
        b"\n\nEdit the password or group file.\n\nOptions:\n -h, --help     display this help\n -V, --version  display version\n\nFor more details see vipw(8).\n",
    );
    out
}

fn pw_error(
    program_name: &[u8],
    orig_file: &[u8],
    name: Option<&[u8]>,
    errno: Option<i32>,
    tmp_file: Option<&[u8]>,
    lock_fd: Option<i32>,
    sys: &mut dyn Sys,
) {
    if let (Some(n), Some(e)) = (name, errno) {
        emit_stderr(sys, &format_ul_warn(program_name, n, e));
    }
    let mut unchanged = orig_file.to_vec();
    unchanged.extend_from_slice(b" unchanged");
    emit_stderr(sys, &format_ul_warnx(program_name, &unchanged));
    if let Some(tf) = tmp_file {
        let _ = sys.unlink(tf);
    }
    if let Some(fd) = lock_fd {
        let _ = sys.close_fd(fd);
    }
}

fn edit_file(program_name: &[u8], orig_file: &[u8], is_shadow: bool, sys: &mut dyn Sys) -> Result<(), i32> {
    // Match pw_init signal suppression.
    for sig in [14, 1, 2, 13, 3, 15, 20, 22] {
        sys.ignore_signal(sig);
    }

    let lock_fd = match sys.acquire_pwd_lock() {
        Ok(fd) => fd,
        Err(errno) => {
            emit_stderr(sys, &format_ul_warn(program_name, b"cannot get lock", errno));
            return Err(1);
        }
    };

    let orig_bytes = match sys.read_file(orig_file) {
        Ok(b) => b,
        Err(errno) => {
            let mut msg = b"cannot open ".to_vec();
            msg.extend_from_slice(orig_file);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            let _ = sys.close_fd(lock_fd);
            return Err(1);
        }
    };

    let pid = sys.getpid();
    let mut tmp_file = Vec::new();
    let mut tmp_fd_opt = None;
    for attempt in 0..16u32 {
        let cand = format!("/etc/.vipw.{pid}.{attempt}").into_bytes();
        match sys.open_create_mode(&cand, 0o600, false, true) {
            Ok(fd) => {
                tmp_file = cand;
                tmp_fd_opt = Some(fd);
                break;
            }
            Err(17) => continue, // EEXIST
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_ul_warn(program_name, b"can't open temporary file", errno),
                );
                let _ = sys.close_fd(lock_fd);
                return Err(1);
            }
        }
    }
    let Some(mut tmp_fd) = tmp_fd_opt else {
        emit_stderr(
            sys,
            &format_ul_warn(program_name, b"can't open temporary file", 17),
        );
        let _ = sys.close_fd(lock_fd);
        return Err(1);
    };

    if let Err(errno) = sys.write_fd(tmp_fd, &orig_bytes) {
        let _ = sys.close_fd(tmp_fd);
        pw_error(
            program_name,
            orig_file,
            Some(&tmp_file),
            Some(errno),
            Some(&tmp_file),
            Some(lock_fd),
            sys,
        );
        return Err(1);
    }

    let begin = match sys.fstat_fd(tmp_fd) {
        Ok(st) => st,
        Err(errno) => {
            let _ = sys.close_fd(tmp_fd);
            pw_error(
                program_name,
                orig_file,
                Some(&tmp_file),
                Some(errno),
                Some(&tmp_file),
                Some(lock_fd),
                sys,
            );
            return Err(1);
        }
    };

    let editor = match sys.env_var(b"EDITOR") {
        Some(v) if !v.is_empty() => v,
        _ => PATH_VI.to_vec(),
    };
    let first_tok = editor
        .split(|&b| b == b' ' || b == b'\t')
        .find(|s| !s.is_empty())
        .unwrap_or(&editor);
    let argv0 = first_tok
        .rsplit(|&b| b == b'/')
        .next()
        .unwrap_or(first_tok);

    match sys.run_editor_wait(&editor, argv0, &tmp_file) {
        Ok(wstatus) => {
            let exited = (wstatus & 0x7f) == 0;
            let code = (wstatus >> 8) & 0xff;
            if !exited || code != 0 {
                if code == 127 || code == 126 {
                    let errno = if code == 127 { 2 } else { 13 };
                    let (_, msg) = format_ul_errexec(program_name, &editor, errno);
                    emit_stderr(sys, &msg);
                }
                let mut msg = editor.clone();
                msg.extend_from_slice(b": unsuccessful execution");
                emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                let _ = sys.close_fd(tmp_fd);
                pw_error(
                    program_name,
                    orig_file,
                    None,
                    None,
                    Some(&tmp_file),
                    Some(lock_fd),
                    sys,
                );
                return Err(1);
            }
        }
        Err(errno) => {
            let _ = sys.close_fd(tmp_fd);
            pw_error(
                program_name,
                orig_file,
                Some(&editor),
                Some(errno),
                Some(&tmp_file),
                Some(lock_fd),
                sys,
            );
            return Err(1);
        }
    }

    let mut end = match sys.fstat_fd(tmp_fd) {
        Ok(st) => st,
        Err(errno) => {
            let _ = sys.close_fd(tmp_fd);
            pw_error(
                program_name,
                orig_file,
                Some(&tmp_file),
                Some(errno),
                Some(&tmp_file),
                Some(lock_fd),
                sys,
            );
            return Err(1);
        }
    };

    if end.nlink == 0 {
        let _ = sys.close_fd(tmp_fd);
        tmp_fd = match sys.open_file_read(&tmp_file) {
            Ok(fd) => fd,
            Err(errno) => {
                let mut msg = b"cannot open ".to_vec();
                msg.extend_from_slice(&tmp_file);
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                let _ = sys.close_fd(lock_fd);
                return Err(1);
            }
        };
        end = match sys.fstat_fd(tmp_fd) {
            Ok(st) => st,
            Err(errno) => {
                let _ = sys.close_fd(tmp_fd);
                pw_error(
                    program_name,
                    orig_file,
                    Some(&tmp_file),
                    Some(errno),
                    Some(&tmp_file),
                    Some(lock_fd),
                    sys,
                );
                return Err(1);
            }
        };
    }

    if begin.mtime_sec == end.mtime_sec {
        emit_stderr(sys, &format_ul_warnx(program_name, b"no changes made"));
        let _ = sys.close_fd(tmp_fd);
        pw_error(
            program_name,
            orig_file,
            None,
            None,
            Some(&tmp_file),
            Some(lock_fd),
            sys,
        );
        return Err(0);
    }

    let mode = if is_shadow { 0o400 } else { 0o644 };
    if let Err(errno) = sys.fchmod_fd(tmp_fd, mode) {
        let _ = sys.close_fd(tmp_fd);
        let _ = sys.unlink(&tmp_file);
        let _ = sys.close_fd(lock_fd);
        let mut msg = b"cannot chmod file: ".to_vec();
        msg.extend_from_slice(orig_file);
        emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
        return Err(1);
    }
    let _ = sys.close_fd(tmp_fd);

    let mut bak = orig_file.to_vec();
    bak.extend_from_slice(b".OLD");
    let _ = sys.unlink(&bak);
    if let Err(errno) = sys.link(orig_file, &bak) {
        let mut msg = orig_file.to_vec();
        msg.extend_from_slice(b": create a link to ");
        msg.extend_from_slice(&bak);
        msg.extend_from_slice(b" failed");
        emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
    }

    if let Err(errno) = sys.rename_noreplace(&tmp_file, orig_file, false) {
        let mut msg = b"cannot write ".to_vec();
        msg.extend_from_slice(orig_file);
        let mut full = format_ul_warn(program_name, &msg, errno);
        let _ = full.pop();
        full.extend_from_slice(b" (your changes are still in ");
        full.extend_from_slice(&tmp_file);
        full.extend_from_slice(b")\n");
        emit_stderr(sys, &full);
        let _ = sys.close_fd(lock_fd);
        return Err(1);
    }

    let _ = sys.unlink(&tmp_file);
    let _ = sys.close_fd(lock_fd);
    Ok(())
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let is_vigr = short_program_name(program_name) == b"vigr";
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
            OptEvent::Option { val, .. } => match val {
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
                _ => return 1,
            },
        }
    }

    let orig_file = if is_vigr { PATH_GROUP } else { PATH_PASSWD };
    if let Err(code) = edit_file(program_name, orig_file, false, sys) {
        return code;
    }

    let shadow_file = if is_vigr { PATH_GSHADOW } else { PATH_SHADOW };
    if sys.euidaccess(shadow_file, 0).is_ok() {
        let msg = if is_vigr {
            b"You are using shadow groups on this system.\n".as_slice()
        } else {
            b"You are using shadow passwords on this system.\n".as_slice()
        };
        let mut prompt = msg.to_vec();
        prompt.extend_from_slice(b"Would you like to edit ");
        prompt.extend_from_slice(shadow_file);
        prompt.extend_from_slice(b" now [y/n]? ");
        let _ = sys.write_stdout(&prompt);
        let _ = sys.flush_stdout();

        let mut buf = [0u8; 80];
        if let Ok(n) = sys.read_stdin(&mut buf) {
            if n > 0 && matches!(buf[0], b'y' | b'Y') {
                if let Err(code) = edit_file(program_name, shadow_file, true, sys) {
                    return code;
                }
            }
        }
    }

    0
}
