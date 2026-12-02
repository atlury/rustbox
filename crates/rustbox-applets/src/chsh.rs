// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::passwd::{PasswdRecord, lookup_passwd_by_name, lookup_passwd_by_uid};
use rustbox_core::util_linux::{format_ul_version, format_ul_warn, format_ul_warnx};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 7] = [
    OptSpec {
        long: "shell",
        short: Some(b's'),
        arg_kind: OptArgKind::Required,
        val: b's' as i32,
    },
    OptSpec {
        long: "list-shells",
        short: Some(b'l'),
        arg_kind: OptArgKind::None,
        val: b'l' as i32,
    },
    OptSpec {
        long: "root",
        short: Some(b'R'),
        arg_kind: OptArgKind::Required,
        val: b'R' as i32,
    },
    OptSpec {
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
    OptSpec {
        long: "",
        short: Some(b'u'),
        arg_kind: OptArgKind::None,
        val: b'u' as i32,
    },
    OptSpec {
        long: "version",
        short: Some(b'V'),
        arg_kind: OptArgKind::None,
        val: b'V' as i32,
    },
    OptSpec {
        long: "",
        short: Some(b'v'),
        arg_kind: OptArgKind::None,
        val: b'v' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] [<username>|<UID>]\n\nChange your login shell.\n\nOptions:\n -s, --shell <shell>  specify login shell\n -l, --list-shells    print list of shells and exit\n\n -h, --help           display this help\n -V, --version        display version\n\nFor more details see chsh(1).\n",
    );
    out
}

fn read_shells_list(sys: &dyn Sys) -> Vec<Vec<u8>> {
    let raw = sys
        .read_file(b"/etc/shells")
        .or_else(|_| sys.read_file(b"/usr/etc/shells"))
        .unwrap_or_default();
    let mut out = Vec::new();
    for line in raw.split(|&b| b == b'\n') {
        let mut s = line;
        while let Some(&b) = s.first() {
            if b == b' ' || b == b'\t' || b == b'\r' {
                s = &s[1..];
            } else {
                break;
            }
        }
        while let Some(&b) = s.last() {
            if b == b' ' || b == b'\t' || b == b'\r' {
                s = &s[..s.len() - 1];
            } else {
                break;
            }
        }
        if s.is_empty() || s[0] == b'#' || s[0] != b'/' {
            continue;
        }
        if let Some(comment) = s.iter().position(|&b| b == b'#') {
            s = &s[..comment];
            while let Some(&b) = s.last() {
                if b == b' ' || b == b'\t' {
                    s = &s[..s.len() - 1];
                } else {
                    break;
                }
            }
        }
        if !s.is_empty() {
            out.push(s.to_vec());
        }
    }
    out
}

fn is_known_shell(shell: &[u8], sys: &dyn Sys) -> bool {
    read_shells_list(sys).iter().any(|entry| entry.as_slice() == shell)
}

fn illegal_passwd_chars(s: &[u8]) -> bool {
    s.iter()
        .any(|&b| matches!(b, b',' | b':' | b'=' | b'"' | b'\n') || b < 0x20 || b == 0x7f)
}

fn lookup_user<'a>(passwd: &'a [u8], spec: &[u8]) -> Option<PasswdRecord<'a>> {
    if let Some(rec) = lookup_passwd_by_name(passwd, spec) {
        return Some(rec);
    }
    if !spec.is_empty() && spec.iter().all(|b| b.is_ascii_digit()) {
        if let Ok(s) = core::str::from_utf8(spec) {
            if let Ok(uid) = s.parse::<u32>() {
                return lookup_passwd_by_uid(passwd, uid);
            }
        }
    }
    None
}

fn read_line_trimmed(sys: &mut dyn Sys) -> Option<Vec<u8>> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match sys.read_stdin(&mut byte) {
            Ok(0) => {
                if line.is_empty() {
                    return None;
                }
                break;
            }
            Ok(_) => {
                line.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            Err(_) => return None,
        }
    }
    let mut start = 0usize;
    while start < line.len()
        && matches!(line[start], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
    {
        start += 1;
    }
    let mut end = line.len();
    while end > start && matches!(line[end - 1], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
        end -= 1;
    }
    if start == end {
        None
    } else {
        Some(line[start..end].to_vec())
    }
}

fn apply_chroot(prog: &[u8], root_dir: &[u8], sys: &mut dyn Sys) -> Result<(), i32> {
    if !root_dir.starts_with(b"/") {
        let msg = format!(
            "{}: invalid chroot path '{}', only absolute paths are supported.\n",
            alloc::string::String::from_utf8_lossy(prog),
            alloc::string::String::from_utf8_lossy(root_dir)
        );
        emit_stderr(sys, msg.as_bytes());
        return Err(3);
    }
    if sys.stat(root_dir, true).is_err() {
        let msg = format!(
            "{}: cannot access chroot directory {}\n",
            alloc::string::String::from_utf8_lossy(prog),
            alloc::string::String::from_utf8_lossy(root_dir)
        );
        emit_stderr(sys, msg.as_bytes());
        return Err(3);
    }
    if sys.chroot_dir(root_dir).is_err() {
        let msg = format!(
            "{}: unable to chroot to directory {}\n",
            alloc::string::String::from_utf8_lossy(prog),
            alloc::string::String::from_utf8_lossy(root_dir)
        );
        emit_stderr(sys, msg.as_bytes());
        return Err(3);
    }
    if sys.chdir(b"/").is_err() {
        let msg = format!(
            "{}: cannot chdir in chroot directory {}\n",
            alloc::string::String::from_utf8_lossy(prog),
            alloc::string::String::from_utf8_lossy(root_dir)
        );
        emit_stderr(sys, msg.as_bytes());
        return Err(3);
    }
    Ok(())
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

    let prog = short_program_name(program_name);
    let mut root_dir: Option<&[u8]> = None;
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
                x if x == b'h' as i32 || x == b'u' as i32 => {
                    let text = help_text(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(code) => code,
                    };
                }
                x if x == b'V' as i32 || x == b'v' as i32 => {
                    let text = format_ul_version(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(code) => code,
                    };
                }
                x if x == b'R' as i32 => {
                    if root_dir.is_some() {
                        let msg = format!(
                            "{}: multiple --root options\n",
                            alloc::string::String::from_utf8_lossy(prog)
                        );
                        emit_stderr(sys, msg.as_bytes());
                        return 3;
                    }
                    root_dir = Some(arg.unwrap_or(b""));
                }
                _ => {}
            },
        }
    }

    if let Some(dir) = root_dir {
        if let Err(rc) = apply_chroot(prog, dir, sys) {
            return rc;
        }
    }

    let mut shell_arg: Option<Vec<u8>> = None;
    for ev in &parsed.events {
        if let OptEvent::Option { val, arg } = *ev {
            match val {
                x if x == b'l' as i32 => {
                    let mut out = Vec::new();
                    for sh in read_shells_list(sys) {
                        out.extend_from_slice(&sh);
                        out.push(b'\n');
                    }
                    return match write_stdout_checked(sys, program_name, &out, 1) {
                        Ok(()) => 0,
                        Err(code) => code,
                    };
                }
                x if x == b's' as i32 => {
                    shell_arg = arg.map(|a| a.to_vec());
                }
                _ => {}
            }
        }
    }

    if parsed.operands.len() > 1 {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"cannot handle multiple usernames"),
        );
        return 1;
    }

    let uid = sys.getuid();
    let passwd_bytes = sys.read_file(b"/etc/passwd").unwrap_or_default();
    let pw = if parsed.operands.is_empty() {
        let Some(rec) = lookup_passwd_by_uid(&passwd_bytes, uid) else {
            let msg = format!("you (user {uid}) don't exist.");
            emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
            return 1;
        };
        rec
    } else {
        let user = parsed.operands[0];
        let Some(rec) = lookup_user(&passwd_bytes, user) else {
            let mut msg = b"user \"".to_vec();
            msg.extend_from_slice(user);
            msg.extend_from_slice(b"\" does not exist.");
            emit_stderr(sys, &format_ul_warnx(program_name, &msg));
            return 1;
        };
        rec
    };

    let (oldshell, nullshell) = if pw.shell.is_empty() {
        (b"/bin/sh".as_slice(), true)
    } else {
        (pw.shell, false)
    };

    if uid != 0 && uid != pw.uid {
        emit_stderr(
            sys,
            &format_ul_warn(
                program_name,
                b"running UID doesn't match UID of user we're altering, shell change denied",
                13,
            ),
        );
        return 1;
    }

    if uid != 0 && !is_known_shell(oldshell, sys) {
        emit_stderr(
            sys,
            &format_ul_warn(
                program_name,
                b"your shell is not in /etc/shells, shell change denied",
                13,
            ),
        );
        return 1;
    }

    let mut header = b"Changing shell for ".to_vec();
    header.extend_from_slice(pw.name);
    header.extend_from_slice(b".\n");
    if let Err(code) = write_stdout_checked(sys, program_name, &header, 1) {
        return code;
    }

    let new_shell = match shell_arg {
        Some(s) => s,
        None => {
            let mut prompt = b"New shell [".to_vec();
            prompt.extend_from_slice(oldshell);
            prompt.extend_from_slice(b"]: ");
            let _ = sys.write_stdout(&prompt);
            let _ = sys.flush_stdout();
            match read_line_trimmed(sys) {
                Some(s) => s,
                None => return 0,
            }
        }
    };

    if !new_shell.starts_with(b"/") {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"shell must be a full path name"),
        );
        return 1;
    }
    if sys.stat(&new_shell, true).is_err() {
        let mut msg = b"\"".to_vec();
        msg.extend_from_slice(&new_shell);
        msg.extend_from_slice(b"\" does not exist");
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        return 1;
    }
    if sys.access_exec(&new_shell).is_err() {
        let mut msg = b"\"".to_vec();
        msg.extend_from_slice(&new_shell);
        msg.extend_from_slice(b"\" is not executable");
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        return 1;
    }
    if illegal_passwd_chars(&new_shell) {
        let mut msg = new_shell.clone();
        msg.extend_from_slice(b": has illegal characters");
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        return 1;
    }
    if !is_known_shell(&new_shell, sys) {
        let mut msg = b"\"".to_vec();
        msg.extend_from_slice(&new_shell);
        msg.extend_from_slice(b"\" is not listed in /etc/shells.\nUse ");
        msg.extend_from_slice(short_program_name(program_name));
        msg.extend_from_slice(b" -l to see list.");
        if uid == 0 {
            let mut w = b"Warning: \"".to_vec();
            w.extend_from_slice(&new_shell);
            w.extend_from_slice(b"\" is not listed in /etc/shells.");
            emit_stderr(sys, &format_ul_warnx(program_name, &w));
        } else {
            emit_stderr(sys, &format_ul_warnx(program_name, &msg));
            return 1;
        }
    }

    if !nullshell && oldshell == new_shell.as_slice() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"Shell not changed."));
        return 0;
    }

    let mut updated = Vec::with_capacity(passwd_bytes.len() + new_shell.len() + 4);
    for (idx, line) in passwd_bytes.split(|&b| b == b'\n').enumerate() {
        if idx > 0 {
            updated.push(b'\n');
        }
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            if &line[..colon] == pw.name {
                if let Some(last_colon) = line.iter().rposition(|&b| b == b':') {
                    updated.extend_from_slice(&line[..=last_colon]);
                    updated.extend_from_slice(&new_shell);
                    continue;
                }
            }
        }
        updated.extend_from_slice(line);
    }

    let tmp_path = b"/etc/passwd.chsh";
    let fd = match sys.open_create_mode(tmp_path, 0o644, true, false) {
        Ok(fd) => fd,
        Err(errno) => {
            emit_stderr(
                sys,
                &format_ul_warn(
                    program_name,
                    b"setpwnam failed\nShell *NOT* changed.  Try again later.",
                    errno,
                ),
            );
            return 1;
        }
    };
    if let Err(errno) = sys.write_fd(fd, &updated) {
        let _ = sys.close_fd(fd);
        let _ = sys.unlink(tmp_path);
        emit_stderr(
            sys,
            &format_ul_warn(
                program_name,
                b"setpwnam failed\nShell *NOT* changed.  Try again later.",
                errno,
            ),
        );
        return 1;
    }
    let _ = sys.close_fd(fd);
    if let Err(errno) = sys.rename_noreplace(tmp_path, b"/etc/passwd", false) {
        let _ = sys.unlink(tmp_path);
        emit_stderr(
            sys,
            &format_ul_warn(
                program_name,
                b"setpwnam failed\nShell *NOT* changed.  Try again later.",
                errno,
            ),
        );
        return 1;
    }

    match write_stdout_checked(sys, program_name, b"Shell changed.\n", 1) {
        Ok(()) => 0,
        Err(code) => code,
    }
}
