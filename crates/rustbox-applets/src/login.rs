// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::{format_error, short_program_name};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::format_ul_version;
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 6] = [
    OptSpec { long: "", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
    OptSpec { long: "", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::Required, val: b'h' as i32 },
    OptSpec { long: "", short: Some(b'H'), arg_kind: OptArgKind::None, val: b'H' as i32 },
    OptSpec { long: "shell", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
    OptSpec { long: "", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
];

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [-p] [-s <shell>] [-h <host>] [-H] [[-f] <username|UID>]\n\nBegin a session on the system.\n\nOptions:\n -p                  do not destroy the environment\n -f                  skip a login authentication\n -h <host>           hostname to be used for utmp logging\n -H                  suppress hostname in the login prompt\n -s, --shell <path>  define the shell to log in to\n     --help          display this help\n -V, --version       display version\n\nFor more details see login(1).\n"
    )
    .into_bytes()
}

fn lookup_user_record(sys: &dyn Sys, user_or_uid: &[u8]) -> Option<(Vec<u8>, u32, u32, Vec<u8>, Vec<u8>)> {
    let data = sys.read_file(b"/etc/passwd").ok()?;
    for line in data.split(|&b| b == b'\n') {
        let f: Vec<&[u8]> = line.split(|&b| b == b':').collect();
        if f.len() >= 7 && f[0] == user_or_uid {
            let uid = core::str::from_utf8(f[2]).ok()?.parse::<u32>().ok()?;
            let gid = core::str::from_utf8(f[3]).ok()?.parse::<u32>().ok()?;
            let home = if f[5].is_empty() { b"/".to_vec() } else { f[5].to_vec() };
            let sh = if f[6].is_empty() { b"/bin/sh".to_vec() } else { f[6].to_vec() };
            return Some((f[0].to_vec(), uid, gid, home, sh));
        }
    }
    if let Ok(s) = core::str::from_utf8(user_or_uid) {
        if let Ok(req_uid) = s.parse::<u32>() {
            if let Some((name, gid, home, sh)) = crate::shadow::lookup_passwd_uid_entry(sys, None, req_uid) {
                return Some((name, req_uid, gid, home, sh));
            }
        }
    }
    None
}

fn read_login_username(sys: &mut dyn Sys) -> Option<Vec<u8>> {
    let _ = emit_stderr(sys, b"login: ");
    let mut name = Vec::new();
    let mut b = [0u8; 1];
    loop {
        match sys.read_stdin(&mut b) {
            Ok(0) => break,
            Ok(_) => {
                if b[0] == b'\n' || b[0] == b'\r' {
                    break;
                }
                if name.len() < 256 {
                    name.push(b[0]);
                }
            }
            Err(_) => return None,
        }
    }
    let trimmed = name.trim_ascii().to_vec();
    if trimmed.is_empty() { None } else { Some(trimmed) }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let parsed = match parse_getopt_long(
        prog,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            let _ = emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut shell_override: Option<Vec<u8>> = None;
    let mut preauth_f = false;
    let mut preserve_env = false;
    for ev in parsed.events {
        match ev {
            OptEvent::Help => {
                let h = format_help(prog);
                return emit_out(sys, prog, &h);
            }
            OptEvent::Version => {
                let v = format_ul_version(prog);
                return emit_out(sys, prog, &v);
            }
            OptEvent::Option { val, arg } => match val {
                112 => preserve_env = true,
                102 => preauth_f = true,
                115 => shell_override = arg.map(|a| a.to_vec()),
                86 => {
                    let v = format_ul_version(prog);
                    return emit_out(sys, prog, &v);
                }
                _ => {}
            },
        }
    }

    if sys.geteuid() != 0 {
        let msg = format!("{}: permission denied\n", String::from_utf8_lossy(prog));
        let _ = emit_stderr(sys, msg.as_bytes());
        return 1;
    }

    let caller_uid = sys.getuid();
    if (preauth_f || shell_override.is_some()) && caller_uid != 0 {
        let msg = format!("{}: permission denied\n", String::from_utf8_lossy(prog));
        let _ = emit_stderr(sys, msg.as_bytes());
        return 1;
    }

    let username = match parsed.operands.first() {
        Some(u) if !u.is_empty() => u.to_vec(),
        _ => match read_login_username(sys) {
            Some(u) => u,
            None => return 1,
        },
    };

    let Some((canon_user, uid, gid, home, pw_shell)) = lookup_user_record(sys, &username) else {
        let _ = emit_stderr(sys, b"Login incorrect\n");
        return 1;
    };

    if uid != 0 {
        if let Ok(nologin) = sys.read_file(b"/etc/nologin") {
            if !nologin.is_empty() {
                let _ = sys.write_stdout(&nologin);
                let _ = sys.flush_stdout();
            } else {
                let _ = emit_stderr(sys, b"System is going down.\n");
            }
            return 1;
        }
    }

    if !(preauth_f && caller_uid == 0) {
        if crate::shadow::authenticate_local_user(sys, None, &canon_user, b"Password: ").is_err() {
            let _ = emit_stderr(sys, b"Login incorrect\n");
            return 1;
        }
    }

    let Ok(supp_gids) = crate::shadow::collect_user_supp_gids(sys, None, &canon_user, gid) else {
        let msg = format!("{}: failed to initialize groups\n", String::from_utf8_lossy(prog));
        let _ = emit_stderr(sys, msg.as_bytes());
        return 1;
    };

    if let Err(e) = sys.setgroups(&supp_gids) {
        let msg = format_error(prog, Some(e), b"setgroups");
        let _ = emit_stderr(sys, &msg);
        return 1;
    }
    if let Err(e) = sys.setresgid_ids(gid, gid, gid) {
        let msg = format_error(prog, Some(e), b"setgid");
        let _ = emit_stderr(sys, &msg);
        return 1;
    }
    if let Err(e) = sys.setresuid_ids(uid, uid, uid) {
        let msg = format_error(prog, Some(e), b"setuid");
        let _ = emit_stderr(sys, &msg);
        return 1;
    }

    if sys.chdir(&home).is_err() && sys.chdir(b"/").is_err() {
        let msg = format!("{}: unable to change directory\n", String::from_utf8_lossy(prog));
        let _ = emit_stderr(sys, msg.as_bytes());
        return 1;
    }

    let sh = shell_override.unwrap_or(pw_shell);
    let base = sh.rsplit(|&b| b == b'/').next().unwrap_or(&sh);
    let mut arg0 = vec![b'-'];
    arg0.extend_from_slice(base);

    let path_val = if uid == 0 {
        b"/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin".as_slice()
    } else {
        b"/usr/local/bin:/bin:/usr/bin".as_slice()
    };
    let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let set_kv = |pairs: &mut Vec<(Vec<u8>, Vec<u8>)>, k: &[u8], v: &[u8]| {
        if let Some(entry) = pairs.iter_mut().find(|(ek, _)| ek.as_slice() == k) {
            entry.1 = v.to_vec();
        } else {
            pairs.push((k.to_vec(), v.to_vec()));
        }
    };
    if preserve_env {
        for (k, v) in sys.env_vars() {
            let dangerous = k.starts_with(b"LD_")
                || k.starts_with(b"PYTHON")
                || k.starts_with(b"PERL")
                || matches!(
                    k.as_slice(),
                    b"GCONV_PATH"
                        | b"GETCONF_DIR"
                        | b"HOSTALIASES"
                        | b"LOCALDOMAIN"
                        | b"LOCPATH"
                        | b"MALLOC_TRACE"
                        | b"NIS_PATH"
                        | b"NLSPATH"
                        | b"RESOLV_HOST_CONF"
                        | b"RES_OPTIONS"
                        | b"TMPDIR"
                        | b"TZDIR"
                        | b"IFS"
                        | b"ENV"
                        | b"BASH_ENV"
                        | b"CDPATH"
                        | b"GLOBIGNORE"
                        | b"SHELLOPTS"
                        | b"BASHOPTS"
                );
            if !dangerous {
                set_kv(&mut pairs, &k, &v);
            }
        }
    }
    set_kv(&mut pairs, b"HOME", &home);
    set_kv(&mut pairs, b"SHELL", &sh);
    set_kv(&mut pairs, b"USER", &canon_user);
    set_kv(&mut pairs, b"LOGNAME", &canon_user);
    set_kv(&mut pairs, b"PATH", path_val);
    if !preserve_env {
        if let Some(term) = sys.env_var(b"TERM") {
            set_kv(&mut pairs, b"TERM", &term);
        }
    }
    let refs: Vec<(&[u8], &[u8])> = pairs
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_slice()))
        .collect();
    let errno = sys.execvp_env_full(&sh, &[&arg0], &refs, &[], &[], &[]);
    let msg = format_error(prog, Some(errno), &sh);
    let _ = emit_stderr(sys, &msg);
    1
}
