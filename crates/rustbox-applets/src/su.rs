// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::{format_error, short_program_name};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::format_ul_version;
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SU_SPECS: [OptSpec<'static>; 13] = [
    OptSpec { long: "command", short: Some(b'c'), arg_kind: OptArgKind::Required, val: b'c' as i32 },
    OptSpec { long: "session-command", short: None, arg_kind: OptArgKind::Required, val: 256 },
    OptSpec { long: "fast", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "login", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "preserve-environment", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
    OptSpec { long: "", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
    OptSpec { long: "pty", short: Some(b'P'), arg_kind: OptArgKind::None, val: b'P' as i32 },
    OptSpec { long: "no-pty", short: Some(b'T'), arg_kind: OptArgKind::None, val: b'T' as i32 },
    OptSpec { long: "shell", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
    OptSpec { long: "group", short: Some(b'g'), arg_kind: OptArgKind::Required, val: b'g' as i32 },
    OptSpec { long: "supp-group", short: Some(b'G'), arg_kind: OptArgKind::Required, val: b'G' as i32 },
    OptSpec { long: "whitelist-environment", short: Some(b'w'), arg_kind: OptArgKind::Required, val: b'w' as i32 },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
];

const EXTRA_VER_SPEC: OptSpec<'static> = OptSpec {
    long: "",
    short: Some(b'V'),
    arg_kind: OptArgKind::None,
    val: b'V' as i32,
};

const USER_OPT_SPEC: OptSpec<'static> = OptSpec {
    long: "user",
    short: Some(b'u'),
    arg_kind: OptArgKind::Required,
    val: b'u' as i32,
};

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

fn format_help_su(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [options] [-] [<user> [<argument>...]]\n\nChange the effective user ID and group ID to that of <user>.\nA mere - implies -l.  If <user> is not given, root is assumed.\n\nOptions:\n -m, -p, --preserve-environment      do not reset environment variables\n -w, --whitelist-environment <list>  don't reset specified variables\n\n -g, --group <group>             specify the primary group\n -G, --supp-group <group>        specify a supplemental group\n\n -, -l, --login                  make the shell a login shell\n -c, --command <command>         pass a single command to the shell with -c\n --session-command <command>     pass a single command to the shell with -c\n                                   and do not create a new session\n -f, --fast                      pass -f to the shell (for csh or tcsh)\n -s, --shell <shell>             run <shell> if /etc/shells allows it\n -P, --pty                       create a new pseudo-terminal\n -T, --no-pty                    do not create a new pseudo-terminal (bad security!)\n\n -h, --help                      display this help\n -V, --version                   display version\n\nFor more details see su(1).\n"
    )
    .into_bytes()
}

fn format_help_runuser(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [options] -u <user> [[--] <command>]\n {p} [options] [-] [<user> [<argument>...]]\n\nRun <command> with the effective user ID and group ID of <user>.  If -u is\nnot given, fall back to su(1)-compatible semantics and execute standard shell.\nThe options -c, -f, -l, and -s are mutually exclusive with -u.\n\nOptions:\n -u, --user <user>               username\n -m, -p, --preserve-environment      do not reset environment variables\n -w, --whitelist-environment <list>  don't reset specified variables\n\n -g, --group <group>             specify the primary group\n -G, --supp-group <group>        specify a supplemental group\n\n -, -l, --login                  make the shell a login shell\n -c, --command <command>         pass a single command to the shell with -c\n --session-command <command>     pass a single command to the shell with -c\n                                   and do not create a new session\n -f, --fast                      pass -f to the shell (for csh or tcsh)\n -s, --shell <shell>             run <shell> if /etc/shells allows it\n -P, --pty                       create a new pseudo-terminal\n -T, --no-pty                    do not create a new pseudo-terminal (bad security!)\n\n -h, --help                      display this help\n -V, --version                   display version\n\n\nFor more details see runuser(1).\n"
    )
    .into_bytes()
}

fn lookup_passwd_user(sys: &dyn Sys, user: &[u8]) -> Option<(u32, u32, Vec<u8>, Vec<u8>)> {
    let data = sys.read_file(b"/etc/passwd").ok()?;
    for line in data.split(|&b| b == b'\n') {
        let f: Vec<&[u8]> = line.split(|&b| b == b':').collect();
        if f.len() >= 7 && f[0] == user {
            let uid = core::str::from_utf8(f[2]).ok()?.parse::<u32>().ok()?;
            let gid = core::str::from_utf8(f[3]).ok()?.parse::<u32>().ok()?;
            let home = if f[5].is_empty() { b"/".to_vec() } else { f[5].to_vec() };
            let sh = if f[6].is_empty() {
                b"/bin/sh".to_vec()
            } else {
                f[6].to_vec()
            };
            return Some((uid, gid, home, sh));
        }
    }
    None
}

fn lookup_group_gid(sys: &dyn Sys, grp: &[u8]) -> Option<u32> {
    if let Ok(s) = core::str::from_utf8(grp) {
        if let Ok(g) = s.parse::<u32>() {
            return Some(g);
        }
    }
    let data = sys.read_file(b"/etc/group").ok()?;
    for line in data.split(|&b| b == b'\n') {
        let f: Vec<&[u8]> = line.split(|&b| b == b':').collect();
        if f.len() >= 3 && f[0] == grp {
            return core::str::from_utf8(f[2]).ok()?.parse::<u32>().ok();
        }
    }
    None
}

fn is_dangerous_env_var(name: &[u8]) -> bool {
    name.starts_with(b"LD_")
        || name.starts_with(b"PYTHON")
        || name.starts_with(b"PERL")
        || matches!(
            name,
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
                | b"PATH"
        )
}

fn is_shell_in_etc_shells(sys: &dyn Sys, shell: &[u8]) -> bool {
    let Ok(data) = sys.read_file(b"/etc/shells") else {
        return true;
    };
    data.split(|&b| b == b'\n').any(|line| {
        let l = line.strip_suffix(b"\r").unwrap_or(line).trim_ascii();
        !l.is_empty() && !l.starts_with(b"#") && l == shell
    })
}

fn build_sanitized_env(
    sys: &dyn Sys,
    uid: u32,
    target_user: &[u8],
    pw_home: &[u8],
    shell: &[u8],
    preserve_env: bool,
    simulate_login: bool,
    whitelist: &[Vec<u8>],
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let default_path = if uid == 0 {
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

    if preserve_env && !simulate_login {
        for (k, v) in sys.env_vars() {
            if !is_dangerous_env_var(&k) {
                set_kv(&mut pairs, &k, &v);
            }
        }
        set_kv(&mut pairs, b"PATH", default_path);
    } else {
        set_kv(&mut pairs, b"HOME", pw_home);
        set_kv(&mut pairs, b"SHELL", shell);
        set_kv(&mut pairs, b"USER", target_user);
        set_kv(&mut pairs, b"LOGNAME", target_user);
        set_kv(&mut pairs, b"PATH", default_path);
        if let Some(term) = sys.env_var(b"TERM") {
            set_kv(&mut pairs, b"TERM", &term);
        }
        for wkey in whitelist {
            if !is_dangerous_env_var(wkey) {
                if let Some(val) = sys.env_var(wkey) {
                    set_kv(&mut pairs, wkey, &val);
                }
            }
        }
    }
    pairs
}

pub fn run_common(program_name: &[u8], args: &[&[u8]], is_runuser: bool, sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let mut specs = Vec::with_capacity(SU_SPECS.len() + 2);
    specs.extend_from_slice(&SU_SPECS);
    specs.push(EXTRA_VER_SPEC);
    if is_runuser {
        specs.push(USER_OPT_SPEC);
    }

    let parsed = match parse_getopt_long(
        prog,
        args,
        &specs,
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

    let mut command: Option<Vec<u8>> = None;
    let mut fast = false;
    let mut simulate_login = false;
    let mut preserve_env = false;
    let mut whitelist_env: Vec<Vec<u8>> = Vec::new();
    let mut shell_opt: Option<Vec<u8>> = None;
    let mut user_opt: Option<Vec<u8>> = None;
    let mut prim_gid: Option<u32> = None;
    let mut supp_gids: Vec<u32> = Vec::new();

    for ev in parsed.events {
        match ev {
            OptEvent::Help => {
                let h = if is_runuser {
                    format_help_runuser(prog)
                } else {
                    format_help_su(prog)
                };
                return emit_out(sys, prog, &h);
            }
            OptEvent::Version => {
                let v = format_ul_version(prog);
                return emit_out(sys, prog, &v);
            }
            OptEvent::Option { val, arg } => match val {
                99 | 256 => command = arg.map(|a| a.to_vec()),
                102 => fast = true,
                108 => simulate_login = true,
                112 | 109 => preserve_env = true,
                119 => {
                    if let Some(a) = arg {
                        for tok in a.split(|&b| b == b',').filter(|t| !t.is_empty()) {
                            whitelist_env.push(tok.to_vec());
                        }
                    }
                }
                80 | 84 => {} // -P/--pty, -T/--no-pty
                115 => shell_opt = arg.map(|a| a.to_vec()),
                117 => user_opt = arg.map(|a| a.to_vec()),
                103 => match arg.and_then(|g| lookup_group_gid(sys, g)) {
                    Some(gid) => prim_gid = Some(gid),
                    None => {
                        let msg = format!(
                            "{}: group {} does not exist\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(arg.unwrap_or(b""))
                        );
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                },
                71 => match arg.and_then(|g| lookup_group_gid(sys, g)) {
                    Some(gid) => supp_gids.push(gid),
                    None => {
                        let msg = format!(
                            "{}: group {} does not exist\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(arg.unwrap_or(b""))
                        );
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                },
                104 => {
                    let h = if is_runuser {
                        format_help_runuser(prog)
                    } else {
                        format_help_su(prog)
                    };
                    return emit_out(sys, prog, &h);
                }
                86 => {
                    let v = format_ul_version(prog);
                    return emit_out(sys, prog, &v);
                }
                _ => {}
            },
        }
    }

    let caller_uid = sys.getuid();
    if is_runuser && caller_uid != 0 {
        let msg = format!("{}: may not be used by non-root users\n", String::from_utf8_lossy(prog));
        let _ = emit_stderr(sys, msg.as_bytes());
        return 1;
    }

    let mut op_idx = 0usize;
    let target_user: Vec<u8>;
    let direct_cmd = is_runuser && user_opt.is_some();
    if let Some(u) = user_opt {
        target_user = u;
    } else {
        if parsed.operands.get(op_idx).copied() == Some(b"-") {
            simulate_login = true;
            op_idx += 1;
        }
        if let Some(u) = parsed.operands.get(op_idx) {
            target_user = u.to_vec();
            op_idx += 1;
        } else {
            target_user = b"root".to_vec();
        }
    }

    if !is_runuser && caller_uid != 0 && (prim_gid.is_some() || !supp_gids.is_empty()) {
        let msg = format!(
            "{}: only root can specify alternative groups\n",
            String::from_utf8_lossy(prog)
        );
        let _ = emit_stderr(sys, msg.as_bytes());
        return 1;
    }

    let Some((uid, pw_gid, pw_home, pw_shell)) = lookup_passwd_user(sys, &target_user) else {
        let msg = format!(
            "{}: user {} does not exist or the user entry does not contain all the required fields\n",
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(&target_user)
        );
        let _ = emit_stderr(sys, msg.as_bytes());
        return 1;
    };

    if !is_runuser && caller_uid != 0 {
        if crate::shadow::authenticate_local_user(sys, None, &target_user, b"Password: ").is_err() {
            let msg = format!("{}: Authentication failure\n", String::from_utf8_lossy(prog));
            let _ = emit_stderr(sys, msg.as_bytes());
            return 1;
        }
    }

    let gid = prim_gid.unwrap_or(pw_gid);
    let target_groups = if !supp_gids.is_empty() {
        supp_gids
    } else {
        match crate::shadow::collect_user_supp_gids(sys, None, &target_user, gid) {
            Ok(gs) => gs,
            Err(()) => {
                let msg = format!("{}: failed to initialize groups\n", String::from_utf8_lossy(prog));
                let _ = emit_stderr(sys, msg.as_bytes());
                return 1;
            }
        }
    };

    if let Err(e) = sys.setgroups(&target_groups) {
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

    if simulate_login {
        let _ = sys.chdir(&pw_home);
    }

    let target_shell = if let Some(ref s) = shell_opt {
        if caller_uid != 0 && !is_shell_in_etc_shells(sys, &pw_shell) {
            pw_shell.clone()
        } else {
            s.clone()
        }
    } else {
        pw_shell.clone()
    };
    let eff_preserve = if caller_uid != 0 && !is_shell_in_etc_shells(sys, &pw_shell) {
        false
    } else {
        preserve_env
    };
    let env_list = build_sanitized_env(
        sys,
        uid,
        &target_user,
        &pw_home,
        &target_shell,
        eff_preserve,
        simulate_login,
        &whitelist_env,
    );
    let env_refs: Vec<(&[u8], &[u8])> = env_list
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_slice()))
        .collect();

    if direct_cmd && command.is_none() {
        let cmd_args = &parsed.operands[op_idx..];
        if cmd_args.is_empty() {
            return 0;
        }
        return match sys.fork_exec_wait_ns(cmd_args[0], cmd_args, Some(&env_refs)) {
            Ok(rc) => rc,
            Err((_, e)) => {
                let msg = format_error(prog, Some(e), cmd_args[0]);
                let _ = emit_stderr(sys, &msg);
                if e == 2 { 127 } else { 126 }
            }
        };
    }

    let shell = target_shell;
    let base = shell.rsplit(|&b| b == b'/').next().unwrap_or(&shell);
    let mut arg0 = Vec::with_capacity(base.len() + 1);
    if simulate_login {
        arg0.push(b'-');
    }
    arg0.extend_from_slice(base);

    let mut argv: Vec<&[u8]> = Vec::new();
    argv.push(&arg0);
    if fast {
        argv.push(b"-f");
    }
    if let Some(ref cmd) = command {
        argv.push(b"-c");
        argv.push(cmd.as_slice());
    }
    for extra in &parsed.operands[op_idx..] {
        argv.push(extra);
    }

    match sys.fork_exec_wait_ns(&shell, &argv, Some(&env_refs)) {
        Ok(rc) => rc,
        Err((_, e)) => {
            let msg = format_error(prog, Some(e), &shell);
            let _ = emit_stderr(sys, &msg);
            if e == 2 { 127 } else { 126 }
        }
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_common(program_name, args, false, sys)
}
