// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_errexec, format_ul_exclusive_err, format_ul_version, format_ul_warn,
    format_ul_warnx, parse_ul_pid_str, parse_ul_s64_range_or_err, parse_ul_u64_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const CLONE_NEWNS: i32 = 0x0002_0000;
const CLONE_NEWCGROUP: i32 = 0x0200_0000;
const CLONE_NEWUTS: i32 = 0x0400_0000;
const CLONE_NEWIPC: i32 = 0x0800_0000;
const CLONE_NEWUSER: i32 = 0x1000_0000;
const CLONE_NEWPID: i32 = 0x2000_0000;
const CLONE_NEWNET: i32 = 0x4000_0000;
const CLONE_NEWTIME: i32 = 0x0000_0080;

#[derive(Clone, Copy)]
struct NsSlot {
    nstype: i32,
    proc_name: &'static [u8],
    enabled: bool,
    fd: i32,
}

fn usage(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(rustbox_core::diag::short_program_name(program_name))
        .unwrap_or("nsenter");
    format!(
        concat!(
            "\nUsage:\n",
            " {prog} [options] [<program> [<argument>...]]\n\n",
            "Run a program with namespaces of other processes.\n\n",
            "Options:\n",
            " -a, --all                     enter all namespaces\n",
            " -t, --target <PID>            target process to get namespaces from\n",
            " -m, --mount[=<file>|=:<nsid>] enter mount namespace\n",
            " -u, --uts[=<file>|=:<nsid>]   enter UTS namespace (hostname etc)\n",
            " -i, --ipc[=<file>|=:<nsid>]   enter System V IPC namespace\n",
            " -n, --net[=<file>|=:<nsid>]   enter network namespace\n",
            " -N, --net-socket <fd>         enter socket's network namespace (needs --target)\n",
            " -p, --pid[=<file>|=:<nsid>]   enter pid namespace\n",
            " -C, --cgroup[=<file>|=:<nsid>]  enter cgroup namespace\n",
            " -U, --user[=<file>|=:<nsid>]  enter user namespace\n",
            "     --user-parent             enter parent user namespace\n",
            " -T, --time[=<file>|=:<nsid>]  enter time namespace\n",
            " -S, --setuid[=<uid>]          set uid in entered namespace\n",
            " -G, --setgid[=<gid>]          set gid in entered namespace\n",
            "     --preserve-credentials    do not touch uids or gids\n",
            "     --keep-caps               retain capabilities granted in user namespaces\n",
            " -r, --root[=<dir>]            set the root directory\n",
            " -w, --wd[=<dir>]              set the working directory\n",
            " -W, --wdns <dir>              set the working directory in namespace\n",
            " -e, --env                     inherit environment variables from target process\n",
            " -F, --no-fork                 do not fork before exec'ing <program>\n",
            " -c, --join-cgroup             join the cgroup of the target process\n\n",
            " -h, --help                    display this help\n",
            " -V, --version                 display version\n\n",
            "For more details see nsenter(1).\n"
        ),
        prog = prog
    )
    .into_bytes()
}

fn open_target_fd(
    program_name: &[u8],
    sys: &mut dyn Sys,
    target_pid: i32,
    rel: &[u8],
    explicit_path: Option<&[u8]>,
) -> Result<i32, i32> {
    let path: Vec<u8> = match explicit_path {
        Some(p) => p.to_vec(),
        None => {
            if target_pid == 0 {
                emit_stderr(sys, &format_ul_warnx(program_name, b"no target PID specified"));
                return Err(1);
            }
            let mut v = format!("/proc/{target_pid}/").into_bytes();
            v.extend_from_slice(rel);
            v
        }
    };
    match sys.open_ro_flags(&path, false) {
        Ok(fd) => Ok(fd),
        Err(e) => {
            let mut msg = b"cannot open ".to_vec();
            msg.extend_from_slice(&path);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, e));
            Err(1)
        }
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const OPT_PRESERVE_CRED: i32 = 256;
    const OPT_KEEPCAPS: i32 = 257;
    const OPT_USER_PARENT: i32 = 258;

    let specs = [
        OptSpec { long: "all", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
        OptSpec { long: "target", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
        OptSpec { long: "mount", short: Some(b'm'), arg_kind: OptArgKind::Optional, val: b'm' as i32 },
        OptSpec { long: "uts", short: Some(b'u'), arg_kind: OptArgKind::Optional, val: b'u' as i32 },
        OptSpec { long: "ipc", short: Some(b'i'), arg_kind: OptArgKind::Optional, val: b'i' as i32 },
        OptSpec { long: "net", short: Some(b'n'), arg_kind: OptArgKind::Optional, val: b'n' as i32 },
        OptSpec { long: "net-socket", short: Some(b'N'), arg_kind: OptArgKind::Required, val: b'N' as i32 },
        OptSpec { long: "pid", short: Some(b'p'), arg_kind: OptArgKind::Optional, val: b'p' as i32 },
        OptSpec { long: "cgroup", short: Some(b'C'), arg_kind: OptArgKind::Optional, val: b'C' as i32 },
        OptSpec { long: "user", short: Some(b'U'), arg_kind: OptArgKind::Optional, val: b'U' as i32 },
        OptSpec { long: "user-parent", short: None, arg_kind: OptArgKind::None, val: OPT_USER_PARENT },
        OptSpec { long: "time", short: Some(b'T'), arg_kind: OptArgKind::Optional, val: b'T' as i32 },
        OptSpec { long: "setuid", short: Some(b'S'), arg_kind: OptArgKind::Required, val: b'S' as i32 },
        OptSpec { long: "setgid", short: Some(b'G'), arg_kind: OptArgKind::Required, val: b'G' as i32 },
        OptSpec { long: "preserve-credentials", short: None, arg_kind: OptArgKind::None, val: OPT_PRESERVE_CRED },
        OptSpec { long: "keep-caps", short: None, arg_kind: OptArgKind::None, val: OPT_KEEPCAPS },
        OptSpec { long: "root", short: Some(b'r'), arg_kind: OptArgKind::Optional, val: b'r' as i32 },
        OptSpec { long: "wd", short: Some(b'w'), arg_kind: OptArgKind::Optional, val: b'w' as i32 },
        OptSpec { long: "wdns", short: Some(b'W'), arg_kind: OptArgKind::Optional, val: b'W' as i32 },
        OptSpec { long: "env", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
        OptSpec { long: "no-fork", short: Some(b'F'), arg_kind: OptArgKind::None, val: b'F' as i32 },
        OptSpec { long: "join-cgroup", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    ];

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &specs,
        GetoptMode::StopAtFirstNonOpt,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut ns_slots = [
        NsSlot { nstype: CLONE_NEWUSER, proc_name: b"ns/user", enabled: false, fd: -1 },
        NsSlot { nstype: CLONE_NEWCGROUP, proc_name: b"ns/cgroup", enabled: false, fd: -1 },
        NsSlot { nstype: CLONE_NEWIPC, proc_name: b"ns/ipc", enabled: false, fd: -1 },
        NsSlot { nstype: CLONE_NEWUTS, proc_name: b"ns/uts", enabled: false, fd: -1 },
        NsSlot { nstype: CLONE_NEWNET, proc_name: b"ns/net", enabled: false, fd: -1 },
        NsSlot { nstype: CLONE_NEWPID, proc_name: b"ns/pid", enabled: false, fd: -1 },
        NsSlot { nstype: CLONE_NEWNS, proc_name: b"ns/mnt", enabled: false, fd: -1 },
        NsSlot { nstype: CLONE_NEWTIME, proc_name: b"ns/time", enabled: false, fd: -1 },
    ];

    let mut target_pid: i32 = 0;
    let mut do_all = false;
    let mut do_rd = false;
    let mut do_wd = false;
    let mut root_fd: i32 = -1;
    let mut wd_fd: i32 = -1;
    let mut wdns: Option<Vec<u8>> = None;
    let mut do_fork: i32 = -1;
    let mut do_env = false;
    let mut preserve_cred = false;
    let mut uid: Option<u32> = None;
    let mut gid: Option<u32> = None;
    let mut follow_uid = false;
    let mut follow_gid = false;
    let mut join_cgroup = false;
    let mut net_socket_fd: Option<i32> = None;
    let mut saw_w = false;
    let mut saw_big_w = false;

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                let msg = usage(program_name);
                return if write_stdout_checked(sys, program_name, &msg, 1).is_ok() { 0 } else { 1 };
            }
            OptEvent::Version => {
                let v = format_ul_version(program_name);
                return if write_stdout_checked(sys, program_name, &v, 1).is_ok() { 0 } else { 1 };
            }
            OptEvent::Option { val, arg } => {
                let v = *val;
                if v == b'h' as i32 {
                    let msg = usage(program_name);
                    return if write_stdout_checked(sys, program_name, &msg, 1).is_ok() { 0 } else { 1 };
                } else if v == b'V' as i32 {
                    let vmsg = format_ul_version(program_name);
                    return if write_stdout_checked(sys, program_name, &vmsg, 1).is_ok() { 0 } else { 1 };
                } else if v == b'a' as i32 {
                    do_all = true;
                } else if v == b'c' as i32 {
                    join_cgroup = true;
                } else if v == b't' as i32 {
                    match parse_ul_pid_str(arg.as_deref().unwrap_or(b""), false, false) {
                        Ok((pid, _)) => target_pid = pid,
                        Err(_) => {
                            emit_stderr(sys, &format_ul_warnx(program_name, b"invalid PID argument"));
                            return 1;
                        }
                    }
                } else if let Some(slot_type) = match v {
                    x if x == b'U' as i32 => Some(CLONE_NEWUSER),
                    x if x == b'C' as i32 => Some(CLONE_NEWCGROUP),
                    x if x == b'i' as i32 => Some(CLONE_NEWIPC),
                    x if x == b'u' as i32 => Some(CLONE_NEWUTS),
                    x if x == b'n' as i32 => Some(CLONE_NEWNET),
                    x if x == b'p' as i32 => Some(CLONE_NEWPID),
                    x if x == b'm' as i32 => Some(CLONE_NEWNS),
                    x if x == b'T' as i32 => Some(CLONE_NEWTIME),
                    _ => None,
                } {
                    if let Some(slot) = ns_slots.iter_mut().find(|s| s.nstype == slot_type) {
                        slot.enabled = true;
                        if let Some(raw) = arg.as_deref() {
                            let path = raw.strip_prefix(b"=").unwrap_or(raw);
                            if !path.is_empty() {
                                match open_target_fd(program_name, sys, target_pid, slot.proc_name, Some(path)) {
                                    Ok(fd) => {
                                        if slot.fd >= 0 {
                                            let _ = sys.close_fd(slot.fd);
                                        }
                                        slot.fd = fd;
                                    }
                                    Err(rc) => return rc,
                                }
                            }
                        }
                    }
                } else if v == b'N' as i32 {
                    match parse_ul_s64_range_or_err(program_name, arg.as_deref().unwrap_or(b""), b"failed to parse file descriptor", 0, i32::MAX as i64) {
                        Ok(fd_val) => net_socket_fd = Some(fd_val as i32),
                        Err(m) => {
                            emit_stderr(sys, &m);
                            return 1;
                        }
                    }
                } else if v == b'r' as i32 {
                    if let Some(raw) = arg.as_deref() {
                        let path = raw.strip_prefix(b"=").unwrap_or(raw);
                        match open_target_fd(program_name, sys, target_pid, b"root", Some(path)) {
                            Ok(fd) => {
                                if root_fd >= 0 {
                                    let _ = sys.close_fd(root_fd);
                                }
                                root_fd = fd;
                            }
                            Err(rc) => return rc,
                        }
                    } else {
                        do_rd = true;
                    }
                } else if v == b'w' as i32 {
                    if saw_big_w {
                        emit_stderr(sys, &format_ul_exclusive_err(program_name, b"wdns", b"wd"));
                        return 1;
                    }
                    saw_w = true;
                    if let Some(raw) = arg.as_deref() {
                        let path = raw.strip_prefix(b"=").unwrap_or(raw);
                        match open_target_fd(program_name, sys, target_pid, b"cwd", Some(path)) {
                            Ok(fd) => {
                                if wd_fd >= 0 {
                                    let _ = sys.close_fd(wd_fd);
                                }
                                wd_fd = fd;
                            }
                            Err(rc) => return rc,
                        }
                    } else {
                        do_wd = true;
                    }
                } else if v == b'W' as i32 {
                    if saw_w {
                        emit_stderr(sys, &format_ul_exclusive_err(program_name, b"wdns", b"wd"));
                        return 1;
                    }
                    saw_big_w = true;
                    if let Some(raw) = arg.as_deref() {
                        let path = raw.strip_prefix(b"=").unwrap_or(raw);
                        wdns = Some(path.to_vec());
                    }
                } else if v == b'S' as i32 {
                    let s = arg.as_deref().unwrap_or(b"");
                    if s == b"follow" {
                        follow_uid = true;
                    } else {
                        match parse_ul_u64_or_err(program_name, s, b"failed to parse uid") {
                            Ok(val) if val <= u32::MAX as u64 => uid = Some(val as u32),
                            Ok(_) => {
                                emit_stderr(sys, &format_ul_warn(program_name, b"failed to parse uid", 34));
                                return 1;
                            }
                            Err(m) => {
                                emit_stderr(sys, &m);
                                return 1;
                            }
                        }
                    }
                } else if v == b'G' as i32 {
                    let s = arg.as_deref().unwrap_or(b"");
                    if s == b"follow" {
                        follow_gid = true;
                    } else {
                        match parse_ul_u64_or_err(program_name, s, b"failed to parse gid") {
                            Ok(val) if val <= u32::MAX as u64 => gid = Some(val as u32),
                            Ok(_) => {
                                emit_stderr(sys, &format_ul_warn(program_name, b"failed to parse gid", 34));
                                return 1;
                            }
                            Err(m) => {
                                emit_stderr(sys, &m);
                                return 1;
                            }
                        }
                    }
                } else if v == b'F' as i32 {
                    do_fork = 0;
                } else if v == b'e' as i32 {
                    do_env = true;
                } else if v == OPT_PRESERVE_CRED {
                    preserve_cred = true;
                }
            }
        }
    }

    if do_all {
        if target_pid == 0 {
            emit_stderr(sys, &format_ul_warnx(program_name, b"no target PID specified"));
            return 1;
        }
        let my_pid = sys.getpid();
        for slot in &mut ns_slots {
            if slot.enabled {
                continue;
            }
            let my_path = format!("/proc/{my_pid}/{}", core::str::from_utf8(slot.proc_name).unwrap_or(""));
            if sys.stat(my_path.as_bytes(), true).is_err() {
                continue;
            }
            if slot.nstype == CLONE_NEWUSER {
                let tgt_path = format!("/proc/{target_pid}/{}", core::str::from_utf8(slot.proc_name).unwrap_or(""));
                if let (Ok(mst), Ok(tst)) = (sys.stat(my_path.as_bytes(), true), sys.stat(tgt_path.as_bytes(), true)) {
                    if mst.ino == tst.ino {
                        continue;
                    }
                }
            }
            match open_target_fd(program_name, sys, target_pid, slot.proc_name, None) {
                Ok(fd) => {
                    slot.enabled = true;
                    slot.fd = fd;
                }
                Err(rc) => return rc,
            }
        }
    }

    let need_target_ns = ns_slots.iter().any(|s| s.enabled && s.fd < 0);
    if need_target_ns {
        if target_pid == 0 {
            emit_stderr(sys, &format_ul_warnx(program_name, b"no target PID specified"));
            return 1;
        }
        for slot in &mut ns_slots {
            if slot.enabled && slot.fd < 0 {
                match open_target_fd(program_name, sys, target_pid, slot.proc_name, None) {
                    Ok(fd) => slot.fd = fd,
                    Err(rc) => return rc,
                }
            }
        }
    }

    if do_rd {
        match open_target_fd(program_name, sys, target_pid, b"root", None) {
            Ok(fd) => root_fd = fd,
            Err(rc) => return rc,
        }
    }
    if do_wd {
        match open_target_fd(program_name, sys, target_pid, b"cwd", None) {
            Ok(fd) => wd_fd = fd,
            Err(rc) => return rc,
        }
    }
    if follow_uid || follow_gid {
        if target_pid == 0 {
            emit_stderr(sys, &format_ul_warnx(program_name, b"no target PID specified"));
            return 1;
        }
        let p = format!("/proc/{target_pid}/");
        match sys.stat(p.as_bytes(), true) {
            Ok(st) => {
                if follow_uid {
                    uid = Some(st.uid);
                }
                if follow_gid {
                    gid = Some(st.gid);
                }
            }
            Err(e) => {
                emit_stderr(
                    sys,
                    &format_ul_warn(program_name, b"cannot stat target process for follow uid/gid", e),
                );
                return 1;
            }
        }
    }

    // Read target environment BEFORE calling setns()/chroot() so host /proc/<pid>/environ is accessible.
    let mut env_pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut use_custom_env = false;
    if do_env {
        if target_pid == 0 {
            emit_stderr(sys, &format_ul_warnx(program_name, b"no target PID specified"));
            return 1;
        }
        let ep = format!("/proc/{target_pid}/environ");
        match sys.read_file(ep.as_bytes()) {
            Ok(raw) => {
                use_custom_env = true;
                for entry in raw.split(|&b| b == 0) {
                    if let Some(eq) = entry.iter().position(|&b| b == b'=') {
                        env_pairs.push((entry[..eq].to_vec(), entry[eq + 1..].to_vec()));
                    }
                }
            }
            Err(e) => {
                emit_stderr(
                    sys,
                    &format_ul_warn(program_name, b"cannot read target environment", e),
                );
                return 1;
            }
        }
    }

    // Handle --net-socket (-N) fail-closed before namespace dispatch (N32).
    if let Some(sfd) = net_socket_fd {
        if target_pid != 0 {
            emit_stderr(
                sys,
                &format_ul_warnx(
                    program_name,
                    b"--net-socket with --target PID requires pidfd_getfd (not supported)",
                ),
            );
            return 1;
        }
        const SIOCGSKNS: u64 = 0x894c;
        match sys.ioctl_val(sfd, SIOCGSKNS, 0) {
            Ok(ns_fd) if ns_fd >= 0 => {
                if let Some(slot) = ns_slots.iter_mut().find(|s| s.nstype == CLONE_NEWNET) {
                    if slot.fd >= 0 {
                        let _ = sys.close_fd(slot.fd);
                    }
                    slot.enabled = true;
                    slot.fd = ns_fd;
                }
            }
            Ok(_) => {
                emit_stderr(
                    sys,
                    &format_ul_warnx(program_name, b"cannot determine socket network namespace"),
                );
                return 1;
            }
            Err(e) => {
                emit_stderr(
                    sys,
                    &format_ul_warn(program_name, b"SIOCGSKNS failed for --net-socket", e),
                );
                return 1;
            }
        }
    }

    // Open target cgroup.procs BEFORE setns()/chroot() when --join-cgroup (-c) is requested (N31).
    let mut cgroup_procs_fd: i32 = -1;
    if join_cgroup {
        if target_pid == 0 {
            emit_stderr(
                sys,
                &format_ul_warnx(program_name, b"--join-cgroup requires --target PID"),
            );
            return 1;
        }
        let cg_proc_path = format!("/proc/{target_pid}/cgroup");
        let raw_cg = match sys.read_file(cg_proc_path.as_bytes()) {
            Ok(d) => d,
            Err(e) => {
                emit_stderr(
                    sys,
                    &format_ul_warn(program_name, b"cannot read target cgroup", e),
                );
                return 1;
            }
        };
        let mut cg_rel: Option<Vec<u8>> = None;
        for line in raw_cg.split(|&b| b == b'\n') {
            if let Some(rest) = line.strip_prefix(b"0::") {
                let p = rest.strip_suffix(b"\r").unwrap_or(rest);
                if p.starts_with(b"/") && !p.split(|&b| b == b'/').any(|c| c == b"..") {
                    cg_rel = Some(p.to_vec());
                    break;
                }
            }
        }
        let Some(rel) = cg_rel else {
            emit_stderr(
                sys,
                &format_ul_warnx(
                    program_name,
                    b"cannot join cgroup: target process is not in a unified cgroup v2 hierarchy",
                ),
            );
            return 1;
        };
        let mut cg_procs_path = b"/sys/fs/cgroup".to_vec();
        if rel != b"/" {
            cg_procs_path.extend_from_slice(&rel);
        }
        cg_procs_path.extend_from_slice(b"/cgroup.procs");
        match sys.open_wr_only_existing(&cg_procs_path) {
            Ok(fd) => cgroup_procs_fd = fd,
            Err(e) => {
                emit_stderr(
                    sys,
                    &format_ul_warn(program_name, b"cannot open target cgroup.procs", e),
                );
                return 1;
            }
        }
    }

    let namespaces: i32 = ns_slots.iter().filter(|s| s.enabled).fold(0, |a, s| a | s.nstype);
    if namespaces == 0 && cgroup_procs_fd < 0 {
        emit_stderr(sys, &format_ul_warnx(program_name, b"no namespace specified"));
        return 1;
    }

    if (namespaces & CLONE_NEWPID) != 0 && do_fork == -1 {
        do_fork = 1;
    }

    let mut setgroups_nerrs = false;
    if (namespaces & CLONE_NEWUSER) != 0 && !preserve_cred {
        if uid.is_none() {
            uid = Some(0);
        }
        if gid.is_none() {
            gid = Some(0);
        }
        if sys.setgroups(&[]).is_err() {
            setgroups_nerrs = true;
        }
    }

    // Two-pass namespace entry: non-user first (ignore errors), then remaining (report errors).
    for slot in &mut ns_slots {
        if slot.enabled && slot.fd >= 0 && slot.nstype != CLONE_NEWUSER {
            if sys.setns_fd(slot.fd, slot.nstype).is_ok() {
                let _ = sys.close_fd(slot.fd);
                slot.fd = -1;
                slot.enabled = false;
            }
        }
    }
    for slot in &mut ns_slots {
        if slot.enabled && slot.fd >= 0 {
            if let Err(e) = sys.setns_fd(slot.fd, slot.nstype) {
                let mut msg = b"reassociate to namespace '".to_vec();
                msg.extend_from_slice(slot.proc_name);
                msg.push(b'\'');
                emit_stderr(sys, &format_ul_warn(program_name, &msg, e));
                return 1;
            }
            let _ = sys.close_fd(slot.fd);
            slot.fd = -1;
            slot.enabled = false;
        }
    }

    if cgroup_procs_fd >= 0 {
        let pid_line = format!("{}\n", sys.getpid());
        let wr = sys.write_fd(cgroup_procs_fd, pid_line.as_bytes());
        let cl = sys.close_fd(cgroup_procs_fd);
        if let Err(e) = wr.and(cl) {
            emit_stderr(
                sys,
                &format_ul_warn(program_name, b"cannot write PID to target cgroup.procs", e),
            );
            return 1;
        }
    }

    if root_fd >= 0 && wd_fd < 0 && wdns.is_none() {
        wd_fd = sys.open_ro_flags(b".", false).unwrap_or(-1);
    }
    if root_fd >= 0 {
        if let Err(e) = sys.fchdir_fd(root_fd) {
            emit_stderr(sys, &format_ul_warn(program_name, b"change directory by root file descriptor failed", e));
            return 1;
        }
        if let Err(e) = sys.chroot_dir(b".") {
            emit_stderr(sys, &format_ul_warn(program_name, b"chroot failed", e));
            return 1;
        }
        if let Err(e) = sys.chdir(b"/") {
            emit_stderr(sys, &format_ul_warn(program_name, b"cannot change directory to /", e));
            return 1;
        }
        let _ = sys.close_fd(root_fd);
    }
    if let Some(ref w) = wdns {
        wd_fd = match sys.open_ro_flags(w, false) {
            Ok(fd) => fd,
            Err(e) => {
                emit_stderr(sys, &format_ul_warn(program_name, b"cannot open current working directory", e));
                return 1;
            }
        };
    }
    if wd_fd >= 0 {
        if let Err(e) = sys.fchdir_fd(wd_fd) {
            emit_stderr(sys, &format_ul_warn(program_name, b"change directory by working directory file descriptor failed", e));
            return 1;
        }
        let _ = sys.close_fd(wd_fd);
    }

    let mut cleared_groups = false;
    if (gid.is_some() || uid.is_some()) && !preserve_cred {
        if let Err(e) = sys.setgroups(&[]) {
            if (namespaces & CLONE_NEWUSER) == 0 || setgroups_nerrs {
                emit_stderr(sys, &format_ul_warn(program_name, b"setgroups failed", e));
                return 1;
            }
        } else {
            cleared_groups = true;
        }
    }
    let _ = cleared_groups;
    if let Some(g) = gid {
        if let Err(e) = sys.setgid(g) {
            emit_stderr(sys, &format_ul_warn(program_name, b"setgid() failed", e));
            return 1;
        }
    }
    if let Some(u) = uid {
        if let Err(e) = sys.setuid(u) {
            emit_stderr(sys, &format_ul_warn(program_name, b"setuid() failed", e));
            return 1;
        }
    }

    let prog_vec: Vec<u8>;
    let mut argv_refs: Vec<&[u8]> = Vec::new();
    if let Some(&first) = parsed.operands.first() {
        prog_vec = first.to_vec();
        for &op in &parsed.operands {
            argv_refs.push(op);
        }
    } else {
        prog_vec = sys.env_var(b"SHELL").unwrap_or_else(|| b"/bin/sh".to_vec());
        argv_refs.push(prog_vec.as_slice());
    }

    let env_refs: Vec<(&[u8], &[u8])> = env_pairs
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_slice()))
        .collect();

    if do_fork == 1 {
        match sys.fork_exec_wait_ns(
            &prog_vec,
            &argv_refs,
            if use_custom_env { Some(&env_refs) } else { None },
        ) {
            Ok(rc) => return rc,
            Err((_, rc)) => return rc,
        }
    }

    let errno = if use_custom_env {
        sys.execvp_env_full(&prog_vec, &argv_refs, &env_refs, &[], &[], &[])
    } else {
        sys.execvp(&prog_vec, &argv_refs)
    };
    let (status, msg) = format_ul_errexec(program_name, &prog_vec, errno);
    emit_stderr(sys, &msg);
    status
}
