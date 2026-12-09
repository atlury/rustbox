// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::{format_error, short_program_name};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{format_ul_version, parse_ul_u64_or_err, unshare_merge_clone};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 31] = [
    OptSpec::opt("mount", b'm'),
    OptSpec::opt("uts", b'u'),
    OptSpec::opt("ipc", b'i'),
    OptSpec::opt("net", b'n'),
    OptSpec::opt("pid", b'p'),
    OptSpec::opt("user", b'U'),
    OptSpec::opt("cgroup", b'C'),
    OptSpec::opt("time", b'T'),
    OptSpec::long_opt("mount-proc", 256),
    OptSpec::long_opt("mount-binfmt", 257),
    OptSpec::req("load-interp", b'l'),
    OptSpec::long_req("propagation", 258),
    OptSpec::req("root", b'R'),
    OptSpec::req("wd", b'w'),
    OptSpec::req("setuid", b'S'),
    OptSpec::req("setgid", b'G'),
    OptSpec::long_req("map-user", 259),
    OptSpec::long_req("map-group", 260),
    OptSpec::flag("map-root-user", b'r'),
    OptSpec::flag("map-current-user", b'c'),
    OptSpec::long_flag("map-auto", 261),
    OptSpec::long_flag("map-subids", 262),
    OptSpec::long_req("map-users", 263),
    OptSpec::long_req("map-groups", 264),
    OptSpec::long_req("owner", 265),
    OptSpec::flag("fork", b'f'),
    OptSpec::long_opt("kill-child", 266),
    OptSpec::long_flag("forward-signals", 267),
    OptSpec::long_req("setgroups", 268),
    OptSpec::long_flag("keep-caps", 269),
    OptSpec::short_flag(b'h'),
];

const EXTRA_SPECS: [OptSpec<'static>; 3] = [
    OptSpec::long_req("monotonic", 270),
    OptSpec::long_req("boottime", 271),
    OptSpec::short_flag(b'V'),
];

const CLONE_NEWTIME: u32 = 0x0000_0080;
const CLONE_NEWNS: u32 = 0x0002_0000;
const CLONE_NEWCGROUP: u32 = 0x0200_0000;
const CLONE_NEWUTS: u32 = 0x0400_0000;
const CLONE_NEWIPC: u32 = 0x0800_0000;
const CLONE_NEWUSER: u32 = 0x1000_0000;
const CLONE_NEWPID: u32 = 0x2000_0000;
const CLONE_NEWNET: u32 = 0x4000_0000;

const MS_REC: u64 = 16384;
const MS_PRIVATE: u64 = 1 << 18;
const MS_SLAVE: u64 = 1 << 19;
const MS_SHARED: u64 = 1 << 20;

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [options] [<program> [<argument>...]]\n\nRun a program with some namespaces unshared from the parent.\n\nOptions:\n -m, --mount[=<file>]      unshare mounts namespace\n -u, --uts[=<file>]        unshare UTS namespace (hostname etc)\n -i, --ipc[=<file>]        unshare System V IPC namespace\n -n, --net[=<file>]        unshare network namespace\n -p, --pid[=<file>]        unshare pid namespace\n -U, --user[=<file>]       unshare user namespace\n -C, --cgroup[=<file>]     unshare cgroup namespace\n -T, --time[=<file>]       unshare time namespace\n\n --mount-proc[=<dir>]      mount proc filesystem first (implies --mount)\n --mount-binfmt[=<dir>]    mount binfmt filesystem first (implies --user and --mount)\n -l, --load-interp <file>  load binfmt definition in the namespace (implies --mount-binfmt)\n --propagation slave|shared|private|unchanged\n                           modify mount propagation in mount namespace\n -R, --root <dir>          run the command with root directory set to <dir>\n -w, --wd <dir>            change working directory to <dir>\n\n -S, --setuid <uid>        set uid in entered namespace\n -G, --setgid <gid>        set gid in entered namespace\n --map-user <uid>|<name>   map current user to uid (implies --user)\n --map-group <gid>|<name>  map current group to gid (implies --user)\n -r, --map-root-user       map current user to root (implies --user)\n -c, --map-current-user    map current user to itself (implies --user)\n --map-auto                map users and groups automatically (implies --user)\n --map-subids              map the first block of user IDs owned by euid (implies --user)\n --map-users <inneruid>:<outeruid>:<count>\n                           map count users from outeruid to inneruid (implies --user)\n --map-groups <innergid>:<outergid>:<count>\n                           map count groups from outergid to innergid (implies --user)\n --owner <uid>:<gid>       set the user namespace owner (implies --user)\n\n -f, --fork                fork before launching <program>\n --kill-child[=<signame>]  when dying, kill the forked child (implies --fork)\n                             defaults to SIGKILL\n --forward-signals         forward SIGTERM and SIGINT to child (implies --fork)\n\n --setgroups allow|deny    control the setgroups syscall in user namespaces\n --keep-caps               retain capabilities granted in user namespaces\n\n --monotonic <offset>      set clock monotonic offset (seconds) in time namespaces\n --boottime <offset>       set clock boottime offset (seconds) in time namespaces\n\n -h, --help                display this help\n -V, --version             display version\n\nFor more details see unshare(1).\n"
    )
    .into_bytes()
}

fn write_proc_map(sys: &mut dyn Sys, path: &[u8], content: &[u8]) -> Result<(), i32> {
    let fd = sys.open_write_target(path, false)?;
    let wr = sys.write_fd(fd, content);
    let cl = sys.close_fd(fd);
    wr?;
    cl
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let mut all_specs = Vec::with_capacity(SPECS.len() + EXTRA_SPECS.len());
    all_specs.extend_from_slice(&SPECS);
    all_specs.extend_from_slice(&EXTRA_SPECS);

    let parsed = match parse_getopt_long(
        prog,
        args,
        &all_specs,
        GetoptMode::StopAtFirstNonOpt,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            let _ = emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut flags = 0u32;
    let mut propagation: Option<u64> = None;
    let mut root_dir: Option<Vec<u8>> = None;
    let mut wd_dir: Option<Vec<u8>> = None;
    let mut setuid_val: Option<u32> = None;
    let mut setgid_val: Option<u32> = None;
    let mut map_root = false;
    let mut map_current = false;
    let mut do_fork = false;
    let mut setgroups_allow = false;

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
                109 => flags = unshare_merge_clone(flags, CLONE_NEWNS),
                117 => flags = unshare_merge_clone(flags, CLONE_NEWUTS),
                105 => flags = unshare_merge_clone(flags, CLONE_NEWIPC),
                110 => flags = unshare_merge_clone(flags, CLONE_NEWNET),
                112 => flags = unshare_merge_clone(flags, CLONE_NEWPID),
                85 => flags = unshare_merge_clone(flags, CLONE_NEWUSER),
                67 => flags = unshare_merge_clone(flags, CLONE_NEWCGROUP),
                84 => flags = unshare_merge_clone(flags, CLONE_NEWTIME),
                256 => flags = unshare_merge_clone(flags, CLONE_NEWNS),
                257 | 108 => flags = unshare_merge_clone(flags, CLONE_NEWUSER | CLONE_NEWNS),
                258 => match arg.unwrap_or(b"") {
                    b"slave" => propagation = Some(MS_REC | MS_SLAVE),
                    b"shared" => propagation = Some(MS_REC | MS_SHARED),
                    b"private" => propagation = Some(MS_REC | MS_PRIVATE),
                    b"unchanged" => propagation = Some(0),
                    other => {
                        let msg = format!(
                            "{}: unsupported propagation mode: {}\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(other)
                        );
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                },
                82 => root_dir = arg.map(|a| a.to_vec()),
                119 => wd_dir = arg.map(|a| a.to_vec()),
                83 => match parse_ul_u64_or_err(prog, arg.unwrap_or(b""), b"failed to parse uid") {
                    Ok(u) if u <= u32::MAX as u64 => setuid_val = Some(u as u32),
                    Ok(_) => {
                        let msg = format_error(prog, Some(34), b"failed to parse uid");
                        let _ = emit_stderr(sys, &msg);
                        return 1;
                    }
                    Err(e) => {
                        let _ = emit_stderr(sys, &e);
                        return 1;
                    }
                },
                71 => match parse_ul_u64_or_err(prog, arg.unwrap_or(b""), b"failed to parse gid") {
                    Ok(g) if g <= u32::MAX as u64 => setgid_val = Some(g as u32),
                    Ok(_) => {
                        let msg = format_error(prog, Some(34), b"failed to parse gid");
                        let _ = emit_stderr(sys, &msg);
                        return 1;
                    }
                    Err(e) => {
                        let _ = emit_stderr(sys, &e);
                        return 1;
                    }
                },
                114 => {
                    flags = unshare_merge_clone(flags, CLONE_NEWUSER);
                    map_root = true;
                }
                99 => {
                    flags = unshare_merge_clone(flags, CLONE_NEWUSER);
                    map_current = true;
                }
                259..=265 => flags = unshare_merge_clone(flags, CLONE_NEWUSER),
                102 | 266 | 267 => do_fork = true,
                268 => match arg.unwrap_or(b"") {
                    b"allow" => setgroups_allow = true,
                    b"deny" => setgroups_allow = false,
                    other => {
                        let msg = format!(
                            "{}: unsupported --setgroups argument: {}\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(other)
                        );
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                },
                104 => {
                    let h = format_help(prog);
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

    let real_euid = sys.geteuid();
    let real_egid = sys.getegid();

    if flags != 0 {
        if let Err(e) = sys.unshare_flags(flags as i32) {
            let msg = format_error(prog, Some(e), b"unshare failed");
            let _ = emit_stderr(sys, &msg);
            return 1;
        }
    }

    let mut denied_setgroups = false;
    if (flags & CLONE_NEWUSER) != 0 && (map_root || map_current) {
        if !setgroups_allow {
            if let Err(e) = write_proc_map(sys, b"/proc/self/setgroups", b"deny\n") {
                if e != 2 {
                    let msg = format_error(prog, Some(e), b"cannot write /proc/self/setgroups");
                    let _ = emit_stderr(sys, &msg);
                    return 1;
                }
            } else {
                denied_setgroups = true;
            }
        }
        let target_uid = if map_root { 0 } else { real_euid };
        let target_gid = if map_root { 0 } else { real_egid };
        let umap = format!("{target_uid} {real_euid} 1\n");
        let gmap = format!("{target_gid} {real_egid} 1\n");
        if let Err(e) = write_proc_map(sys, b"/proc/self/uid_map", umap.as_bytes()) {
            let msg = format_error(prog, Some(e), b"cannot write /proc/self/uid_map");
            let _ = emit_stderr(sys, &msg);
            return 1;
        }
        if let Err(e) = write_proc_map(sys, b"/proc/self/gid_map", gmap.as_bytes()) {
            let msg = format_error(prog, Some(e), b"cannot write /proc/self/gid_map");
            let _ = emit_stderr(sys, &msg);
            return 1;
        }
    }

    if (flags & CLONE_NEWNS) != 0 {
        let prop = propagation.unwrap_or(MS_REC | MS_PRIVATE);
        if prop != 0 {
            if let Err(e) = sys.mount_fs(Some(b"none"), b"/", None, prop, None) {
                let msg = format_error(prog, Some(e), b"cannot change root filesystem propagation");
                let _ = emit_stderr(sys, &msg);
                return 1;
            }
        }
    }

    if let Some(ref rd) = root_dir {
        if let Err(e) = sys.chroot_dir(rd) {
            let msg = format_error(prog, Some(e), b"cannot change root directory");
            let _ = emit_stderr(sys, &msg);
            return 1;
        }
        if let Err(e) = sys.chdir(b"/") {
            let msg = format_error(prog, Some(e), b"cannot change directory to /");
            let _ = emit_stderr(sys, &msg);
            return 1;
        }
    }
    if let Some(ref wd) = wd_dir {
        if let Err(e) = sys.chdir(wd) {
            let msg = format_error(prog, Some(e), b"cannot change directory");
            let _ = emit_stderr(sys, &msg);
            return 1;
        }
    }
    if (setgid_val.is_some() || setuid_val.is_some()) && !denied_setgroups {
        if let Err(e) = sys.setgroups(&[]) {
            let msg = format_error(prog, Some(e), b"setgroups failed");
            let _ = emit_stderr(sys, &msg);
            return 1;
        }
    }
    if let Some(g) = setgid_val {
        if let Err(e) = sys.setgid(g) {
            let msg = format_error(prog, Some(e), b"setgid failed");
            let _ = emit_stderr(sys, &msg);
            return 1;
        }
    }
    if let Some(u) = setuid_val {
        if let Err(e) = sys.setuid(u) {
            let msg = format_error(prog, Some(e), b"setuid failed");
            let _ = emit_stderr(sys, &msg);
            return 1;
        }
    }

    let (cmd, argv_owned): (&[u8], Vec<&[u8]>) = if parsed.operands.is_empty() {
        (b"/bin/sh", alloc::vec![b"-sh"])
    } else {
        (parsed.operands[0], parsed.operands.clone())
    };

    if do_fork {
        match sys.fork_exec_wait_ns(cmd, &argv_owned, None) {
            Ok(rc) => rc,
            Err((_, err)) => {
                let msg = format_error(prog, Some(err), cmd);
                let _ = emit_stderr(sys, &msg);
                if err == 2 { 127 } else { 126 }
            }
        }
    } else {
        let err = sys.execvp(cmd, &argv_owned);
        let msg = format_error(prog, Some(err), cmd);
        let _ = emit_stderr(sys, &msg);
        if err == 2 { 127 } else { 126 }
    }
}
