// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::{format_error, short_program_name};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const MNT_EX_USAGE: i32 = 1;
const MNT_EX_FAIL: i32 = 32;

const SPECS: [OptSpec<'static>; 18] = [
    OptSpec { long: "all", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "all-targets", short: Some(b'A'), arg_kind: OptArgKind::None, val: b'A' as i32 },
    OptSpec { long: "no-canonicalize", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "detach-loop", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "fake", short: None, arg_kind: OptArgKind::None, val: 256 },
    OptSpec { long: "force", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "internal-only", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
    OptSpec { long: "no-mtab", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "lazy", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "test-opts", short: Some(b'O'), arg_kind: OptArgKind::Required, val: b'O' as i32 },
    OptSpec { long: "recursive", short: Some(b'R'), arg_kind: OptArgKind::None, val: b'R' as i32 },
    OptSpec { long: "read-only", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "types", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
    OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "quiet", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
    OptSpec { long: "namespace", short: Some(b'N'), arg_kind: OptArgKind::Required, val: b'N' as i32 },
    OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(short_program_name(program_name)).unwrap_or("umount");
    format!(
        "\nUsage:\n {prog} [-hV]\n {prog} -a [options]\n {prog} [options] <source> | <directory>\n\n\
         Unmount filesystems.\n\n\
         Options:\n \
         -a, --all               unmount all filesystems\n \
         -A, --all-targets       unmount all mountpoints for the given device in the\n                           \
                                   current namespace\n \
         -c, --no-canonicalize   don't canonicalize paths\n \
         -d, --detach-loop       if mounted loop device, also free this loop device\n     \
             --fake              dry run; skip the umount(2) syscall\n \
         -f, --force             force unmount (in case of an unreachable NFS system)\n \
         -i, --internal-only     don't call the umount.<type> helpers\n \
         -n, --no-mtab           don't write to /etc/mtab\n \
         -l, --lazy              detach the filesystem now, clean up things later\n \
         -O, --test-opts <list>  limit the set of filesystems (use with -a)\n \
         -R, --recursive         recursively unmount a target with all its children\n \
         -r, --read-only         in case unmounting fails, try to remount read-only\n \
         -t, --types <list>      limit the set of filesystem types\n \
         -v, --verbose           say what is being done\n \
         -q, --quiet             suppress 'not mounted' error messages\n \
         -N, --namespace <ns>    perform umount in another namespace\n\n \
         -h, --help              display this help\n \
         -V, --version           display version\n\n\
         For more details see umount(8).\n",
        prog = prog
    )
    .into_bytes()
}

fn resolve_abs(sys: &dyn Sys, path: &[u8]) -> String {
    let raw = core::str::from_utf8(path).unwrap_or("");
    if raw.starts_with('/') {
        return normalize_str(raw);
    }
    let cwd = sys.getcwd().unwrap_or_else(|_| b"/".to_vec());
    let cwd_s = core::str::from_utf8(&cwd).unwrap_or("/");
    let joined = if cwd_s.ends_with('/') {
        format!("{cwd_s}{raw}")
    } else {
        format!("{cwd_s}/{raw}")
    };
    normalize_str(&joined)
}

fn normalize_str(s: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
        } else {
            parts.push(seg);
        }
    }
    if parts.is_empty() {
        String::from("/")
    } else {
        let mut out = String::new();
        for p in parts {
            out.push('/');
            out.push_str(p);
        }
        out
    }
}

fn read_mountpoints(sys: &dyn Sys) -> Vec<String> {
    let Ok(raw) = sys.read_file(b"/proc/self/mountinfo") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in raw.split(|&b| b == b'\n') {
        let s = core::str::from_utf8(line).unwrap_or("").trim();
        if s.is_empty() {
            continue;
        }
        let cols: Vec<&str> = s.split_ascii_whitespace().collect();
        if cols.len() >= 5 {
            out.push(String::from(cols[4]));
        }
    }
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
            return MNT_EX_USAGE;
        }
    };

    let prog = core::str::from_utf8(short_program_name(program_name)).unwrap_or("umount");
    let mut all = false;
    let mut fake = false;
    let mut force = false;
    let mut lazy = false;
    let mut recursive = false;
    let mut quiet = false;
    let mut no_canon = false;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help | OptEvent::Option { val: 104, .. } => {
                let h = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &h, MNT_EX_FAIL) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Version | OptEvent::Option { val: 86, .. } => {
                let ver = format!(
                    "{prog} from util-linux 2.42.4 (libmount 2.42.4: btrfs, namespaces, idmapping, fd-based-mount, statmount, statx, fanotify, assert, debug)\n"
                );
                return match write_stdout_checked(sys, program_name, ver.as_bytes(), MNT_EX_FAIL) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Option { val: 97, .. } => all = true,
            OptEvent::Option { val: 256, .. } => fake = true,
            OptEvent::Option { val: 102, .. } => force = true,
            OptEvent::Option { val: 108, .. } => lazy = true,
            OptEvent::Option { val: 82, .. } => recursive = true,
            OptEvent::Option { val: 113, .. } => quiet = true,
            OptEvent::Option { val: 99, .. } => no_canon = true,
            _ => {}
        }
    }

    if !all && parsed.operands.is_empty() {
        emit_stderr(
            sys,
            format!("{prog}: bad usage\nTry '{prog} --help' for more information.\n").as_bytes(),
        );
        return MNT_EX_USAGE;
    }

    let mut flags = 0i32;
    if force {
        flags |= 1;
    }
    if lazy {
        flags |= 2;
    }

    if recursive {
        let mounts = read_mountpoints(sys);
        let mut status = 0;
        for &op in &parsed.operands {
            let abs = if no_canon {
                String::from_utf8_lossy(op).into_owned()
            } else {
                resolve_abs(sys, op)
            };
            let matched: Vec<String> = mounts
                .iter()
                .filter(|m| {
                    *m == &abs || (abs == "/" || (m.starts_with(&abs) && m.as_bytes().get(abs.len()) == Some(&b'/')))
                })
                .cloned()
                .collect();
            if matched.is_empty() {
                if !quiet {
                    emit_stderr(
                        sys,
                        format!("{prog}: {}: not mounted\n", String::from_utf8_lossy(op))
                            .as_bytes(),
                    );
                }
                status = 1;
                continue;
            }
            if !fake {
                for m in matched.iter().rev() {
                    if let Err(e) = sys.umount_flags(m.as_bytes(), flags) {
                        emit_stderr(sys, &format_error(program_name, Some(e), m.as_bytes()));
                        status = MNT_EX_FAIL;
                    }
                }
            }
        }
        return status;
    }

    if fake {
        return 0;
    }

    let mut status = 0;
    for &op in &parsed.operands {
        if let Err(e) = sys.umount_flags(op, flags) {
            if !quiet {
                emit_stderr(sys, &format_error(program_name, Some(e), op));
            }
            status = MNT_EX_FAIL;
        }
    }
    status
}
