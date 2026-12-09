// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::{format_error, short_program_name};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec};
use rustbox_core::passwd::lookup_passwd_by_uid;
use rustbox_core::util_linux::{FstabEntry, parse_fstab_entries};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, write_stdout_checked};

const MNT_EX_USAGE: i32 = 1;
const MNT_EX_FAIL: i32 = 32;

const SPECS: [OptSpec<'static>; 18] = [
    OptSpec::flag("all", b'a'),
    OptSpec::flag("all-targets", b'A'),
    OptSpec::flag("no-canonicalize", b'c'),
    OptSpec::flag("detach-loop", b'd'),
    OptSpec::long_flag("fake", 256),
    OptSpec::flag("force", b'f'),
    OptSpec::flag("internal-only", b'i'),
    OptSpec::flag("no-mtab", b'n'),
    OptSpec::flag("lazy", b'l'),
    OptSpec::req("test-opts", b'O'),
    OptSpec::flag("recursive", b'R'),
    OptSpec::flag("read-only", b'r'),
    OptSpec::req("types", b't'),
    OptSpec::flag("verbose", b'v'),
    OptSpec::flag("quiet", b'q'),
    OptSpec::req("namespace", b'N'),
    OptSpec::flag("help", b'h'),
    OptSpec::flag("version", b'V'),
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

fn decode_mountinfo_octal(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'\\'
            && i + 3 < raw.len()
            && (b'0'..=b'3').contains(&raw[i + 1])
            && (b'0'..=b'7').contains(&raw[i + 2])
            && (b'0'..=b'7').contains(&raw[i + 3])
        {
            let val = ((raw[i + 1] - b'0') << 6)
                | ((raw[i + 2] - b'0') << 3)
                | (raw[i + 3] - b'0');
            out.push(val);
            i += 4;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    out
}

fn normalize_bytes(raw: &[u8]) -> Vec<u8> {
    let mut parts: Vec<&[u8]> = Vec::new();
    for seg in raw.split(|&b| b == b'/') {
        if seg.is_empty() || seg == b"." {
            continue;
        }
        if seg == b".." {
            parts.pop();
        } else {
            parts.push(seg);
        }
    }
    if parts.is_empty() {
        b"/".to_vec()
    } else {
        let mut out = Vec::with_capacity(raw.len() + 1);
        for p in parts {
            push_bytes!(out, b'/', p);
        }
        out
    }
}

fn resolve_abs_bytes(sys: &dyn Sys, path: &[u8]) -> Result<Vec<u8>, i32> {
    if path.is_empty() {
        return Err(2);
    }
    if path.starts_with(b"/") {
        return Ok(normalize_bytes(path));
    }
    let cwd = sys.getcwd()?;
    let mut joined = cwd;
    if !joined.ends_with(b"/") {
        joined.push(b'/');
    }
    joined.extend_from_slice(path);
    Ok(normalize_bytes(&joined))
}

struct MountInfoEntry {
    id: u64,
    target: Vec<u8>,
    fstype: Vec<u8>,
    source: Vec<u8>,
    opts: Vec<u8>,
}

fn read_mountinfo_entries(sys: &dyn Sys) -> Vec<MountInfoEntry> {
    let Ok(raw) = sys.read_file(b"/proc/self/mountinfo") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in raw.split(|&b| b == b'\n') {
        let cols: Vec<&[u8]> = line
            .split(|&b| b == b' ' || b == b'\t' || b == b'\r')
            .filter(|c| !c.is_empty())
            .collect();
        if cols.len() < 7 {
            continue;
        }
        let target = decode_mountinfo_octal(cols[4]);
        let opts = cols[5].to_vec();
        let Some(sep) = cols.iter().position(|&c| c == b"-") else {
            continue;
        };
        if sep + 2 >= cols.len() {
            continue;
        }
        let fstype = decode_mountinfo_octal(cols[sep + 1]);
        let source = decode_mountinfo_octal(cols[sep + 2]);
        let Some(id) = core::str::from_utf8(cols[0]).ok().and_then(|v| v.parse().ok()) else { continue };
        out.push(MountInfoEntry {
            id,
            target,
            fstype,
            source,
            opts,
        });
    }
    out
}

fn matches_fstype_filter(fstype: &[u8], filter: Option<&[u8]>) -> bool {
    let Some(spec) = filter else {
        return true;
    };
    let (negate_all, rest) = if let Some(r) = spec.strip_prefix(b"no") {
        (true, r)
    } else {
        (false, spec)
    };
    let mut matched = false;
    for tok in rest.split(|&b| b == b',').filter(|t| !t.is_empty()) {
        if let Some(nt) = tok.strip_prefix(b"no") {
            if fstype == nt {
                return false;
            }
        } else if fstype == tok {
            matched = true;
        }
    }
    if negate_all { !matched } else { matched }
}

fn matches_opts_filter(opts: &[u8], filter: Option<&[u8]>) -> bool {
    let Some(spec) = filter else {
        return true;
    };
    for req in spec.split(|&b| b == b',').filter(|t| !t.is_empty()) {
        let (neg, key) = if let Some(k) = req.strip_prefix(b"no") {
            (true, k)
        } else {
            (false, req)
        };
        let has = opts.split(|&b| b == b',').any(|o| o == key);
        if neg == has {
            return false;
        }
    }
    true
}

fn try_umount_one(
    sys: &mut dyn Sys,
    program_name: &[u8],
    target: &[u8],
    flags: i32,
    read_only_fallback: bool,
    quiet: bool,
) -> i32 {
    match sys.umount_flags(target, flags) {
        Ok(()) => 0,
        Err(e) => {
            if read_only_fallback && e == 16 {
                // EBUSY -> try MS_REMOUNT | MS_RDONLY
                if sys.mount_fs(None, target, None, 32 | 1, None).is_ok() {
                    return 0;
                }
            }
            if !quiet {
                emit_stderr(sys, &format_error(program_name, Some(e), target));
            }
            MNT_EX_FAIL
        }
    }
}

fn has_nonzero_caps(sys: &dyn Sys) -> bool {
    sys.capget_v3(0).is_ok_and(|c| {
        (c[0].0 | c[0].1 | c[0].2 | c[1].0 | c[1].1 | c[1].2) != 0
    })
}

fn is_restricted_caller(sys: &dyn Sys) -> bool {
    let ruid = sys.getuid();
    let euid = sys.geteuid();
    ruid != 0 && (euid == 0 || ruid != euid || sys.is_at_secure() || has_nonzero_caps(sys))
}

fn drop_restricted_privileges(sys: &mut dyn Sys) {
    let rgid = sys.getgid();
    let ruid = sys.getuid();
    if sys.getegid() != rgid {
        let _ = match sys.setresgid_ids(rgid, rgid, rgid) {
            Err(38) => sys.setgid(rgid),
            other => other,
        };
    }
    if sys.geteuid() != ruid {
        let _ = match sys.setresuid_ids(ruid, ruid, ruid) {
            Err(38) => sys.setuid(ruid),
            other => other,
        };
    }
    let _ = sys.prctl_op(47, 4, 0, 0, 0);
    let _ = sys.capset_v3([(0, 0, 0), (0, 0, 0)]);
    let _ = sys.prctl_op(38, 1, 0, 0, 0);
}

fn loop_backing_file(sys: &dyn Sys, dev_path: &[u8]) -> Option<Vec<u8>> {
    let suffix = dev_path.strip_prefix(b"/dev/loop")?;
    if suffix.is_empty() || !suffix.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut sysfs = b"/sys/block/loop".to_vec();
    push_bytes!(sysfs, suffix, b"/loop/backing_file");
    let raw = sys.read_file(&sysfs).ok()?;
    let end = raw.iter().rposition(|&b| b != b'\n' && b != b'\r').map_or(0, |i| i + 1);
    if end == 0 {
        None
    } else {
        Some(raw[..end].to_vec())
    }
}

fn source_matches_fstab(sys: &dyn Sys, live_src: &[u8], fstab_spec: &[u8]) -> bool {
    if live_src == fstab_spec {
        return true;
    }
    let resolved_spec = crate::common::canonicalize_path(fstab_spec, crate::common::CanMode::Existing, false, sys).ok();
    if resolved_spec.as_deref() == Some(live_src) {
        return true;
    }
    if let Some(backing) = loop_backing_file(sys, live_src) {
        if backing.as_slice() == fstab_spec || resolved_spec.as_deref() == Some(backing.as_slice()) {
            return true;
        }
    }
    false
}

fn utab_user_matches_caller(
    sys: &mut dyn Sys,
    live_src: &[u8],
    fstab_spec: &[u8],
    target: &[u8],
    unique: u64,
) -> bool {
    let ruid = sys.getuid();
    let Ok(passwd_raw) = sys.read_file(b"/etc/passwd") else {
        return false;
    };
    let Some(pw) = lookup_passwd_by_uid(&passwd_raw, ruid) else {
        return false;
    };
    let mut needle = b"user=".to_vec();
    needle.extend_from_slice(pw.name);
    let Ok(utab) = crate::safe_fs::read_utab(sys) else {
        return false;
    };
    let identity = format!("UNIQID={unique}");
    for line in utab.split(|&b| b == b'\n') {
        if !line.split(|b| b.is_ascii_whitespace()).any(|f| f == identity.as_bytes()) {
            continue;
        }
        let mut tgt_match = false;
        let mut src_match = false;
        let mut user_match = false;
        for field in line.split(|&b| b == b' ' || b == b'\t') {
            if let Some(t) = field.strip_prefix(b"TARGET=") {
                if decode_mountinfo_octal(t) == target {
                    tgt_match = true;
                }
            } else if let Some(s) = field.strip_prefix(b"SRC=") {
                let dec = decode_mountinfo_octal(s);
                if dec == live_src || dec == fstab_spec {
                    src_match = true;
                }
            } else if let Some(opts) = field.strip_prefix(b"OPTS=") {
                if opts.split(|&b| b == b',').any(|o| o == needle.as_slice()) {
                    user_match = true;
                }
            }
        }
        if tgt_match && src_match && user_match {
            return true;
        }
    }
    false
}

fn fstab_authorizes_user_umount(ent: &FstabEntry, live_src: &[u8], unique: u64, sys: &mut dyn Sys) -> bool {
    let grants = rustbox_core::util_linux::fstab_effective_user_grants(&ent.options);
    if grants.users {
        return true;
    }
    // Per util-linux libmount/src/context_umount.c: user, owner, and group mounts all
    // require matching mounting-user identity in utab (current device ownership alone
    // does NOT prove the caller mounted the filesystem).
    if grants.user || grants.owner || grants.group {
        return utab_user_matches_caller(sys, live_src, &ent.spec, &ent.mountpoint, unique);
    }
    false
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = parse_cli_or_ret!(
        program_name, args, &SPECS, GetoptMode::Permute, locale, MNT_EX_USAGE, sys
    );

    let prog = core::str::from_utf8(short_program_name(program_name)).unwrap_or("umount");
    let restricted = is_restricted_caller(sys);
    let mut all = false;
    let mut all_targets = false;
    let mut fake = false;
    let mut force = false;
    let mut lazy = false;
    let mut recursive = false;
    let mut read_only = false;
    let mut detach_loop = false;
    let mut quiet = false;
    let mut no_canon = false;
    let mut types_filter: Option<Vec<u8>> = None;
    let mut opts_filter: Option<Vec<u8>> = None;
    let mut namespace_opt: Option<Vec<u8>> = None;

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
            OptEvent::Option { val: 65, .. } => all_targets = true,
            OptEvent::Option { val: 100, .. } => detach_loop = true,
            OptEvent::Option { val: 256, .. } => fake = true,
            OptEvent::Option { val: 102, .. } => force = true,
            OptEvent::Option { val: 108, .. } => lazy = true,
            OptEvent::Option { val: 82, .. } => recursive = true,
            OptEvent::Option { val: 114, .. } => read_only = true,
            OptEvent::Option { val: 113, .. } => quiet = true,
            OptEvent::Option { val: 99, .. } => no_canon = true,
            OptEvent::Option { val: 116, arg: Some(a) } => types_filter = Some(a.to_vec()),
            OptEvent::Option { val: 79, arg: Some(a) } => opts_filter = Some(a.to_vec()),
            OptEvent::Option { val: 78, arg: Some(a) } => namespace_opt = Some(a.to_vec()),
            _ => {}
        }
    }

    if restricted {
        let disallowed = all
            || all_targets
            || fake
            || force
            || lazy
            || recursive
            || read_only
            || detach_loop
            || no_canon
            || types_filter.is_some()
            || opts_filter.is_some()
            || namespace_opt.is_some();
        if disallowed {
            drop_restricted_privileges(sys);
            emit_stderr(
                sys,
                format!("{prog}: only root can use that option\n").as_bytes(),
            );
            return MNT_EX_USAGE;
        }
        if parsed.operands.is_empty() {
            drop_restricted_privileges(sys);
            emit_stderr(
                sys,
                format!("{prog}: bad usage\nTry '{prog} --help' for more information.\n").as_bytes(),
            );
            return MNT_EX_USAGE;
        }
        let raw_fstab = match sys.read_file(b"/etc/fstab") {
            Ok(data) => data,
            Err(e) => {
                drop_restricted_privileges(sys);
                emit_stderr(sys, &format_error(program_name, Some(e), b"/etc/fstab"));
                return MNT_EX_FAIL;
            }
        };
        let fstab = parse_fstab_entries(&raw_fstab);
        let lock = match crate::safe_fs::lock_restricted_mounts(sys) {
            Ok(lock) => lock,
            Err(e) => {
                emit_stderr(sys, &format_error(program_name, Some(e), b"restricted mount lock"));
                drop_restricted_privileges(sys);
                return MNT_EX_FAIL;
            }
        };
        let mut status = 0;
        for &op in &parsed.operands {
            let live_mounts = read_mountinfo_entries(sys);
            let abs = match resolve_abs_bytes(sys, op) {
                Ok(p) => p,
                Err(e) => {
                    emit_stderr(sys, &format_error(program_name, Some(e), op));
                    status = MNT_EX_FAIL;
                    continue;
                }
            };
            // F02: Resolve the topmost live mount from /proc/self/mountinfo first, then
            // require an fstab entry matching BOTH the live target AND the live source
            // (or verified loop backing file) before authorizing unmount.
            let Some(live) = live_mounts.iter().rev().find(|m| {
                m.target == abs
                    || m.target.as_slice() == op
                    || m.source == abs
                    || m.source.as_slice() == op
                    || loop_backing_file(sys, &m.source).is_some_and(|b| b == abs || b.as_slice() == op)
            }) else {
                if !quiet {
                    emit_stderr(
                        sys,
                        format!(
                            "{prog}: {}: not mounted.\n",
                            String::from_utf8_lossy(op)
                        )
                        .as_bytes(),
                    );
                }
                status = MNT_EX_FAIL;
                continue;
            };
            let Some(ent) = fstab.iter().find(|e| {
                e.mountpoint == live.target && source_matches_fstab(sys, &live.source, &e.spec)
            }) else {
                if !quiet {
                    emit_stderr(
                        sys,
                        format!(
                            "{prog}: {}: must be superuser to unmount.\n",
                            String::from_utf8_lossy(op)
                        )
                        .as_bytes(),
                    );
                }
                status = MNT_EX_FAIL;
                continue;
            };
            let ids = crate::safe_fs::visible_mount_ids(sys, &live.target);
            let Some((_, unique)) = ids.ok().filter(|(id, _)| *id == live.id) else {
                emit_stderr(sys, &format_error(program_name, Some(116), &live.target));
                status = MNT_EX_FAIL;
                continue;
            };
            if !fstab_authorizes_user_umount(ent, &live.source, unique, sys) {
                if !quiet {
                    emit_stderr(
                        sys,
                        format!(
                            "{prog}: {}: umount failed: Operation not permitted.\n",
                            String::from_utf8_lossy(op)
                        )
                        .as_bytes(),
                    );
                }
                status = MNT_EX_FAIL;
                continue;
            }
            if crate::safe_fs::visible_mount_ids(sys, &live.target) != ids {
                emit_stderr(sys, &format_error(program_name, Some(116), &live.target));
                status = MNT_EX_FAIL;
                continue;
            }
            const UMOUNT_NOFOLLOW: i32 = 8;
            let r = try_umount_one(sys, program_name, &live.target, UMOUNT_NOFOLLOW, false, quiet);
            if r == 0 {
                if let Err(e) = crate::safe_fs::remove_utab_entry(sys, &live.target, None, unique) {
                    emit_stderr(sys, &format_error(program_name, Some(e), b"/run/mount/utab"));
                    status = MNT_EX_FAIL;
                }
            } else {
                status = r;
            }
        }
        let _ = sys.close_fd(lock);
        drop_restricted_privileges(sys);
        return status;
    }

    if let Some(ref ns_spec) = namespace_opt {
        const CLONE_NEWNS: i32 = 0x0002_0000;
        let ns_path: Vec<u8> = if ns_spec.iter().all(|b| b.is_ascii_digit()) && !ns_spec.is_empty() {
            let mut p = b"/proc/".to_vec();
            push_bytes!(p, ns_spec, b"/ns/mnt");
            p
        } else {
            ns_spec.clone()
        };
        let fd = match sys.open_file_read(&ns_path) {
            Ok(fd) => fd,
            Err(e) => {
                emit_stderr(sys, &format_error(program_name, Some(e), &ns_path));
                return MNT_EX_FAIL;
            }
        };
        if let Err(e) = sys.setns_fd(fd, CLONE_NEWNS) {
            let _ = sys.close_fd(fd);
            emit_stderr(sys, &format_error(program_name, Some(e), &ns_path));
            return MNT_EX_FAIL;
        }
        let _ = sys.close_fd(fd);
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

    if all {
        let entries = read_mountinfo_entries(sys);
        let mut status = 0;
        for ent in entries.iter().rev() {
            if matches!(ent.target.as_slice(), b"/" | b"/proc" | b"/sys" | b"/dev") {
                continue;
            }
            if !matches_fstype_filter(&ent.fstype, types_filter.as_deref())
                || !matches_opts_filter(&ent.opts, opts_filter.as_deref())
            {
                continue;
            }
            if !fake {
                let r = try_umount_one(sys, program_name, &ent.target, flags, read_only, quiet);
                if r != 0 {
                    status = r;
                }
            }
        }
        return status;
    }

    if recursive {
        let entries = read_mountinfo_entries(sys);
        let mut status = 0;
        for &op in &parsed.operands {
            let abs = if no_canon {
                op.to_vec()
            } else {
                match resolve_abs_bytes(sys, op) {
                    Ok(p) => p,
                    Err(e) => {
                        if !quiet {
                            emit_stderr(sys, &format_error(program_name, Some(e), op));
                        }
                        status = MNT_EX_FAIL;
                        continue;
                    }
                }
            };
            let matched: Vec<&MountInfoEntry> = entries
                .iter()
                .filter(|ent| {
                    let m = &ent.target;
                    (m.as_slice() == abs.as_slice()
                        || abs.as_slice() == b"/"
                        || (m.starts_with(&abs) && m.get(abs.len()) == Some(&b'/')))
                        && matches_fstype_filter(&ent.fstype, types_filter.as_deref())
                        && matches_opts_filter(&ent.opts, opts_filter.as_deref())
                })
                .collect();
            if matched.is_empty() {
                if !quiet {
                    emit_stderr(
                        sys,
                        format!("{prog}: {}: not mounted\n", String::from_utf8_lossy(op))
                            .as_bytes(),
                    );
                }
                status = MNT_EX_FAIL;
                continue;
            }
            if !fake {
                for ent in matched.iter().rev() {
                    let r = try_umount_one(sys, program_name, &ent.target, flags, read_only, quiet);
                    if r != 0 {
                        status = r;
                    }
                }
            }
        }
        return status;
    }

    if fake {
        return 0;
    }

    let entries = if all_targets || detach_loop || types_filter.is_some() || opts_filter.is_some() {
        read_mountinfo_entries(sys)
    } else {
        Vec::new()
    };

    let mut status = 0;
    for &op in &parsed.operands {
        let mut targets: Vec<Vec<u8>> = Vec::new();
        if all_targets {
            let abs = if no_canon {
                op.to_vec()
            } else {
                resolve_abs_bytes(sys, op).unwrap_or_else(|_| op.to_vec())
            };
            for ent in entries.iter().rev() {
                if (ent.source == abs || ent.target == abs)
                    && matches_fstype_filter(&ent.fstype, types_filter.as_deref())
                    && matches_opts_filter(&ent.opts, opts_filter.as_deref())
                {
                    targets.push(ent.target.clone());
                }
            }
        }
        if targets.is_empty() {
            targets.push(op.to_vec());
        }
        for tgt in targets {
            let r = try_umount_one(sys, program_name, &tgt, flags, read_only, quiet);
            if r != 0 {
                status = r;
            }
        }
    }
    status
}
