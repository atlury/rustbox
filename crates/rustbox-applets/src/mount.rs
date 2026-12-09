// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::{append_strerror, short_program_name};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec};
use rustbox_core::util_linux::{
    FstabEntry, matches_fstype_filter as matches_type_filter,
    matches_mount_opts_filter as matches_test_opts, mount_strip_magic, parse_fstab_entries,
    parse_mountinfo_records,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, write_stdout_checked};

const MNT_EX_USAGE: i32 = 1;
const MNT_EX_FAIL: i32 = 32;

const SPECS_PART1: [OptSpec<'static>; 24] = [
    OptSpec::flag("all", b'a'),
    OptSpec::flag("no-canonicalize", b'c'),
    OptSpec::long_flag("beneath", 256),
    OptSpec::long_flag("exclusive", 257),
    OptSpec::flag("fake", b'f'),
    OptSpec::flag("fork", b'F'),
    OptSpec::req("fstab", b'T'),
    OptSpec::flag("internal-only", b'i'),
    OptSpec::flag("show-labels", b'l'),
    OptSpec::long_req("map-groups", 258),
    OptSpec::long_req("map-users", 259),
    OptSpec::opt("mkdir", b'm'),
    OptSpec::flag("no-mtab", b'n'),
    OptSpec::long_req("options-mode", 260),
    OptSpec::long_req("options-source", 261),
    OptSpec::long_flag("options-source-force", 262),
    OptSpec::long_flag("onlyonce", 263),
    OptSpec::req("options", b'o'),
    OptSpec::req("test-opts", b'O'),
    OptSpec::long_flag("ro", b'r' as i32),
    OptSpec::flag("read-only", b'r'),
    OptSpec::req("types", b't'),
    OptSpec::long_req("source", 264),
    OptSpec::long_req("target", 265),
];

const SPECS_PART2: [OptSpec<'static>; 19] = [
    OptSpec::long_req("target-prefix", 266),
    OptSpec::flag("verbose", b'v'),
    OptSpec::long_flag("rw", b'w' as i32),
    OptSpec::flag("read-write", b'w'),
    OptSpec::req("namespace", b'N'),
    OptSpec::req("label", b'L'),
    OptSpec::req("uuid", b'U'),
    OptSpec::flag("bind", b'B'),
    OptSpec::flag("move", b'M'),
    OptSpec::flag("rbind", b'R'),
    OptSpec::long_flag("make-shared", 267),
    OptSpec::long_flag("make-slave", 268),
    OptSpec::long_flag("make-private", 269),
    OptSpec::long_flag("make-unbindable", 270),
    OptSpec::long_flag("make-rshared", 271),
    OptSpec::long_flag("make-rslave", 272),
    OptSpec::long_flag("make-rprivate", 273),
    OptSpec::long_flag("make-runbindable", 274),
    OptSpec::flag("help", b'h'),
];

const VER_SPEC: [OptSpec<'static>; 1] = [OptSpec::flag("version", b'V')];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(short_program_name(program_name)).unwrap_or("mount");
    format!(
        "\nUsage:\n {prog} [-lhV]\n {prog} -a [options]\n {prog} [options] [--source] <source> | [--target] <directory>\n {prog} [options] <source> <directory>\n {prog} <operation> <mountpoint> [<target>]\n\n\
         Mount a filesystem.\n\n\
         Options:\n \
         -a, --all               mount all filesystems mentioned in fstab\n \
         -c, --no-canonicalize   don't canonicalize paths\n     \
             --beneath           attach the filesystem beneath the top mount\n     \
             --exclusive         allow only one filesystem instance\n \
         -f, --fake              dry run; skip the mount(2) syscall\n \
         -F, --fork              fork off for each device (use with -a)\n \
         -T, --fstab <path>      alternative file to /etc/fstab\n \
         -i, --internal-only     don't call the mount.<type> helpers\n \
         -l, --show-labels       show also filesystem labels\n     \
             --map-groups <inner>:<outer>:<count>\n                         add the specified GID map to an ID-mapped mount\n     \
             --map-users <inner>:<outer>:<count>\n                         add the specified UID map to an ID-mapped mount\n     \
             --map-users /proc/<pid>/ns/user\n                         specify the user namespace for an ID-mapped mount\n \
         -m, --mkdir[=<mode>]    alias to '-o X-mount.mkdir[=<mode>]'\n \
         -n, --no-mtab           don't write to /etc/mtab\n     \
             --options-mode <mode>\n                         what to do with options loaded from fstab\n     \
             --options-source <source>\n                         mount options source\n     \
             --options-source-force\n                         force use of options from fstab/mtab\n     \
             --onlyonce          check if filesystem is already mounted on target\n \
         -o, --options <list>    comma-separated list of mount options\n \
         -O, --test-opts <list>  limit the set of filesystems (use with -a)\n \
         -r, --ro, --read-only   mount the filesystem read-only (same as -o ro)\n \
         -t, --types <list>      limit the set of filesystem types\n     \
             --source <src>      explicitly specifies source (path, label, uuid)\n     \
             --target <target>   explicitly specifies mountpoint\n     \
             --target-prefix <path>\n                         specifies path used for all mountpoints\n \
         -v, --verbose           say what is being done\n \
         -w, --rw, --read-write  mount the filesystem read-write (default)\n \
         -N, --namespace <ns>    perform mount in another namespace\n\n \
         -h, --help              display this help\n \
         -V, --version           display version\n\n\
         Source:\n \
         -L, --label <label>     synonym for LABEL=<label>\n \
         -U, --uuid <uuid>       synonym for UUID=<uuid>\n \
         LABEL=<label>           specifies device by filesystem label\n \
         UUID=<uuid>             specifies device by filesystem UUID\n \
         PARTLABEL=<label>       specifies device by partition label\n \
         PARTUUID=<uuid>         specifies device by partition UUID\n \
         ID=<id>                 specifies device by udev hardware ID\n \
         <device>                specifies device by path\n \
         <directory>             mountpoint for bind mounts (see --bind/rbind)\n \
         <file>                  regular file for loopdev setup\n\n\
         Operations:\n \
         -B, --bind              mount a subtree somewhere else (same as -o bind)\n \
         -M, --move              move a subtree to some other place\n \
         -R, --rbind             mount a subtree and all submounts somewhere else\n \
         --make-shared           mark a subtree as shared\n \
         --make-slave            mark a subtree as slave\n \
         --make-private          mark a subtree as private\n \
         --make-unbindable       mark a subtree as unbindable\n \
         --make-rshared          recursively mark a whole subtree as shared\n \
         --make-rslave           recursively mark a whole subtree as slave\n \
         --make-rprivate         recursively mark a whole subtree as private\n \
         --make-runbindable      recursively mark a whole subtree as unbindable\n\n\
         For more details see mount(8).\n",
        prog = prog
    )
    .into_bytes()
}

use crate::safe_fs::{drop_restricted_privileges, is_restricted_caller};

fn parse_mount_opt_list(opts: &[u8], mut flags: u32, force_user_restrictions: bool) -> (u32, Vec<Vec<u8>>) {
    let mut data_opts: Vec<Vec<u8>> = Vec::new();
    let grants = rustbox_core::util_linux::fstab_effective_user_grants(opts);
    let mut saw_user_grant = false;
    for tok in opts.split(|&b| b == b',') {
        match tok {
            b"defaults" | b"auto" | b"noauto" | b"nofail" | b"nouser" | b"nousers"
            | b"noowner" | b"nogroup" | b"_netdev" | b"comment" | b"" => {}
            b"owner" => {
                if grants.owner {
                    flags |= 2 | 4;
                    saw_user_grant = true;
                }
            }
            b"group" => {
                if grants.group {
                    flags |= 2 | 4;
                    saw_user_grant = true;
                }
            }
            b"user" => {
                // Per util-linux libmount/src/optmap.c & optlist.c (F01): an effective `user`
                // grant implies nosuid,nodev,noexec at its position in the option list, while
                // a `user` token revoked by a later `nouser` does not inject MS_NOEXEC.
                if grants.user {
                    flags |= 2 | 4 | 8;
                    saw_user_grant = true;
                }
            }
            b"users" => {
                if grants.users {
                    flags |= 2 | 4 | 8;
                    saw_user_grant = true;
                }
            }
            b"ro" => flags |= 1,
            b"rw" => flags &= !1,
            b"nosuid" => flags |= 2,
            b"suid" => flags &= !2,
            b"nodev" => flags |= 4,
            b"dev" => flags &= !4,
            b"noexec" => flags |= 8,
            b"exec" => flags &= !8,
            b"sync" => flags |= 16,
            b"async" => flags &= !16,
            b"remount" => flags |= 32,
            b"noatime" => flags |= 1024,
            b"atime" => flags &= !1024,
            b"bind" => flags |= 4096,
            b"move" => flags |= 8192,
            b"rbind" => flags |= 4096 | 16384,
            other => {
                if !other.starts_with(b"x-") && !other.starts_with(b"X-") {
                    data_opts.push(other.to_vec());
                }
            }
        }
    }
    if force_user_restrictions && !saw_user_grant {
        flags |= 2 | 4 | 8;
    }
    (flags, data_opts)
}

fn join_data_opts(data_opts: &[Vec<u8>]) -> Option<Vec<u8>> {
    if data_opts.is_empty() {
        return None;
    }
    let mut buf = Vec::new();
    for (i, d) in data_opts.iter().enumerate() {
        if i > 0 {
            buf.push(b',');
        }
        buf.extend_from_slice(d);
    }
    Some(buf)
}

fn read_mounted_targets(sys: &dyn Sys) -> Vec<Vec<u8>> {
    let Ok(raw) = sys.read_file(b"/proc/self/mountinfo") else {
        return Vec::new();
    };
    parse_mountinfo_records(&raw)
        .into_iter()
        .map(|r| r.target)
        .collect()
}

fn is_nodev_pseudo_fstype(fstype: Option<&[u8]>) -> bool {
    matches!(
        fstype,
        Some(
            b"tmpfs"
                | b"ramfs"
                | b"proc"
                | b"sysfs"
                | b"devpts"
                | b"cgroup2"
                | b"mqueue"
        )
    )
}

fn authorized_mount_source(
    entry: &FstabEntry,
    ent_flags: u32,
    ent_fstype: Option<&[u8]>,
    sys: &mut dyn Sys,
) -> Option<(rustbox_core::util_linux::FstabUserGrants, Vec<u8>)> {
    let grants = rustbox_core::util_linux::fstab_effective_user_grants(&entry.options);
    if !grants.any() {
        return None;
    }
    let is_bind = (ent_flags & 4096) != 0;

    if grants.user || grants.users {
        if is_bind {
            if !entry.spec.starts_with(b"/") {
                return None;
            }
            let (fd, _) = crate::safe_fs::pin_mount_target_no_symlinks(sys, &entry.spec, true).ok()?;
            let _ = sys.close_fd(fd);
            return Some((grants, entry.spec.clone()));
        }
        if let Some(dev_path) = crate::safe_fs::resolve_fstab_tag_dev(sys, &entry.spec).ok()? {
            return Some((grants, dev_path));
        }
        if entry.spec.starts_with(b"/") {
            let resolved = crate::safe_fs::resolve_root_trusted_path(sys, &entry.spec, true).ok()?;
            return Some((grants, resolved));
        }
        if is_nodev_pseudo_fstype(ent_fstype) {
            return Some((grants, entry.spec.clone()));
        }
        return None;
    }

    // `owner` / `group`: strictly require a block device beneath root-owned `/dev/...`,
    // never following symlinks in non-root or writable directories and never resolving against CWD.
    if is_bind {
        return None;
    }
    let source = match crate::safe_fs::resolve_fstab_tag_dev(sys, &entry.spec).ok()? {
        Some(dev_path) => dev_path,
        None => {
            if !entry.spec.starts_with(b"/") {
                return None;
            }
            crate::safe_fs::resolve_root_trusted_path(sys, &entry.spec, false).ok()?
        }
    };
    if !source.starts_with(b"/dev/") {
        return None;
    }
    let (directory, leaf) = crate::safe_fs::split_parent_and_leaf(&source).ok()?;
    let (dirfd, _) = crate::safe_fs::pin_mount_target_no_symlinks(sys, directory, true).ok()?;
    let st_res = match sys.fstat_at(dirfd, leaf, false) {
        Ok(st) => Ok(st),
        Err(38) => sys.stat(&source, false),
        Err(e) => Err(e),
    };
    let _ = sys.close_fd(dirfd);
    let st = st_res.ok()?;
    if (st.mode & 0o170000) != 0o060000 {
        return None;
    }
    let owner = grants.owner && st.uid == sys.getuid();
    let group = grants.group
        && (st.gid == sys.getgid()
            || sys.getgroups().is_ok_and(|groups| groups.contains(&st.gid)));
    (owner || group).then_some((grants, source))
}

#[allow(clippy::too_many_arguments)]
fn execute_mount_call(
    sys: &mut dyn Sys,
    prog: &str,
    src: Option<&[u8]>,
    tgt: &[u8],
    fstype: Option<&[u8]>,
    flags: u32,
    data_opts: &[Vec<u8>],
    restricted: bool,
) -> i32 {
    let clean_flags = mount_strip_magic(flags) as u64;
    let joined_data = join_data_opts(data_opts);
    const MS_BIND: u64 = 4096;
    const MS_REC: u64 = 16384;
    const MS_REMOUNT: u64 = 32;
    const VFS_RESTRICT_MASK: u64 = 1 | 2 | 4 | 8 | 16 | 1024;
    const UMOUNT_NOFOLLOW: i32 = 8;
    let is_bind = (clean_flags & MS_BIND) != 0;
    let need_bind_remount =
        is_bind && (clean_flags & MS_REMOUNT) == 0 && (clean_flags & VFS_RESTRICT_MASK) != 0;
    let first_flags = if need_bind_remount {
        clean_flags & (MS_BIND | MS_REC)
    } else {
        clean_flags
    };

    // N82: For restricted (non-root elevated) callers, pin the mount target directory fd
    // without following any intermediate or final symlinks and verify root-owned non-world-writable
    // ancestors before mounting onto the pinned fd.
    let mut pinned_fd = if restricted {
        match crate::safe_fs::pin_mount_target_no_symlinks(sys, tgt, true) {
            Ok((fd, _)) => Some(fd),
            Err(e) => {
                let mut msg = Vec::new();
                push_bytes!(msg, prog.as_bytes(), b": ", tgt, b": mount target verification failed: ");
                append_strerror(&mut msg, e);
                msg.extend_from_slice(b".\n");
                emit_stderr(sys, &msg);
                return MNT_EX_FAIL;
            }
        }
    } else {
        if let Err(e @ (22 | 40)) = crate::safe_fs::verify_mount_target(sys, tgt, false) {
            let mut msg = Vec::new();
            push_bytes!(msg, prog.as_bytes(), b": ", tgt, b": mount target verification failed: ");
            append_strerror(&mut msg, e);
            msg.extend_from_slice(b".\n");
            emit_stderr(sys, &msg);
            return MNT_EX_FAIL;
        }
        None
    };

    let before_ids = pinned_fd.and_then(|fd| sys.mount_ids_fd(fd).ok());
    let first_res = match pinned_fd {
        Some(fd) => sys.mount_fs_pinned(src, fd, tgt, fstype, first_flags, joined_data.as_deref()),
        None => sys.mount_fs(src, tgt, fstype, first_flags, joined_data.as_deref()),
    };
    if let Err(e) = first_res {
        if let Some(fd) = pinned_fd {
            let _ = sys.close_fd(fd);
        }
        let mut msg = Vec::new();
        push_bytes!(msg, prog.as_bytes(), b": ", tgt, b": mount system call failed: ");
        append_strerror(&mut msg, e);
        msg.extend_from_slice(b".\n");
        emit_stderr(sys, &msg);
        return MNT_EX_FAIL;
    }
    if need_bind_remount {
        let rollback_umount = |sys: &mut dyn Sys, tgt: &[u8]| {
            if sys.umount_flags(tgt, UMOUNT_NOFOLLOW).is_err() {
                let _ = sys.umount_flags(tgt, 0);
            }
        };
        let remount_res = if let Some(old_fd) = pinned_fd.take() {
            let _ = sys.close_fd(old_fd);
            // Re-open the newly attached bind mount through its root-pinned parent so
            // `/proc/self/fd/<new_fd>` points to the child mount rather than the underlying mount.
            let reopened: Result<i32, i32> = (|| {
                let (parent_dir, leaf) = crate::safe_fs::split_parent_and_leaf(tgt)?;
                let (pfd, _) = crate::safe_fs::pin_mount_target_no_symlinks(sys, parent_dir, true)?;
                let nfd_res = crate::safe_fs::open_dir_beneath_nofollow(sys, pfd, leaf, false);
                let _ = sys.close_fd(pfd);
                let nfd = nfd_res?;
                if let (Some((_, b_uniq)), Ok((_, a_uniq))) = (before_ids, sys.mount_ids_fd(nfd)) {
                    if a_uniq == b_uniq {
                        let _ = sys.close_fd(nfd);
                        return Err(116); // ESTALE: did not cross onto new child mount
                    }
                }
                Ok(nfd)
            })();
            match reopened {
                Ok(new_fd) => {
                    let r = sys.mount_fs_pinned(
                        None,
                        new_fd,
                        tgt,
                        None,
                        MS_BIND | MS_REMOUNT | (clean_flags & VFS_RESTRICT_MASK),
                        None,
                    );
                    let _ = sys.close_fd(new_fd);
                    r
                }
                Err(e) => Err(e),
            }
        } else {
            sys.mount_fs(
                None,
                tgt,
                None,
                MS_BIND | MS_REMOUNT | (clean_flags & VFS_RESTRICT_MASK),
                None,
            )
        };
        if let Err(e) = remount_res {
            rollback_umount(sys, tgt);
            let mut msg = Vec::new();
            push_bytes!(msg, prog.as_bytes(), b": ", tgt, b": remount bind flags failed: ");
            append_strerror(&mut msg, e);
            msg.extend_from_slice(b".\n");
            emit_stderr(sys, &msg);
            return MNT_EX_FAIL;
        }
    }
    if let Some(fd) = pinned_fd {
        let _ = sys.close_fd(fd);
    }
    0
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut specs = Vec::with_capacity(SPECS_PART1.len() + SPECS_PART2.len() + VER_SPEC.len());
    specs.extend_from_slice(&SPECS_PART1);
    specs.extend_from_slice(&SPECS_PART2);
    specs.extend_from_slice(&VER_SPEC);

    let locale = current_locale(sys);
    let parsed = parse_cli_or_ret!(
        program_name, args, &specs, GetoptMode::Permute, locale, MNT_EX_USAGE, sys
    );

    let prog = core::str::from_utf8(short_program_name(program_name)).unwrap_or("mount");
    let restricted = is_restricted_caller(sys);
    let mut mount_all = false;
    let mut fake = false;
    let mut flags: u32 = 0;
    let mut explicit_flag_opt = false;
    let mut fstype: Option<Vec<u8>> = None;
    let mut fstab_path: Option<Vec<u8>> = None;
    let mut test_opts_filter: Option<Vec<u8>> = None;
    let mut source_opt: Option<Vec<u8>> = None;
    let mut target_opt: Option<Vec<u8>> = None;
    let mut target_prefix: Option<Vec<u8>> = None;
    let mut namespace_opt: Option<Vec<u8>> = None;
    let mut map_id_unsupported = false;
    let mut raw_opts = Vec::new();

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
            OptEvent::Option { val: 97, .. } => mount_all = true,
            OptEvent::Option { val: 102, .. } => fake = true,
            OptEvent::Option { val: 84, arg: Some(a) } => fstab_path = Some(a.to_vec()),
            OptEvent::Option { val: 79, arg: Some(a) } => test_opts_filter = Some(a.to_vec()),
            OptEvent::Option { val: 116, arg: Some(a) } => fstype = Some(a.to_vec()),
            OptEvent::Option { val: 114, .. } => {
                flags |= 1;
                explicit_flag_opt = true;
            }
            OptEvent::Option { val: 119, .. } => {
                flags &= !1;
                explicit_flag_opt = true;
            }
            OptEvent::Option { val: 66, .. } => {
                flags |= 4096;
                explicit_flag_opt = true;
            }
            OptEvent::Option { val: 77, .. } => {
                flags |= 8192;
                explicit_flag_opt = true;
            }
            OptEvent::Option { val: 82, .. } => {
                flags |= 4096 | 16384;
                explicit_flag_opt = true;
            }
            OptEvent::Option { val: 258 | 259, .. } => map_id_unsupported = true,
            OptEvent::Option { val: 266, arg: Some(a) } => target_prefix = Some(a.to_vec()),
            OptEvent::Option { val: 78, arg: Some(a) } => namespace_opt = Some(a.to_vec()),
            OptEvent::Option { val: 267, .. } => {
                flags |= 1 << 20;
                explicit_flag_opt = true;
            }
            OptEvent::Option { val: 268, .. } => {
                flags |= 1 << 19;
                explicit_flag_opt = true;
            }
            OptEvent::Option { val: 269, .. } => {
                flags |= 1 << 18;
                explicit_flag_opt = true;
            }
            OptEvent::Option { val: 270, .. } => {
                flags |= 1 << 17;
                explicit_flag_opt = true;
            }
            OptEvent::Option { val: 271, .. } => {
                flags |= (1 << 20) | 16384;
                explicit_flag_opt = true;
            }
            OptEvent::Option { val: 272, .. } => {
                flags |= (1 << 19) | 16384;
                explicit_flag_opt = true;
            }
            OptEvent::Option { val: 273, .. } => {
                flags |= (1 << 18) | 16384;
                explicit_flag_opt = true;
            }
            OptEvent::Option { val: 274, .. } => {
                flags |= (1 << 17) | 16384;
                explicit_flag_opt = true;
            }
            OptEvent::Option { val: 264, arg: Some(a) } => source_opt = Some(a.to_vec()),
            OptEvent::Option { val: 265, arg: Some(a) } => target_opt = Some(a.to_vec()),
            OptEvent::Option { val: 111, arg: Some(a) } => raw_opts.push(a),
            _ => {}
        }
    }

    if map_id_unsupported {
        emit_stderr(
            sys,
            format!("{prog}: --map-users/--map-groups (idmapped mounts) are not supported\n")
                .as_bytes(),
        );
        return MNT_EX_FAIL;
    }

    // Listing mounts without operands or -a is read-only; drop elevation first if setuid.
    if !mount_all && source_opt.is_none() && target_opt.is_none() && parsed.operands.is_empty() {
        if restricted && drop_restricted_privileges(sys).is_err() {
            return MNT_EX_FAIL;
        }
        let Ok(raw) = sys.read_file(b"/proc/self/mounts") else {
            return MNT_EX_FAIL;
        };
        let mut out = String::new();
        for line in raw.split(|&b| b == b'\n') {
            let s = core::str::from_utf8(line).unwrap_or("").trim();
            if s.is_empty() {
                continue;
            }
            let parts: Vec<&str> = s.split_ascii_whitespace().collect();
            if parts.len() < 4 {
                continue;
            }
            if let Some(ft) = fstype.as_deref() {
                if ft != parts[2].as_bytes() {
                    continue;
                }
            }
            out.push_str(&format!("{} on {} type {} ({})\n", parts[0], parts[1], parts[2], parts[3]));
        }
        return match write_stdout_checked(sys, program_name, out.as_bytes(), MNT_EX_FAIL) {
            Ok(()) => 0,
            Err(c) => c,
        };
    }

    if restricted {
        // Unprivileged real UID running an elevated mount binary: enforce util-linux
        // restricted mode (single fstab target/source with user/users/owner/group policy only).
        let disallowed_opts = mount_all
            || fake
            || explicit_flag_opt
            || fstype.is_some()
            || fstab_path.is_some()
            || test_opts_filter.is_some()
            || target_prefix.is_some()
            || namespace_opt.is_some()
            || !raw_opts.is_empty()
            || (source_opt.is_some() && target_opt.is_some())
            || (source_opt.is_some() && !parsed.operands.is_empty())
            || (target_opt.is_some() && !parsed.operands.is_empty())
            || parsed.operands.len() > 1;
        if disallowed_opts {
            let _ = drop_restricted_privileges(sys);
            emit_stderr(
                sys,
                format!("{prog}: only root can use that option or specify both source and target\n")
                    .as_bytes(),
            );
            return MNT_EX_USAGE;
        }
        let op = target_opt
            .as_deref()
            .or(source_opt.as_deref())
            .or_else(|| parsed.operands.first().copied())
            .unwrap_or(b"");
        let raw_fstab = match sys.read_file(b"/etc/fstab") {
            Ok(data) => data,
            Err(e) => {
                let _ = drop_restricted_privileges(sys);
                let mut msg = format!("{prog}: /etc/fstab: ").into_bytes();
                append_strerror(&mut msg, e);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
                return MNT_EX_FAIL;
            }
        };
        let entries = parse_fstab_entries(&raw_fstab);
        let Some(ent) = entries
            .iter()
            .find(|e| e.mountpoint.as_slice() == op || e.spec.as_slice() == op)
        else {
            let _ = drop_restricted_privileges(sys);
            emit_stderr(
                sys,
                format!(
                    "{prog}: {}: can't find in /etc/fstab.\n",
                    String::from_utf8_lossy(op)
                )
                .as_bytes(),
            );
            return MNT_EX_USAGE;
        };
        let (ent_flags, ent_data) = parse_mount_opt_list(&ent.options, 0, true);
        let ent_fstype = if ent.fstype == b"auto" || ent.fstype == b"none" {
            None
        } else {
            Some(ent.fstype.as_slice())
        };
        let Some((grants, source)) = authorized_mount_source(ent, ent_flags, ent_fstype, sys) else {
            let _ = drop_restricted_privileges(sys);
            emit_stderr(
                sys,
                format!(
                    "{prog}: only root can mount {} on {}\n",
                    String::from_utf8_lossy(&ent.spec),
                    String::from_utf8_lossy(&ent.mountpoint)
                )
                .as_bytes(),
            );
            return MNT_EX_USAGE;
        };
        let lock = match crate::safe_fs::lock_restricted_mounts(sys) {
            Ok(lock) => lock,
            Err(e) => {
                emit_stderr(sys, &rustbox_core::diag::format_error(program_name, Some(e), b"restricted mount lock"));
                let _ = drop_restricted_privileges(sys);
                return MNT_EX_FAIL;
            }
        };
        let before = match crate::safe_fs::visible_mount_ids(sys, &ent.mountpoint) {
            Ok(ids) => ids,
            Err(e) => {
                let _ = sys.close_fd(lock);
                emit_stderr(sys, &rustbox_core::diag::format_error(program_name, Some(e), b"mount target identity"));
                let _ = drop_restricted_privileges(sys);
                return MNT_EX_FAIL;
            }
        };
        let rc = execute_mount_call(
            sys,
            prog,
            Some(&source),
            &ent.mountpoint,
            ent_fstype,
            ent_flags,
            &ent_data,
            true,
        );
        if rc == 0 && grants.any() {
            // N85 / F01 / F02: atomically record caller username and/or `users` grant in
            // /run/mount/utab so restricted `umount` distinguishes user-initiated mounts
            // from administrative root mounts on the same mountpoint.
            let caller_name = sys
                .read_file(b"/etc/passwd")
                .ok()
                .and_then(|pw| {
                    rustbox_core::passwd::lookup_passwd_by_uid(&pw, sys.getuid())
                        .map(|r| r.name.to_vec())
                });
            let utab_res = if caller_name.is_none() && !grants.users {
                Err(13)
            } else {
                crate::safe_fs::visible_mount_ids(sys, &ent.mountpoint).and_then(|(_, unique)| {
                    if unique == before.1 {
                        return Err(116);
                    }
                    crate::safe_fs::record_utab_mount(
                        sys,
                        &source,
                        &ent.mountpoint,
                        caller_name.as_deref(),
                        grants.users,
                        unique,
                    )
                })
            };
            if let Err(e) = utab_res {
                let _ = sys.close_fd(lock);
                let _ = drop_restricted_privileges(sys);
                let mut msg = format!("{prog}: /run/mount/utab: ").into_bytes();
                append_strerror(&mut msg, e);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
                return MNT_EX_FAIL;
            }
        }
        let _ = sys.close_fd(lock);
        if drop_restricted_privileges(sys).is_err() {
            return MNT_EX_FAIL;
        }
        return rc;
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
                let mut msg = format!("{prog}: cannot open namespace ").into_bytes();
                push_bytes!(msg, &ns_path, b": ");
                append_strerror(&mut msg, e);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
                return MNT_EX_FAIL;
            }
        };
        if let Err(e) = sys.setns_fd(fd, CLONE_NEWNS) {
            let _ = sys.close_fd(fd);
            let mut msg = format!("{prog}: setns failed: ").into_bytes();
            append_strerror(&mut msg, e);
            msg.push(b'\n');
            emit_stderr(sys, &msg);
            return MNT_EX_FAIL;
        }
        let _ = sys.close_fd(fd);
    }

    if mount_all {
        let fstab_file = fstab_path.as_deref().unwrap_or(b"/etc/fstab");
        let raw_fstab = match sys.read_file(fstab_file) {
            Ok(data) => data,
            Err(e) => {
                let mut msg = format!("{prog}: ").into_bytes();
                push_bytes!(msg, fstab_file, b": ");
                append_strerror(&mut msg, e);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
                return MNT_EX_FAIL;
            }
        };
        let entries = parse_fstab_entries(&raw_fstab);
        let mounted = read_mounted_targets(sys);
        let mut status = 0;
        for ent in &entries {
            if ent.has_option(b"noauto")
                || matches!(ent.fstype.as_slice(), b"swap" | b"ignore" | b"none")
                || ent.mountpoint.as_slice() == b"none"
                || ent.mountpoint.as_slice() == b"swap"
            {
                continue;
            }
            if !matches_type_filter(&ent.fstype, fstype.as_deref())
                || !matches_test_opts(&ent.options, test_opts_filter.as_deref())
            {
                continue;
            }
            let mut tgt = ent.mountpoint.clone();
            if let Some(ref pfx) = target_prefix {
                let mut combined = pfx.clone();
                if !combined.ends_with(b"/") && !tgt.starts_with(b"/") {
                    combined.push(b'/');
                } else if combined.ends_with(b"/") && tgt.starts_with(b"/") {
                    combined.pop();
                }
                combined.extend_from_slice(&tgt);
                tgt = combined;
            }
            if mounted.iter().any(|m| m == &tgt) {
                continue;
            }
            if fake {
                continue;
            }
            let (mut ent_flags, mut ent_data) = parse_mount_opt_list(&ent.options, flags, false);
            for o in &raw_opts {
                let (f2, d2) = parse_mount_opt_list(o, ent_flags, false);
                ent_flags = f2;
                ent_data.extend(d2);
            }
            let ent_ft = if ent.fstype == b"auto" {
                None
            } else {
                Some(ent.fstype.as_slice())
            };
            let rc = execute_mount_call(
                sys,
                prog,
                Some(&ent.spec),
                &tgt,
                ent_ft,
                ent_flags,
                &ent_data,
                false,
            );
            if rc != 0 && !ent.has_option(b"nofail") {
                status = rc;
            }
        }
        return status;
    }

    let mut data_opts: Vec<Vec<u8>> = Vec::new();
    for o in raw_opts {
        let (f2, d2) = parse_mount_opt_list(o, flags, false);
        flags = f2;
        data_opts.extend(d2);
    }

    let (src, mut tgt) = match (source_opt, target_opt, parsed.operands.as_slice()) {
        (Some(s), Some(t), _) => (Some(s), t),
        (None, Some(t), [s, ..]) => (Some(s.to_vec()), t),
        (Some(s), None, [t, ..]) => (Some(s), t.to_vec()),
        (None, None, [s, t, ..]) => (Some(s.to_vec()), t.to_vec()),
        (None, Some(t), []) => (None, t),
        (None, None, [t]) => (None, t.to_vec()),
        _ => {
            emit_stderr(sys, format!("{prog}: bad usage\nTry '{prog} --help' for more information.\n").as_bytes());
            return MNT_EX_USAGE;
        }
    };

    if let Some(ref pfx) = target_prefix {
        let mut combined = pfx.clone();
        if !combined.ends_with(b"/") && !tgt.starts_with(b"/") {
            combined.push(b'/');
        } else if combined.ends_with(b"/") && tgt.starts_with(b"/") {
            combined.pop();
        }
        combined.extend_from_slice(&tgt);
        tgt = combined;
    }

    if fake {
        return 0;
    }

    execute_mount_call(
        sys,
        prog,
        src.as_deref(),
        &tgt,
        fstype.as_deref(),
        flags,
        &data_opts,
        false,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::FileStat;
    use rustbox_sys::mock::MockSys;

    fn setup_run_dirs(sys: &mut MockSys) {
        for path in [b"/".as_slice(), b"/dev", b"/run", b"/run/mount"] {
            sys.stats.insert(path.to_vec(), FileStat { uid: 0, mode: 0o040755, dev: 1, ino: 1, ..Default::default() });
        }
    }

    #[test]
    fn restricted_user_mount_and_umount_lifecycle_n82_n85() {
        let mut sys = MockSys::default();
        setup_run_dirs(&mut sys);
        sys.uid = 1000;
        sys.euid = 0;
        sys.suid = Some(0);
        sys.gid = 1000;
        sys.egid = 0;
        sys.sgid = Some(0);
        sys.dirs.push(b"/mnt".to_vec());
        sys.dirs.push(b"/mnt/usb".to_vec());
        sys.dirs.push(b"/run".to_vec());
        sys.dirs.push(b"/run/mount".to_vec());
        sys.stats.insert(b"/".to_vec(), FileStat { uid: 0, mode: 0o040755, dev: 1, ino: 1, ..Default::default() });
        sys.stats.insert(b"/mnt".to_vec(), FileStat { uid: 0, mode: 0o040755, dev: 1, ino: 2, ..Default::default() });
        sys.stats.insert(b"/mnt/usb".to_vec(), FileStat { uid: 0, mode: 0o040755, dev: 1, ino: 3, ..Default::default() });
        sys.files.insert(
            b"/etc/passwd".to_vec(),
            b"root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\nbob:x:1001:1001::/home/bob:/bin/sh\n".to_vec(),
        );
        sys.files.insert(
            b"/etc/fstab".to_vec(),
            b"/dev/sdb1 /mnt/usb ext4 user,noauto 0 0\n".to_vec(),
        );

        // 1. Alice (uid 1000) mounts authorized fstab `user` entry -> records /run/mount/utab!
        assert_eq!(run(b"mount", &[b"/mnt/usb"], &mut sys), 0);
        let utab = sys.files.get(b"/run/mount/utab".as_slice()).expect("utab written");
        assert!(utab.windows(b"TARGET=/mnt/usb".len()).any(|w| w == b"TARGET=/mnt/usb"));
        assert!(utab.windows(b"OPTS=user=alice".len()).any(|w| w == b"OPTS=user=alice"));
        // Simulate kernel registering the active mount in /proc/self/mountinfo
        sys.files.insert(
            b"/proc/self/mountinfo".to_vec(),
            b"42 1 8:17 / /mnt/usb rw,nosuid,nodev,noexec - ext4 /dev/sdb1 rw\n".to_vec(),
        );

        // 2. Bob (uid 1001) tries to unmount Alice's `user` mount -> DENIED!
        sys.uid = 1001;
        sys.euid = 0;
        sys.suid = Some(0);
        assert_ne!(crate::umount::run(b"umount", &[b"/mnt/usb"], &mut sys), 0);
        assert!(sys.files.get(b"/run/mount/utab".as_slice()).unwrap().windows(b"user=alice".len()).any(|w| w == b"user=alice"));

        // 3. Alice (uid 1000) unmounts her own mount -> SUCCEEDS and removes /run/mount/utab entry!
        sys.uid = 1000;
        sys.euid = 0;
        sys.suid = Some(0);
        assert_eq!(crate::umount::run(b"umount", &[b"/mnt/usb"], &mut sys), 0);
        let utab_after = sys.files.get(b"/run/mount/utab".as_slice()).unwrap();
        assert!(!utab_after.windows(b"TARGET=/mnt/usb".len()).any(|w| w == b"TARGET=/mnt/usb"));

        // 4. N82: Restricted mount rejects symlink mount target and user-owned parent dir!
        sys.uid = 1000;
        sys.euid = 0;
        sys.suid = Some(0);
        sys.symlinks.insert(b"/mnt/usb".to_vec(), b"/etc".to_vec());
        assert_ne!(run(b"mount", &[b"/mnt/usb"], &mut sys), 0);

        sys.symlinks.remove(b"/mnt/usb".as_slice());
        sys.uid = 1000;
        sys.euid = 0;
        sys.suid = Some(0);
        sys.stats.get_mut(b"/mnt".as_slice()).unwrap().uid = 1000; // non-root parent!
        assert_ne!(run(b"mount", &[b"/mnt/usb"], &mut sys), 0);
    }

    fn base_restricted_mount_mock(fstab_line: &[u8]) -> MockSys {
        let mut sys = MockSys::default();
        setup_run_dirs(&mut sys);
        sys.dirs.push(b"/dev".to_vec());
        sys.stats.insert(b"/dev".to_vec(), FileStat { uid: 0, mode: 0o040755, ..Default::default() });
        sys.files.insert(b"/dev/sda1".to_vec(), Vec::new());
        sys.uid = 1000;
        sys.euid = 0;
        sys.suid = Some(0);
        sys.gid = 1000;
        sys.egid = 0;
        sys.sgid = Some(0);
        sys.dirs.push(b"/mnt".to_vec());
        sys.dirs.push(b"/mnt/usb".to_vec());
        sys.dirs.push(b"/run".to_vec());
        sys.dirs.push(b"/run/mount".to_vec());
        sys.stats.insert(b"/".to_vec(), FileStat { uid: 0, mode: 0o040755, dev: 1, ino: 1, ..Default::default() });
        sys.stats.insert(b"/mnt".to_vec(), FileStat { uid: 0, mode: 0o040755, dev: 1, ino: 2, ..Default::default() });
        sys.stats.insert(b"/mnt/usb".to_vec(), FileStat { uid: 0, mode: 0o040755, dev: 1, ino: 3, ..Default::default() });
        sys.stats.insert(
            b"/dev/sda1".to_vec(),
            FileStat { uid: 1000, gid: 1000, mode: 0o060660, dev: 1, ino: 10, ..Default::default() },
        );
        sys.files.insert(
            b"/etc/passwd".to_vec(),
            b"root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\nbob:x:1001:1001::/home/bob:/bin/sh\n".to_vec(),
        );
        sys.files.insert(b"/etc/fstab".to_vec(), fstab_line.to_vec());
        sys
    }

    #[test]
    fn f01_fstab_option_precedence_nouser_and_restrictive_flags() {
        // 1. `user,nouser`, `owner,noowner`, `group,nogroup`, `users,nousers` MUST DENY!
        for opts in [
            b"/dev/sda1 /mnt/usb ext4 user,nouser 0 0\n".as_slice(),
            b"/dev/sda1 /mnt/usb ext4 owner,noowner 0 0\n".as_slice(),
            b"/dev/sda1 /mnt/usb ext4 group,nogroup 0 0\n".as_slice(),
            b"/dev/sda1 /mnt/usb ext4 users,nousers 0 0\n".as_slice(),
        ] {
            let mut sys = base_restricted_mount_mock(opts);
            assert_ne!(run(b"mount", &[b"/mnt/usb"], &mut sys), 0, "expected denial for {opts:?}");
            assert!(sys.mounts.is_empty());
        }

        // 2. `suid,dev,exec,user` -> `user` appears AFTER permissive tokens and MUST enforce nosuid|nodev|noexec (2|4|8)!
        let mut sys = base_restricted_mount_mock(b"/dev/sda1 /mnt/usb ext4 suid,dev,exec,user 0 0\n");
        assert_eq!(run(b"mount", &[b"/mnt/usb"], &mut sys), 0);
        let flags = sys.mounts.last().expect("mount recorded").3;
        assert_eq!(flags & (2 | 4 | 8), 2 | 4 | 8, "user must override earlier suid,dev,exec");

        // 3. `user,suid` -> explicit later admin override clears MS_NOSUID while keeping MS_NODEV|MS_NOEXEC
        let mut sys = base_restricted_mount_mock(b"/dev/sda1 /mnt/usb ext4 user,suid 0 0\n");
        assert_eq!(run(b"mount", &[b"/mnt/usb"], &mut sys), 0);
        let flags = sys.mounts.last().expect("mount recorded").3;
        assert_eq!(flags & 2, 0, "later suid should clear MS_NOSUID");
        assert_eq!(flags & (4 | 8), 4 | 8, "MS_NODEV and MS_NOEXEC must remain set");

        // 4. `nouser,user` -> later `user` re-enables authorization AND enforces nosuid|nodev|noexec
        let mut sys = base_restricted_mount_mock(b"/dev/sda1 /mnt/usb ext4 nouser,suid,user 0 0\n");
        assert_eq!(run(b"mount", &[b"/mnt/usb"], &mut sys), 0);
        let flags = sys.mounts.last().expect("mount recorded").3;
        assert_eq!(flags & (2 | 4 | 8), 2 | 4 | 8);

        // 5. `owner,exec,user,nouser` -> revoked `user` must NOT inject MS_NOEXEC (8) over `owner,exec`!
        let mut sys = base_restricted_mount_mock(b"/dev/sda1 /mnt/usb ext4 owner,exec,user,nouser 0 0\n");
        assert_eq!(run(b"mount", &[b"/mnt/usb"], &mut sys), 0);
        let flags = sys.mounts.last().expect("mount recorded").3;
        assert_eq!(flags & (2 | 4), 2 | 4, "owner must still enforce MS_NOSUID|MS_NODEV");
        assert_eq!(flags & 8, 0, "revoked user must not force MS_NOEXEC over owner,exec");
    }

    #[test]
    fn f02_restricted_umount_checks_live_source_loop_and_mounter_identity() {
        // 1. Replacement mount attack: fstab authorizes /dev/sda1 on /mnt/usb, utab has alice for /dev/sda1,
        //    but /proc/self/mountinfo shows /dev/sdb1 mounted on /mnt/usb -> MUST DENY!
        let mut sys = base_restricted_mount_mock(b"/dev/sda1 /mnt/usb ext4 user 0 0\n");
        sys.files.insert(
            b"/proc/self/mountinfo".to_vec(),
            b"50 1 8:17 / /mnt/usb rw - ext4 /dev/sdb1 rw\n".to_vec(),
        );
        sys.files.insert(
            b"/run/mount/utab".to_vec(),
            b"SRC=/dev/sda1 TARGET=/mnt/usb ROOT=/ OPTS=user=alice\n".to_vec(),
        );
        assert_ne!(crate::umount::run(b"umount", &[b"/mnt/usb"], &mut sys), 0);
        assert!(sys.umounts.is_empty(), "must not unmount replaced source /dev/sdb1");

        // 2. Verified loop backing association: fstab has /tmp/disk.img, live mount is /dev/loop3 with
        //    matching /sys/block/loop3/loop/backing_file -> alice (mounter) succeeds, bob denied!
        let mut sys = base_restricted_mount_mock(b"/tmp/disk.img /mnt/usb ext4 user 0 0\n");
        sys.mount_ids.insert(b"/mnt/usb".to_vec(), (51, 1051));
        sys.files.insert(
            b"/proc/self/mountinfo".to_vec(),
            b"51 1 7:3 / /mnt/usb rw - ext4 /dev/loop3 rw\n".to_vec(),
        );
        sys.files.insert(
            b"/sys/block/loop3/loop/backing_file".to_vec(),
            b"/tmp/disk.img\n".to_vec(),
        );
        sys.files.insert(
            b"/run/mount/utab".to_vec(),
            b"UNIQID=1051 SRC=/tmp/disk.img TARGET=/mnt/usb ROOT=/ OPTS=user=alice\n".to_vec(),
        );
        sys.uid = 1001; // bob
        assert_ne!(crate::umount::run(b"umount", &[b"/mnt/usb"], &mut sys), 0);
        assert!(sys.umounts.is_empty());

        sys.uid = 1000; // alice
        sys.euid = 0;
        sys.suid = Some(0);
        assert_eq!(crate::umount::run(b"umount", &[b"/mnt/usb"], &mut sys), 0);
        assert_eq!(sys.umounts.len(), 1);

        // 3. `owner` mount: device /dev/sda1 is owned by alice (uid 1000), but mounted by root (no utab)
        //    or by bob (utab user=bob) -> alice MUST BE DENIED!
        let mut sys = base_restricted_mount_mock(b"/dev/sda1 /mnt/usb ext4 owner 0 0\n");
        sys.files.insert(
            b"/proc/self/mountinfo".to_vec(),
            b"52 1 8:1 / /mnt/usb rw - ext4 /dev/sda1 rw\n".to_vec(),
        );
        assert_ne!(crate::umount::run(b"umount", &[b"/mnt/usb"], &mut sys), 0);
        assert!(sys.umounts.is_empty(), "owner must not unmount root-mounted device without utab");

        sys.uid = 1000;
        sys.euid = 0;
        sys.suid = Some(0);
        sys.files.insert(
            b"/run/mount/utab".to_vec(),
            b"SRC=/dev/sda1 TARGET=/mnt/usb ROOT=/ OPTS=user=bob\n".to_vec(),
        );
        assert_ne!(crate::umount::run(b"umount", &[b"/mnt/usb"], &mut sys), 0);
        assert!(sys.umounts.is_empty(), "owner must not unmount device mounted by bob");

        // 4. Full `owner` lifecycle: alice mounts `owner` entry -> mount records utab -> alice unmounts cleanly!
        let mut sys = base_restricted_mount_mock(b"/dev/sda1 /mnt/usb ext4 owner 0 0\n");
        assert_eq!(run(b"mount", &[b"/mnt/usb"], &mut sys), 0);
        sys.files.insert(
            b"/proc/self/mountinfo".to_vec(),
            b"42 1 8:1 / /mnt/usb rw,nosuid,nodev - ext4 /dev/sda1 rw\n".to_vec(),
        );
        sys.uid = 1000;
        sys.euid = 0;
        sys.suid = Some(0);
        assert_eq!(crate::umount::run(b"umount", &[b"/mnt/usb"], &mut sys), 0);
        assert_eq!(sys.umounts.len(), 1);

        // 5. CWD-relative pseudo-fs spec hijack: fstab has `tmpfs /mnt/usb tmpfs user 0 0`, attacker
        //    sets cwd=/dev where /dev/tmpfs -> /dev/sdb1, while /dev/sdb1 is mounted on /mnt/usb -> MUST DENY!
        let mut sys = base_restricted_mount_mock(b"tmpfs /mnt/usb tmpfs user 0 0\n");
        sys.cwd = b"/dev".to_vec();
        sys.symlinks.insert(b"/dev/tmpfs".to_vec(), b"/dev/sdb1".to_vec());
        sys.files.insert(b"/dev/sdb1".to_vec(), Vec::new());
        sys.mount_ids.insert(b"/mnt/usb".to_vec(), (60, 1060));
        sys.files.insert(
            b"/proc/self/mountinfo".to_vec(),
            b"60 1 8:17 / /mnt/usb rw - ext4 /dev/sdb1 rw\n".to_vec(),
        );
        sys.files.insert(
            b"/run/mount/utab".to_vec(),
            b"UNIQID=1060 SRC=/dev/sdb1 TARGET=/mnt/usb ROOT=/ OPTS=user=alice\n".to_vec(),
        );
        assert_ne!(crate::umount::run(b"umount", &[b"/mnt/usb"], &mut sys), 0);
        assert!(sys.umounts.is_empty(), "non-path fstab spec must never resolve against caller cwd");

        // 6. Octal-escaped username in OPTS=user=... round-trips through record_utab_user_mount -> umount!
        let mut sys = base_restricted_mount_mock(b"/dev/sda1 /mnt/usb ext4 user 0 0\n");
        sys.files.insert(
            b"/etc/passwd".to_vec(),
            b"root:x:0:0::/root:/bin/sh\na#b:x:1000:1000::/home/ab:/bin/sh\n".to_vec(),
        );
        assert_eq!(run(b"mount", &[b"/mnt/usb"], &mut sys), 0);
        sys.files.insert(
            b"/proc/self/mountinfo".to_vec(),
            b"42 1 8:1 / /mnt/usb rw,nosuid,nodev,noexec - ext4 /dev/sda1 rw\n".to_vec(),
        );
        sys.uid = 1000;
        sys.euid = 0;
        sys.suid = Some(0);
        assert_eq!(crate::umount::run(b"umount", &[b"/mnt/usb"], &mut sys), 0);
        assert_eq!(sys.umounts.len(), 1);
    }

    #[test]
    fn restricted_owner_flags_and_visible_mount_identity() {
        for grant in [b"owner".as_slice(), b"group"] {
            assert_eq!(parse_mount_opt_list(grant, 0, true).0, 2 | 4);
        }
        let mut sys = base_restricted_mount_mock(b"/dev/sda1 /mnt/usb ext4 user 0 0\n");
        sys.files.insert(b"/proc/self/mountinfo".to_vec(),
            b"42 1 8:1 / /mnt/usb rw - ext4 /dev/sda1 rw\n43 42 8:2 / /mnt/usb rw - ext4 /dev/sdb1 rw\n".to_vec());
        sys.files.insert(b"/run/mount/utab".to_vec(),
            b"UNIQID=1042 SRC=/dev/sda1 TARGET=/mnt/usb ROOT=/ OPTS=user=alice\n".to_vec());
        sys.mount_ids.insert(b"/mnt/usb".to_vec(), (43, 1043));
        assert_ne!(crate::umount::run(b"umount", &[b"/dev/sda1"], &mut sys), 0);
        sys.euid = 0;
        sys.suid = Some(0);
        sys.mount_ids.insert(b"/mnt/usb".to_vec(), (42, 2042));
        assert_ne!(crate::umount::run(b"umount", &[b"/dev/sda1"], &mut sys), 0);
        assert!(sys.umounts.is_empty());
    }

    #[test]
    fn redteam_tag_resolution_users_utab_bind_remount_repin_and_saved_suid() {
        // 1. CWD `UUID=` symlink hijack MUST BE REJECTED for both `user` and `owner`, whereas
        //    root-owned non-writable `/dev/disk/by-uuid/<uuid> -> ../../sda1` SUCCEEDS!
        for opt in [b"user".as_slice(), b"owner"] {
            let mut fstab = b"UUID=ABCD-1234 /mnt/usb ext4 ".to_vec();
            fstab.extend_from_slice(opt);
            fstab.extend_from_slice(b" 0 0\n");
            let mut sys = base_restricted_mount_mock(&fstab);
            sys.cwd = b"/tmp".to_vec();
            sys.dirs.push(b"/tmp".to_vec());
            sys.stats.insert(b"/tmp".to_vec(), FileStat { uid: 0, mode: 0o041777, ..Default::default() });
            sys.symlinks.insert(b"/tmp/UUID=ABCD-1234".to_vec(), b"/dev/sda1".to_vec());
            sys.symlinks.insert(b"UUID=ABCD-1234".to_vec(), b"/dev/sda1".to_vec());
            assert_ne!(run(b"mount", &[b"/mnt/usb"], &mut sys), 0, "cwd UUID= symlink must be rejected");
            assert!(sys.mounts.is_empty());

            // Add root-trusted `/dev/disk/by-uuid/ABCD-1234 -> ../../sda1`
            sys.euid = 0;
            sys.suid = Some(0);
            sys.egid = 0;
            sys.sgid = Some(0);
            sys.dirs.push(b"/dev/disk".to_vec());
            sys.dirs.push(b"/dev/disk/by-uuid".to_vec());
            sys.stats.insert(b"/dev/disk".to_vec(), FileStat { uid: 0, mode: 0o040755, ..Default::default() });
            sys.stats.insert(b"/dev/disk/by-uuid".to_vec(), FileStat { uid: 0, mode: 0o040755, ..Default::default() });
            sys.symlinks.insert(b"/dev/disk/by-uuid/ABCD-1234".to_vec(), b"../../sda1".to_vec());
            assert_eq!(run(b"mount", &[b"/mnt/usb"], &mut sys), 0);
            assert_eq!(sys.mounts.last().unwrap().0.as_deref(), Some(b"/dev/sda1".as_slice()));

            // Group-writable `/dev/disk/by-uuid` (0775) MUST fail closed!
            sys.mounts.clear();
            sys.euid = 0;
            sys.suid = Some(0);
            sys.egid = 0;
            sys.sgid = Some(0);
            sys.stats.get_mut(b"/dev/disk/by-uuid".as_slice()).unwrap().mode = 0o040775;
            assert_ne!(run(b"mount", &[b"/mnt/usb"], &mut sys), 0);
            assert!(sys.mounts.is_empty());
        }

        // 2. `bind,user` two-step remount MUST close pre-mount fd and re-open the new child mount
        //    (`pinned_mount_target_ids == [(1, 1), (42, 1042)]`), and roll back with UMOUNT_NOFOLLOW (8)
        //    if the child mount unique ID fails to advance!
        let mut sys = base_restricted_mount_mock(b"/srv/share /mnt/usb none bind,user 0 0\n");
        sys.dirs.push(b"/srv".to_vec());
        sys.dirs.push(b"/srv/share".to_vec());
        sys.stats.insert(b"/srv".to_vec(), FileStat { uid: 0, mode: 0o040755, dev: 1, ino: 20, ..Default::default() });
        sys.stats.insert(b"/srv/share".to_vec(), FileStat { uid: 0, mode: 0o040755, dev: 1, ino: 21, ..Default::default() });
        assert_eq!(run(b"mount", &[b"/mnt/usb"], &mut sys), 0);
        assert_eq!(sys.mounts.len(), 2);
        assert_eq!(sys.pinned_mount_target_ids, alloc::vec![(1, 1), (42, 1042)]);
        assert_eq!(sys.mounts[1].3 & (4096 | 32 | 2 | 4 | 8), 4096 | 32 | 2 | 4 | 8);

        let mut stale_sys = base_restricted_mount_mock(b"/srv/share /mnt/usb none bind,user 0 0\n");
        stale_sys.dirs.push(b"/srv".to_vec());
        stale_sys.dirs.push(b"/srv/share".to_vec());
        stale_sys.stats.insert(b"/srv".to_vec(), FileStat { uid: 0, mode: 0o040755, dev: 1, ino: 20, ..Default::default() });
        stale_sys.stats.insert(b"/srv/share".to_vec(), FileStat { uid: 0, mode: 0o040755, dev: 1, ino: 21, ..Default::default() });
        stale_sys.suppress_mount_id_advance = true;
        assert_ne!(run(b"mount", &[b"/mnt/usb"], &mut stale_sys), 0);
        assert_eq!(stale_sys.umounts, alloc::vec![(b"/mnt/usb".to_vec(), 8)]);

        // 3. `users` fstab grant: unprivileged user MUST NOT unmount a root-initiated mount (no utab),
        //    whereas once alice mounts under `users`, bob CAN unmount alice's `users` mount!
        let mut users_sys = base_restricted_mount_mock(b"/dev/sda1 /mnt/usb ext4 users 0 0\n");
        users_sys.mount_ids.insert(b"/mnt/usb".to_vec(), (70, 1070));
        users_sys.files.insert(
            b"/proc/self/mountinfo".to_vec(),
            b"70 1 8:1 / /mnt/usb rw - ext4 /dev/sda1 rw\n".to_vec(),
        );
        assert_ne!(crate::umount::run(b"umount", &[b"/mnt/usb"], &mut users_sys), 0);
        assert!(users_sys.umounts.is_empty(), "users must not unmount root-mounted fs lacking utab");

        let mut users_lc = base_restricted_mount_mock(b"/dev/sda1 /mnt/usb ext4 users 0 0\n");
        assert_eq!(run(b"mount", &[b"/mnt/usb"], &mut users_lc), 0);
        users_lc.files.insert(
            b"/proc/self/mountinfo".to_vec(),
            b"42 1 8:1 / /mnt/usb rw,nosuid,nodev,noexec - ext4 /dev/sda1 rw\n".to_vec(),
        );
        users_lc.uid = 1001; // bob unmounts alice's `users` mount
        users_lc.euid = 0;
        users_lc.suid = Some(0);
        assert_eq!(crate::umount::run(b"umount", &[b"/mnt/usb"], &mut users_lc), 0);
        assert_eq!(users_lc.umounts.len(), 1);

        // 4. Untrusted symlink inside user-owned `/home/alice` MUST NOT match live `/dev/sdb1` in umount!
        let mut sym_sys = base_restricted_mount_mock(b"/home/alice/disk.img /mnt/usb ext4 user 0 0\n");
        sym_sys.dirs.push(b"/home".to_vec());
        sym_sys.dirs.push(b"/home/alice".to_vec());
        sym_sys.stats.insert(b"/home".to_vec(), FileStat { uid: 0, mode: 0o040755, ..Default::default() });
        sym_sys.stats.insert(b"/home/alice".to_vec(), FileStat { uid: 1000, mode: 0o040755, ..Default::default() });
        sym_sys.symlinks.insert(b"/home/alice/disk.img".to_vec(), b"/dev/sdb1".to_vec());
        sym_sys.files.insert(b"/dev/sdb1".to_vec(), Vec::new());
        sym_sys.mount_ids.insert(b"/mnt/usb".to_vec(), (80, 1080));
        sym_sys.files.insert(
            b"/proc/self/mountinfo".to_vec(),
            b"80 1 8:17 / /mnt/usb rw - ext4 /dev/sdb1 rw\n".to_vec(),
        );
        sym_sys.files.insert(
            b"/run/mount/utab".to_vec(),
            b"UNIQID=1080 SRC=/home/alice/disk.img TARGET=/mnt/usb ROOT=/ OPTS=user=alice\n".to_vec(),
        );
        assert_ne!(crate::umount::run(b"umount", &[b"/mnt/usb"], &mut sym_sys), 0);
        assert!(sym_sys.umounts.is_empty());

        // 5. Caller with temporarily-dropped euid == uid (1000) but saved-set-uid suid == 0 is treated
        //    as restricted (cannot invoke arbitrary two-arg privileged mount) and suid is scrubbed!
        let mut suid_sys = base_restricted_mount_mock(b"/dev/sda1 /mnt/usb ext4 user 0 0\n");
        suid_sys.euid = 1000;
        suid_sys.suid = Some(0);
        assert_ne!(run(b"mount", &[b"/dev/sda1", b"/mnt/usb"], &mut suid_sys), 0);
        assert!(suid_sys.mounts.is_empty());
        assert_eq!(suid_sys.suid, Some(1000));
    }
}
