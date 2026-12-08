// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::{append_strerror, short_program_name};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    FstabEntry, decode_fstab_octal, mount_strip_magic, parse_fstab_entries,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const MNT_EX_USAGE: i32 = 1;
const MNT_EX_FAIL: i32 = 32;

const SPECS_PART1: [OptSpec<'static>; 24] = [
    OptSpec { long: "all", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "no-canonicalize", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "beneath", short: None, arg_kind: OptArgKind::None, val: 256 },
    OptSpec { long: "exclusive", short: None, arg_kind: OptArgKind::None, val: 257 },
    OptSpec { long: "fake", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "fork", short: Some(b'F'), arg_kind: OptArgKind::None, val: b'F' as i32 },
    OptSpec { long: "fstab", short: Some(b'T'), arg_kind: OptArgKind::Required, val: b'T' as i32 },
    OptSpec { long: "internal-only", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
    OptSpec { long: "show-labels", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "map-groups", short: None, arg_kind: OptArgKind::Required, val: 258 },
    OptSpec { long: "map-users", short: None, arg_kind: OptArgKind::Required, val: 259 },
    OptSpec { long: "mkdir", short: Some(b'm'), arg_kind: OptArgKind::Optional, val: b'm' as i32 },
    OptSpec { long: "no-mtab", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "options-mode", short: None, arg_kind: OptArgKind::Required, val: 260 },
    OptSpec { long: "options-source", short: None, arg_kind: OptArgKind::Required, val: 261 },
    OptSpec { long: "options-source-force", short: None, arg_kind: OptArgKind::None, val: 262 },
    OptSpec { long: "onlyonce", short: None, arg_kind: OptArgKind::None, val: 263 },
    OptSpec { long: "options", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "test-opts", short: Some(b'O'), arg_kind: OptArgKind::Required, val: b'O' as i32 },
    OptSpec { long: "ro", short: None, arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "read-only", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "types", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
    OptSpec { long: "source", short: None, arg_kind: OptArgKind::Required, val: 264 },
    OptSpec { long: "target", short: None, arg_kind: OptArgKind::Required, val: 265 },
];

const SPECS_PART2: [OptSpec<'static>; 19] = [
    OptSpec { long: "target-prefix", short: None, arg_kind: OptArgKind::Required, val: 266 },
    OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "rw", short: None, arg_kind: OptArgKind::None, val: b'w' as i32 },
    OptSpec { long: "read-write", short: Some(b'w'), arg_kind: OptArgKind::None, val: b'w' as i32 },
    OptSpec { long: "namespace", short: Some(b'N'), arg_kind: OptArgKind::Required, val: b'N' as i32 },
    OptSpec { long: "label", short: Some(b'L'), arg_kind: OptArgKind::Required, val: b'L' as i32 },
    OptSpec { long: "uuid", short: Some(b'U'), arg_kind: OptArgKind::Required, val: b'U' as i32 },
    OptSpec { long: "bind", short: Some(b'B'), arg_kind: OptArgKind::None, val: b'B' as i32 },
    OptSpec { long: "move", short: Some(b'M'), arg_kind: OptArgKind::None, val: b'M' as i32 },
    OptSpec { long: "rbind", short: Some(b'R'), arg_kind: OptArgKind::None, val: b'R' as i32 },
    OptSpec { long: "make-shared", short: None, arg_kind: OptArgKind::None, val: 267 },
    OptSpec { long: "make-slave", short: None, arg_kind: OptArgKind::None, val: 268 },
    OptSpec { long: "make-private", short: None, arg_kind: OptArgKind::None, val: 269 },
    OptSpec { long: "make-unbindable", short: None, arg_kind: OptArgKind::None, val: 270 },
    OptSpec { long: "make-rshared", short: None, arg_kind: OptArgKind::None, val: 271 },
    OptSpec { long: "make-rslave", short: None, arg_kind: OptArgKind::None, val: 272 },
    OptSpec { long: "make-rprivate", short: None, arg_kind: OptArgKind::None, val: 273 },
    OptSpec { long: "make-runbindable", short: None, arg_kind: OptArgKind::None, val: 274 },
    OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
];

const VER_SPEC: [OptSpec<'static>; 1] = [OptSpec {
    long: "version",
    short: Some(b'V'),
    arg_kind: OptArgKind::None,
    val: b'V' as i32,
}];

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

fn parse_mount_opt_list(opts: &[u8], mut flags: u32, force_user_restrictions: bool) -> (u32, Vec<Vec<u8>>) {
    let mut data_opts: Vec<Vec<u8>> = Vec::new();
    if force_user_restrictions {
        // Per util-linux mount(8): user/users/owner/group imply nosuid,nodev,noexec
        // unless explicitly overridden later in the same fstab option list.
        flags |= 2 | 4 | 8;
    }
    for tok in opts.split(|&b| b == b',') {
        match tok {
            b"defaults" | b"auto" | b"noauto" | b"nofail" | b"user" | b"users" | b"nouser"
            | b"owner" | b"group" | b"_netdev" | b"comment" | b"" => {}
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
    let mut out = Vec::new();
    for line in raw.split(|&b| b == b'\n') {
        let cols: Vec<&[u8]> = line
            .split(|&b| b == b' ' || b == b'\t' || b == b'\r')
            .filter(|c| !c.is_empty())
            .collect();
        if cols.len() >= 5 {
            out.push(decode_fstab_octal(cols[4]));
        }
    }
    out
}

fn fstab_authorizes_user_mount(entry: &FstabEntry, sys: &dyn Sys) -> bool {
    if entry.has_option(b"user") || entry.has_option(b"users") {
        return true;
    }
    let ruid = sys.getuid();
    if entry.has_option(b"owner") {
        if let Ok(st) = sys.stat(&entry.spec, true) {
            if st.uid == ruid {
                return true;
            }
        }
    }
    if entry.has_option(b"group") {
        if let Ok(st) = sys.stat(&entry.spec, true) {
            if st.gid == sys.getgid() {
                return true;
            }
            if let Ok(groups) = sys.getgroups() {
                if groups.contains(&st.gid) {
                    return true;
                }
            }
        }
    }
    false
}

fn matches_type_filter(fstype: &[u8], filter: Option<&[u8]>) -> bool {
    let Some(f) = filter else {
        return true;
    };
    let (neg, list) = if let Some(rest) = f.strip_prefix(b"no") {
        (true, rest)
    } else {
        (false, f)
    };
    let mut matched = false;
    for tok in list.split(|&b| b == b',') {
        if tok == fstype {
            matched = true;
            break;
        }
    }
    if neg { !matched } else { matched }
}

fn matches_test_opts(opts: &[u8], filter: Option<&[u8]>) -> bool {
    let Some(f) = filter else {
        return true;
    };
    for req in f.split(|&b| b == b',') {
        if req.is_empty() {
            continue;
        }
        let (neg, needle) = if let Some(rest) = req.strip_prefix(b"no") {
            (true, rest)
        } else {
            (false, req)
        };
        let present = opts.split(|&b| b == b',').any(|t| t == needle);
        if neg == present {
            return false;
        }
    }
    true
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
    let pinned_fd = if restricted {
        match crate::safe_fs::pin_mount_target_no_symlinks(sys, tgt, true) {
            Ok((fd, _)) => Some(fd),
            Err(e) => {
                let mut msg = Vec::new();
                msg.extend_from_slice(prog.as_bytes());
                msg.extend_from_slice(b": ");
                msg.extend_from_slice(tgt);
                msg.extend_from_slice(b": mount target verification failed: ");
                append_strerror(&mut msg, e);
                msg.extend_from_slice(b".\n");
                emit_stderr(sys, &msg);
                return MNT_EX_FAIL;
            }
        }
    } else {
        if let Err(e @ (22 | 40)) = crate::safe_fs::verify_mount_target(sys, tgt, false) {
            let mut msg = Vec::new();
            msg.extend_from_slice(prog.as_bytes());
            msg.extend_from_slice(b": ");
            msg.extend_from_slice(tgt);
            msg.extend_from_slice(b": mount target verification failed: ");
            append_strerror(&mut msg, e);
            msg.extend_from_slice(b".\n");
            emit_stderr(sys, &msg);
            return MNT_EX_FAIL;
        }
        None
    };

    let first_res = match pinned_fd {
        Some(fd) => sys.mount_fs_pinned(src, fd, tgt, fstype, first_flags, joined_data.as_deref()),
        None => sys.mount_fs(src, tgt, fstype, first_flags, joined_data.as_deref()),
    };
    if let Err(e) = first_res {
        if let Some(fd) = pinned_fd {
            let _ = sys.close_fd(fd);
        }
        let mut msg = Vec::new();
        msg.extend_from_slice(prog.as_bytes());
        msg.extend_from_slice(b": ");
        msg.extend_from_slice(tgt);
        msg.extend_from_slice(b": mount system call failed: ");
        append_strerror(&mut msg, e);
        msg.extend_from_slice(b".\n");
        emit_stderr(sys, &msg);
        return MNT_EX_FAIL;
    }
    if need_bind_remount {
        let remount_res = match pinned_fd {
            Some(fd) => sys.mount_fs_pinned(
                None,
                fd,
                tgt,
                None,
                MS_BIND | MS_REMOUNT | (clean_flags & VFS_RESTRICT_MASK),
                None,
            ),
            None => sys.mount_fs(
                None,
                tgt,
                None,
                MS_BIND | MS_REMOUNT | (clean_flags & VFS_RESTRICT_MASK),
                None,
            ),
        };
        if let Err(e) = remount_res {
            let _ = sys.umount_flags(tgt, 0);
            if let Some(fd) = pinned_fd {
                let _ = sys.close_fd(fd);
            }
            let mut msg = Vec::new();
            msg.extend_from_slice(prog.as_bytes());
            msg.extend_from_slice(b": ");
            msg.extend_from_slice(tgt);
            msg.extend_from_slice(b": remount bind flags failed: ");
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
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &specs,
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
        if restricted {
            drop_restricted_privileges(sys);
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
            drop_restricted_privileges(sys);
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
                drop_restricted_privileges(sys);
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
            drop_restricted_privileges(sys);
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
        if !fstab_authorizes_user_mount(ent, sys) {
            drop_restricted_privileges(sys);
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
        }
        let (ent_flags, ent_data) = parse_mount_opt_list(&ent.options, 0, true);
        let ent_fstype = if ent.fstype == b"auto" || ent.fstype == b"none" {
            None
        } else {
            Some(ent.fstype.as_slice())
        };
        let rc = execute_mount_call(
            sys,
            prog,
            Some(&ent.spec),
            &ent.mountpoint,
            ent_fstype,
            ent_flags,
            &ent_data,
            true,
        );
        if rc == 0 && ent.has_option(b"user") {
            // N85: atomically record caller username in /run/mount/utab so the same
            // non-root user can later unmount via restricted `umount`.
            let caller_name = sys
                .read_file(b"/etc/passwd")
                .ok()
                .and_then(|pw| {
                    rustbox_core::passwd::lookup_passwd_by_uid(&pw, sys.getuid())
                        .map(|r| r.name.to_vec())
                });
            let utab_res = match caller_name {
                Some(ref name) => {
                    crate::safe_fs::record_utab_user_mount(sys, &ent.spec, &ent.mountpoint, name)
                }
                None => Err(13),
            };
            if let Err(e) = utab_res {
                let _ = sys.umount_flags(&ent.mountpoint, 0);
                drop_restricted_privileges(sys);
                let mut msg = format!("{prog}: /run/mount/utab: ").into_bytes();
                append_strerror(&mut msg, e);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
                return MNT_EX_FAIL;
            }
        }
        drop_restricted_privileges(sys);
        return rc;
    }

    if let Some(ref ns_spec) = namespace_opt {
        const CLONE_NEWNS: i32 = 0x0002_0000;
        let ns_path: Vec<u8> = if ns_spec.iter().all(|b| b.is_ascii_digit()) && !ns_spec.is_empty() {
            let mut p = b"/proc/".to_vec();
            p.extend_from_slice(ns_spec);
            p.extend_from_slice(b"/ns/mnt");
            p
        } else {
            ns_spec.clone()
        };
        let fd = match sys.open_file_read(&ns_path) {
            Ok(fd) => fd,
            Err(e) => {
                let mut msg = format!("{prog}: cannot open namespace ").into_bytes();
                msg.extend_from_slice(&ns_path);
                msg.extend_from_slice(b": ");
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
                msg.extend_from_slice(fstab_file);
                msg.extend_from_slice(b": ");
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

    #[test]
    fn restricted_user_mount_and_umount_lifecycle_n82_n85() {
        let mut sys = MockSys::default();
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
}
