// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::{append_strerror, short_program_name};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::mount_strip_magic;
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
    let mut fake = false;
    let mut flags: u32 = 0;
    let mut fstype: Option<Vec<u8>> = None;
    let mut source_opt: Option<Vec<u8>> = None;
    let mut target_opt: Option<Vec<u8>> = None;
    let mut target_prefix: Option<Vec<u8>> = None;
    let mut namespace_opt: Option<Vec<u8>> = None;
    let mut map_id_unsupported = false;
    let mut data_opts: Vec<&[u8]> = Vec::new();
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
            OptEvent::Option { val: 102, .. } => fake = true,
            OptEvent::Option { val: 116, arg: Some(a) } => fstype = Some(a.to_vec()),
            OptEvent::Option { val: 114, .. } => flags |= 1,
            OptEvent::Option { val: 119, .. } => flags &= !1,
            OptEvent::Option { val: 66, .. } => flags |= 4096,
            OptEvent::Option { val: 77, .. } => flags |= 8192,
            OptEvent::Option { val: 82, .. } => flags |= 4096 | 16384,
            OptEvent::Option { val: 258 | 259, .. } => map_id_unsupported = true,
            OptEvent::Option { val: 266, arg: Some(a) } => target_prefix = Some(a.to_vec()),
            OptEvent::Option { val: 78, arg: Some(a) } => namespace_opt = Some(a.to_vec()),
            OptEvent::Option { val: 267, .. } => flags |= 1 << 20,
            OptEvent::Option { val: 268, .. } => flags |= 1 << 19,
            OptEvent::Option { val: 269, .. } => flags |= 1 << 18,
            OptEvent::Option { val: 270, .. } => flags |= 1 << 17,
            OptEvent::Option { val: 271, .. } => flags |= (1 << 20) | 16384,
            OptEvent::Option { val: 272, .. } => flags |= (1 << 19) | 16384,
            OptEvent::Option { val: 273, .. } => flags |= (1 << 18) | 16384,
            OptEvent::Option { val: 274, .. } => flags |= (1 << 17) | 16384,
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

    for o in raw_opts {
        for tok in o.split(|&b| b == b',') {
            match tok {
                b"ro" => flags |= 1,
                b"rw" => flags &= !1,
                b"nosuid" => flags |= 2,
                b"nodev" => flags |= 4,
                b"noexec" => flags |= 8,
                b"sync" => flags |= 16,
                b"remount" => flags |= 32,
                b"noatime" => flags |= 1024,
                b"bind" => flags |= 4096,
                b"move" => flags |= 8192,
                b"rbind" => flags |= 4096 | 16384,
                b"" => {}
                other => data_opts.push(other),
            }
        }
    }

    if source_opt.is_none() && target_opt.is_none() && parsed.operands.is_empty() {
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

    let clean_flags = mount_strip_magic(flags) as u64;
    let joined_data: Option<Vec<u8>> = if data_opts.is_empty() {
        None
    } else {
        let mut buf = Vec::new();
        for (i, d) in data_opts.iter().enumerate() {
            if i > 0 {
                buf.push(b',');
            }
            buf.extend_from_slice(d);
        }
        Some(buf)
    };

    const MS_BIND: u64 = 4096;
    const MS_REC: u64 = 16384;
    const MS_REMOUNT: u64 = 32;
    const VFS_RESTRICT_MASK: u64 = 1 | 2 | 4 | 8 | 16 | 1024;
    let is_bind = (clean_flags & MS_BIND) != 0;
    let need_bind_remount = is_bind && (clean_flags & MS_REMOUNT) == 0 && (clean_flags & VFS_RESTRICT_MASK) != 0;
    let first_flags = if need_bind_remount {
        clean_flags & (MS_BIND | MS_REC)
    } else {
        clean_flags
    };

    if let Err(e) = sys.mount_fs(
        src.as_deref(),
        &tgt,
        fstype.as_deref(),
        first_flags,
        joined_data.as_deref(),
    ) {
        let mut msg = Vec::new();
        msg.extend_from_slice(prog.as_bytes());
        msg.extend_from_slice(b": ");
        msg.extend_from_slice(&tgt);
        msg.extend_from_slice(b": mount system call failed: ");
        append_strerror(&mut msg, e);
        msg.extend_from_slice(b".\n");
        emit_stderr(sys, &msg);
        return MNT_EX_FAIL;
    }
    if need_bind_remount {
        if let Err(e) = sys.mount_fs(
            None,
            &tgt,
            None,
            MS_BIND | MS_REMOUNT | (clean_flags & VFS_RESTRICT_MASK),
            None,
        ) {
            let _ = sys.umount_flags(&tgt, 0);
            let mut msg = Vec::new();
            msg.extend_from_slice(prog.as_bytes());
            msg.extend_from_slice(b": ");
            msg.extend_from_slice(&tgt);
            msg.extend_from_slice(b": remount bind flags failed: ");
            append_strerror(&mut msg, e);
            msg.extend_from_slice(b".\n");
            emit_stderr(sys, &msg);
            return MNT_EX_FAIL;
        }
    }
    0
}
