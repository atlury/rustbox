// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::blkid_probe::{probe_partition_table, probe_superblocks};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_exclusive_err, format_ul_try_help, format_ul_version, format_ul_warn,
    format_ul_warnx, parse_ul_size_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

#[derive(Clone)]
struct WipeDesc {
    offset: u64,
    len: usize,
    magic: Vec<u8>,
    usage: Vec<u8>,
    fs_type: Vec<u8>,
    label: Vec<u8>,
    uuid: Vec<u8>,
}

fn usage(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(rustbox_core::diag::short_program_name(program_name))
        .unwrap_or("wipefs");
    format!(
        concat!(
            "\nUsage:\n",
            " {prog} [options] <device>\n\n",
            "Wipe signatures from a device.\n\n",
            "Options:\n",
            " -a, --all            wipe all magic strings (BE CAREFUL!)\n",
            " -b, --backup[=<dir>] create a signature backup in <dir> or $HOME\n",
            " -f, --force          force erasure\n",
            " -i, --noheadings     don't print headings\n",
            " -J, --json           use JSON output format\n",
            " -n, --no-act         do everything except the actual write() call\n",
            " -o, --offset <num>   offset to erase, in bytes\n",
            " -O, --output <list>  COLUMNS to display (see below)\n",
            " -p, --parsable       print out in parsable instead of printable format\n",
            " -q, --quiet          suppress output messages\n",
            " -t, --types <list>   limit the set of filesystem, RAIDs or partition tables\n",
            "     --lock[=<mode>] use exclusive device lock (yes, no or nonblock)\n",
            " -h, --help           display this help\n",
            " -V, --version        display version\n\n",
            "Arguments:\n",
            " Values for <num> may be followed by a suffix: KiB, MiB,\n",
            " GiB, TiB, PiB, EiB, ZiB, or YiB (where the \"iB\" is optional).\n\n",
            "Available output columns:\n",
            "     UUID  partition/filesystem UUID\n",
            "    LABEL  filesystem LABEL\n",
            "   LENGTH  magic string length\n",
            "     TYPE  superblock type\n",
            "   OFFSET  magic string offset\n",
            "    USAGE  type description\n",
            "   DEVICE  block device name\n\n",
            "For more details see wipefs(8).\n"
        ),
        prog = prog
    )
    .into_bytes()
}

fn scan_all_signatures(
    sys: &mut dyn Sys,
    fd: i32,
    dev_size: u64,
    type_filter: &[Vec<u8>],
    offsets_filter: &[u64],
) -> Vec<WipeDesc> {
    let mut read_at = |off: u64, buf: &mut [u8]| -> usize {
        if sys.lseek_set(fd, off as i64).is_err() {
            return 0;
        }
        let mut got = 0usize;
        while got < buf.len() {
            match sys.read_fd(fd, &mut buf[got..]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(_) => break,
            }
        }
        got
    };

    let mut descs = Vec::new();
    let sbs = probe_superblocks(dev_size, &[], &mut read_at);
    for sb in sbs {
        if !type_filter.is_empty() && !type_filter.iter().any(|t| t.as_slice() == sb.fs_type) {
            continue;
        }
        if !offsets_filter.is_empty() && !offsets_filter.contains(&sb.magic_offset) {
            continue;
        }
        descs.push(WipeDesc {
            offset: sb.magic_offset,
            len: sb.magic_bytes.len(),
            magic: sb.magic_bytes,
            usage: sb.usage.to_vec(),
            fs_type: sb.fs_type.to_vec(),
            label: sb.label,
            uuid: sb.uuid,
        });
    }

    let mut hidden: Vec<(u64, u64)> = Vec::new();
    for _ in 0..8 {
        let Some(pt) = probe_partition_table(dev_size, 512, &hidden, None, |off, buf| read_at(off, buf)) else {
            break;
        };
        if !pt.magic_bytes.is_empty() {
            hidden.push((pt.magic_offset, pt.magic_bytes.len() as u64));
        } else {
            break;
        }
        let keep_t = type_filter.is_empty() || type_filter.iter().any(|t| t.as_slice() == pt.scheme);
        let keep_o = offsets_filter.is_empty() || offsets_filter.contains(&pt.magic_offset);
        if keep_t && keep_o {
            descs.push(WipeDesc {
                offset: pt.magic_offset,
                len: pt.magic_bytes.len(),
                magic: pt.magic_bytes,
                usage: b"partition-table".to_vec(),
                fs_type: pt.scheme.to_vec(),
                label: Vec::new(),
                uuid: pt.pt_uuid,
            });
        }
    }

    descs
}

fn dev_size_of(sys: &mut dyn Sys, fd: i32) -> u64 {
    match sys.fstat_fd(fd) {
        Ok(st) => {
            if (st.mode & 0o170000) == 0o060000 {
                sys.blkdev_get_size_bytes(fd).unwrap_or(0)
            } else {
                st.size.max(0) as u64
            }
        }
        Err(_) => 0,
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const OPT_LOCK: i32 = 256;

    let specs = [
        OptSpec { long: "all", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
        OptSpec { long: "backup", short: Some(b'b'), arg_kind: OptArgKind::Optional, val: b'b' as i32 },
        OptSpec { long: "force", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
        OptSpec { long: "noheadings", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
        OptSpec { long: "json", short: Some(b'J'), arg_kind: OptArgKind::None, val: b'J' as i32 },
        OptSpec { long: "lock", short: None, arg_kind: OptArgKind::Optional, val: OPT_LOCK },
        OptSpec { long: "no-act", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
        OptSpec { long: "offset", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
        OptSpec { long: "output", short: Some(b'O'), arg_kind: OptArgKind::Required, val: b'O' as i32 },
        OptSpec { long: "parsable", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
        OptSpec { long: "quiet", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
        OptSpec { long: "types", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    ];

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &specs,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut all = false;
    let mut backup_dir: Option<Vec<u8>> = None;
    let mut force = false;
    let mut noact = false;
    let mut quiet = false;
    let mut noheadings = false;
    let mut parsable = false;
    let mut excl_mode: Option<&[u8]> = None;
    let mut offsets: Vec<u64> = Vec::new();
    let mut types_filter: Vec<Vec<u8>> = Vec::new();
    let mut cols: Vec<Vec<u8>> = Vec::new();
    let mut lock_mode = crate::common::DeviceLockMode::No;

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
                    if let Some(prev) = excl_mode {
                        if prev != b"all" {
                            emit_stderr(sys, &format_ul_exclusive_err(program_name, prev, b"all"));
                            return 1;
                        }
                    }
                    excl_mode = Some(b"all");
                    all = true;
                } else if v == b'o' as i32 {
                    if let Some(prev) = excl_mode {
                        if prev != b"offset" {
                            emit_stderr(sys, &format_ul_exclusive_err(program_name, prev, b"offset"));
                            return 1;
                        }
                    }
                    excl_mode = Some(b"offset");
                    match parse_ul_size_or_err(program_name, arg.as_deref().unwrap_or(b""), b"invalid offset") {
                        Ok(off) => {
                            if !offsets.contains(&off) {
                                offsets.push(off);
                            }
                        }
                        Err(m) => {
                            emit_stderr(sys, &m);
                            return 1;
                        }
                    }
                } else if v == b'O' as i32 {
                    if let Some(prev) = excl_mode {
                        if prev != b"output" {
                            emit_stderr(sys, &format_ul_exclusive_err(program_name, prev, b"output"));
                            return 1;
                        }
                    }
                    excl_mode = Some(b"output");
                    for p in arg.as_deref().unwrap_or(b"").split(|&b| b == b',') {
                        if !p.is_empty() {
                            cols.push(p.to_vec());
                        }
                    }
                } else if v == b'b' as i32 {
                    if let Some(dir) = arg.as_deref().filter(|s| !s.is_empty()) {
                        backup_dir = Some(dir.to_vec());
                    } else if let Some(home) = sys.env_var(b"HOME").filter(|s| !s.is_empty()) {
                        backup_dir = Some(home);
                    } else {
                        emit_stderr(
                            sys,
                            &format_ul_warnx(
                                program_name,
                                b"failed to create a signature backup, $HOME undefined",
                            ),
                        );
                        return 1;
                    }
                } else if v == b'f' as i32 {
                    force = true;
                } else if v == b'i' as i32 {
                    noheadings = true;
                } else if v == b'n' as i32 {
                    noact = true;
                } else if v == b'p' as i32 {
                    parsable = true;
                    noheadings = true;
                } else if v == b'q' as i32 {
                    quiet = true;
                } else if v == OPT_LOCK {
                    match crate::common::parse_device_lock_mode(arg.as_deref()) {
                        Ok(m) => lock_mode = m,
                        Err(()) => {
                            emit_stderr(
                                sys,
                                &format_ul_warnx(program_name, b"unsupported lock mode"),
                            );
                            return 1;
                        }
                    }
                } else if v == b't' as i32 {
                    for p in arg.as_deref().unwrap_or(b"").split(|&b| b == b',') {
                        if !p.is_empty() {
                            types_filter.push(p.to_vec());
                        }
                    }
                }
            }
        }
    }

    if parsed.operands.is_empty() {
        let mut msg = format_ul_warnx(program_name, b"no device specified");
        msg.extend_from_slice(&format_ul_try_help(program_name));
        emit_stderr(sys, &msg);
        return 1;
    }

    if backup_dir.is_some() && !all && offsets.is_empty() {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"The --backup option is meaningless in this context"),
        );
    }

    if !all && offsets.is_empty() {
        // Print only
        if cols.is_empty() {
            cols = if parsable {
                [b"OFFSET".as_slice(), b"UUID", b"LABEL", b"TYPE"].iter().map(|c| c.to_vec()).collect()
            } else {
                [b"DEVICE".as_slice(), b"OFFSET", b"TYPE", b"UUID", b"LABEL"].iter().map(|c| c.to_vec()).collect()
            };
        }
        let mut rows: Vec<(Vec<u8>, WipeDesc)> = Vec::new();
        for dev in &parsed.operands {
            let fd = match sys.open_ro_flags(dev, true) {
                Ok(fd) => fd,
                Err(e) => {
                    let mut msg = b"error: ".to_vec();
                    msg.extend_from_slice(dev);
                    msg.extend_from_slice(b": probing initialization failed");
                    emit_stderr(sys, &format_ul_warn(program_name, &msg, e));
                    return 1;
                }
            };
            let sz = dev_size_of(sys, fd);
            for d in scan_all_signatures(sys, fd, sz, &types_filter, &[]) {
                rows.push((dev.to_vec(), d));
            }
            let _ = sys.close_fd(fd);
        }
        if rows.is_empty() {
            return 0;
        }
        let mut out = Vec::new();
        if !noheadings {
            for (i, c) in cols.iter().enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                out.extend_from_slice(c);
            }
            out.push(b'\n');
        }
        for (dev, d) in rows {
            for (i, c) in cols.iter().enumerate() {
                if i > 0 {
                    out.push(if parsable { b',' } else { b' ' });
                }
                let val: Vec<u8> = match c.as_slice() {
                    b"DEVICE" => dev.clone(),
                    b"OFFSET" => format!("0x{:x}", d.offset).into_bytes(),
                    b"TYPE" => d.fs_type.clone(),
                    b"UUID" => d.uuid.clone(),
                    b"LABEL" => d.label.clone(),
                    b"USAGE" => d.usage.clone(),
                    b"LENGTH" => format!("{}", d.len).into_bytes(),
                    _ => Vec::new(),
                };
                out.extend_from_slice(&val);
            }
            out.push(b'\n');
        }
        return if write_stdout_checked(sys, program_name, &out, 1).is_ok() { 0 } else { 1 };
    }

    // Erase mode
    for dev in &parsed.operands {
        let fd = match sys.open_blkzone_dev(dev, true, !force) {
            Ok(fd) => fd,
            Err(e) => {
                let mut msg = b"error: ".to_vec();
                msg.extend_from_slice(dev);
                msg.extend_from_slice(b": probing initialization failed");
                emit_stderr(sys, &format_ul_warn(program_name, &msg, e));
                return 1;
            }
        };
        if let Err(e) = crate::common::apply_device_lock(sys, fd, lock_mode) {
            let _ = sys.close_fd(fd);
            let mut msg = b"error: ".to_vec();
            msg.extend_from_slice(dev);
            msg.extend_from_slice(b": failed to lock device");
            emit_stderr(sys, &format_ul_warn(program_name, &msg, e));
            return 1;
        }
        let sz = dev_size_of(sys, fd);
        let found = scan_all_signatures(sys, fd, sz, &types_filter, &offsets);
        for d in &found {
            if !noact {
                if let Some(ref bdir) = backup_dir {
                    let base = rustbox_core::diag::short_program_name(dev);
                    let mut bak_name = Vec::with_capacity(base.len() + 24);
                    bak_name.extend_from_slice(b"wipefs-");
                    bak_name.extend_from_slice(base);
                    bak_name.extend_from_slice(format!("-0x{:08x}.bak", d.offset).as_bytes());
                    let mut bak_path = bdir.clone();
                    if !bak_path.ends_with(b"/") {
                        bak_path.push(b'/');
                    }
                    bak_path.extend_from_slice(&bak_name);
                    let bfd = match sys.open_dir_at(rustbox_sys::AT_FDCWD, bdir, false) {
                        Ok(dfd) => {
                            let r = match sys.openat2_resolve(
                                dfd,
                                &bak_name,
                                rustbox_sys::DD_O_CREAT
                                    | rustbox_sys::DD_O_EXCL
                                    | rustbox_sys::DD_O_NOFOLLOW,
                                true,
                                false,
                                0o600,
                                crate::safe_fs::STRICT_BENEATH_FLAGS,
                            ) {
                                Err(38) => sys.open_create_at_nofollow(dfd, &bak_name, 0o600, false, true),
                                other => other,
                            };
                            let _ = sys.close_fd(dfd);
                            r
                        }
                        Err(38) => sys.open_create_mode(&bak_path, 0o600, false, true),
                        Err(e) => Err(e),
                    };
                    let bfd = match bfd {
                        Ok(fd) => fd,
                        Err(e) => {
                            let mut msg = b"failed to create backup file ".to_vec();
                            msg.extend_from_slice(&bak_path);
                            emit_stderr(sys, &format_ul_warn(program_name, &msg, e));
                            let _ = sys.close_fd(fd);
                            return 1;
                        }
                    };
                    if let Err(e) = sys.write_fd(bfd, &d.magic) {
                        let mut msg = b"failed to write backup file ".to_vec();
                        msg.extend_from_slice(&bak_path);
                        emit_stderr(sys, &format_ul_warn(program_name, &msg, e));
                        let _ = sys.close_fd(bfd);
                        let _ = sys.close_fd(fd);
                        return 1;
                    }
                    if let Err(e) = sys.fsync_fd(bfd, false) {
                        if e != 38 && e != 22 {
                            let mut msg = b"failed to sync backup file ".to_vec();
                            msg.extend_from_slice(&bak_path);
                            emit_stderr(sys, &format_ul_warn(program_name, &msg, e));
                            let _ = sys.close_fd(bfd);
                            let _ = sys.close_fd(fd);
                            return 1;
                        }
                    }
                    if let Err(e) = sys.close_fd(bfd) {
                        let mut msg = b"failed to close backup file ".to_vec();
                        msg.extend_from_slice(&bak_path);
                        emit_stderr(sys, &format_ul_warn(program_name, &msg, e));
                        let _ = sys.close_fd(fd);
                        return 1;
                    }
                }
            }
            if !noact && d.len > 0 {
                let zeros = vec![0u8; d.len];
                if sys.lseek_set(fd, d.offset as i64).is_err() || sys.write_fd(fd, &zeros).is_err() {
                    let msg = format!(
                        "{}: failed to erase {} magic string at offset 0x{:08x}",
                        core::str::from_utf8(dev).unwrap_or(""),
                        core::str::from_utf8(&d.fs_type).unwrap_or(""),
                        d.offset
                    );
                    emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                    let _ = sys.close_fd(fd);
                    return 1;
                }
            }
            if !quiet {
                let mut hex = Vec::new();
                for (i, b) in d.magic.iter().enumerate() {
                    if i > 0 {
                        hex.push(b' ');
                    }
                    hex.extend_from_slice(format!("{b:02x}").as_bytes());
                }
                let unit = if d.len == 1 { "byte was" } else { "bytes were" };
                let line = format!(
                    "{}: {} {} erased at offset 0x{:08x} ({}): {}\n",
                    core::str::from_utf8(dev).unwrap_or(""),
                    d.len,
                    unit,
                    d.offset,
                    core::str::from_utf8(&d.fs_type).unwrap_or(""),
                    core::str::from_utf8(&hex).unwrap_or(""),
                );
                let _ = write_stdout_checked(sys, program_name, line.as_bytes(), 1);
            }
        }
        for &req_off in &offsets {
            if !found.iter().any(|d| d.offset == req_off) && !quiet {
                let msg = format!(
                    "{}: offset 0x{:x} not found",
                    core::str::from_utf8(dev).unwrap_or(""),
                    req_off
                );
                emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
            }
        }
        if !noact {
            if let Err(e) = sys.fsync_fd(fd, false) {
                if e != 22 && e != 38 {
                    let _ = sys.close_fd(fd);
                    emit_stderr(sys, &format_ul_warn(program_name, b"fsync failed", e));
                    return 1;
                }
            }
        }
        if let Err(e) = sys.close_fd(fd) {
            emit_stderr(sys, &format_ul_warn(program_name, b"close failed", e));
            return 1;
        }
    }

    0
}
