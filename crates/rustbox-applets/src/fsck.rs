// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::util_linux::{format_ul_version, fsck_merge_status};
use rustbox_sys::Sys;

use crate::common::{emit_stderr, write_stdout_checked};

const FSCK_EX_OK: i32 = 0;
const FSCK_EX_ERROR: i32 = 8;
const FSCK_EX_USAGE: i32 = 16;

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(_) => FSCK_EX_ERROR,
    }
}

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [options] -- [fs-options] [<filesystem> ...]\n\nCheck and repair a Linux filesystem.\n\nOptions:\n -A         check all filesystems\n -C [<fd>]  display progress bar; file descriptor is for GUIs\n -l         lock the device to guarantee exclusive access\n -M         do not check mounted filesystems\n -N         do not execute, just show what would be done\n -P         check filesystems in parallel, including root\n -R         skip root filesystem; useful only with '-A'\n -r [<fd>]  report statistics for each device checked;\n            file descriptor is for GUIs\n -s         serialize the checking operations\n -T         do not show the title on startup\n -t <type>  specify filesystem types to be checked;\n            <type> is allowed to be a comma-separated list\n -V         explain what is being done\n\n -?, --help     display this help\n     --version  display version\n\nSee the specific fsck.* commands for available fs-options.\nFor more details see fsck(8).\n"
    )
    .into_bytes()
}

fn parse_optional_fd(s: &[u8]) -> Option<i32> {
    if s.is_empty() || !s.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    core::str::from_utf8(s).ok()?.parse::<i32>().ok()
}

fn probe_device_fstype(dev: &[u8], sys: &mut dyn Sys) -> Option<Vec<u8>> {
    let fd = sys.open_file_read(dev).ok()?;
    let size = match sys.fstat_fd(fd) {
        Ok(st) if (st.mode & 0o170000) == 0o060000 => sys.blkdev_get_size_bytes(fd).unwrap_or(0),
        Ok(st) => st.size.max(0) as u64,
        Err(_) => 0,
    };
    let sbs = rustbox_core::blkid_probe::probe_superblocks(size, &[], |off, out| {
        sys.pread_fd(fd, out, off as i64).unwrap_or(0)
    });
    let _ = sys.close_fd(fd);
    sbs.into_iter().next().map(|sb| sb.fs_type.to_vec())
}

fn find_fsck_prog(fstype: &[u8], sys: &dyn Sys) -> Option<Vec<u8>> {
    let mut name = Vec::from(&b"fsck."[..]);
    name.extend_from_slice(fstype);
    let mut search_dirs: Vec<&[u8]> = Vec::new();
    let path_env = sys.env_var(b"PATH");
    if let Some(ref pe) = path_env {
        for part in pe.split(|&b| b == b':') {
            if !part.is_empty() {
                search_dirs.push(part);
            }
        }
    }
    search_dirs.push(b"/sbin");
    search_dirs.push(b"/usr/sbin");
    search_dirs.push(b"/bin");
    search_dirs.push(b"/usr/bin");

    for dir in search_dirs {
        let mut full = Vec::with_capacity(dir.len() + 1 + name.len());
        full.extend_from_slice(dir);
        if !full.ends_with(b"/") {
            full.push(b'/');
        }
        full.extend_from_slice(&name);
        if sys.stat(&full, true).is_ok() {
            return Some(full);
        }
    }
    None
}

struct FsEntry {
    spec: Vec<u8>,
    mountpoint: Vec<u8>,
    fstype: Vec<u8>,
    passno: i32,
}

fn read_fstab_entries(sys: &dyn Sys) -> Vec<FsEntry> {
    let mut out = Vec::new();
    let data = sys
        .env_var(b"FSTAB_FILE")
        .and_then(|p| sys.read_file(&p).ok())
        .or_else(|| sys.read_file(b"/etc/fstab").ok())
        .unwrap_or_default();
    for raw_line in data.split(|&b| b == b'\n') {
        let line = raw_line.trim_ascii();
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let fields: Vec<&[u8]> = line
            .split(|b| b.is_ascii_whitespace())
            .filter(|s| !s.is_empty())
            .collect();
        if fields.len() < 3 {
            continue;
        }
        let passno = fields
            .get(5)
            .and_then(|s| core::str::from_utf8(s).ok())
            .and_then(|s| s.parse::<i32>().ok())
            .unwrap_or(0);
        out.push(FsEntry {
            spec: fields[0].to_vec(),
            mountpoint: fields[1].to_vec(),
            fstype: fields[2].to_vec(),
            passno,
        });
    }
    out
}

fn is_target_mounted(dev: &[u8], sys: &dyn Sys) -> bool {
    let target_stat = sys.stat(dev, true).ok();
    let Ok(mounts) = sys.read_file(b"/proc/self/mounts") else {
        return false;
    };
    for line in mounts.split(|&b| b == b'\n') {
        let mut fields = line.split(|&b| b == b' ' || b == b'\t').filter(|f| !f.is_empty());
        let Some(src) = fields.next() else {
            continue;
        };
        let Some(mp) = fields.next() else {
            continue;
        };
        if src == dev || mp == dev {
            return true;
        }
        if let Some(ref ts) = target_stat {
            if (ts.mode & 0o170000) == 0o060000 {
                if let Ok(ss) = sys.stat(src, true) {
                    if (ss.mode & 0o170000) == 0o060000 && ss.rdev == ts.rdev && ts.rdev != 0 {
                        return true;
                    }
                }
            } else if let Ok(ms) = sys.stat(mp, true) {
                if ms.dev == ts.dev && ms.ino == ts.ino && ts.ino != 0 {
                    return true;
                }
            }
        }
    }
    false
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);

    let mut doall = false;
    let mut ignore_mounted = false;
    let mut lock_devices = false;
    let mut noexecute = false;
    let mut _parallel_root = false;
    let mut skip_root = false;
    let mut _serialize = false;
    let mut notitle = false;
    let mut verbose = 0u32;
    let mut fstype_filter: Option<Vec<u8>> = None;
    let mut devices: Vec<Vec<u8>> = Vec::new();
    let mut fs_args: Vec<Vec<u8>> = Vec::new();
    let mut opts_for_fsck = false;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i];
        if !opts_for_fsck && arg == b"--help" {
            let h = format_help(prog);
            return emit_out(sys, prog, &h);
        }
        if !opts_for_fsck && arg == b"--version" {
            let v = format_ul_version(prog);
            return emit_out(sys, prog, &v);
        }
        if !opts_for_fsck && arg == b"--" {
            opts_for_fsck = true;
            i += 1;
            continue;
        }
        if !opts_for_fsck && (arg.starts_with(b"/") || arg.contains(&b'=')) {
            devices.push(arg.to_vec());
            i += 1;
            continue;
        }
        if !opts_for_fsck && (!arg.starts_with(b"-") || arg == b"-") {
            fs_args.push(arg.to_vec());
            i += 1;
            continue;
        }
        if opts_for_fsck {
            if arg.starts_with(b"/") || arg.contains(&b'=') {
                devices.push(arg.to_vec());
            } else {
                fs_args.push(arg.to_vec());
            }
            i += 1;
            continue;
        }

        // Parse short flags `-...` matching util-linux `fsck.c`.
        let chars = &arg[1..];
        let mut j = 0usize;
        while j < chars.len() {
            let ch = chars[j];
            match ch {
                b'A' => doall = true,
                b'C' => {
                    let rest = &chars[j + 1..];
                    if !rest.is_empty() {
                        let _ = parse_optional_fd(rest);
                    } else if i + 1 < args.len() && parse_optional_fd(args[i + 1]).is_some() {
                        i += 1;
                    }
                    break;
                }
                b'l' => lock_devices = true,
                b'M' => ignore_mounted = true,
                b'N' => noexecute = true,
                b'P' => _parallel_root = true,
                b'R' => skip_root = true,
                b'r' => {
                    let rest = &chars[j + 1..];
                    if !rest.is_empty() {
                        let _ = parse_optional_fd(rest);
                    } else if i + 1 < args.len() && parse_optional_fd(args[i + 1]).is_some() {
                        i += 1;
                    }
                    break;
                }
                b's' => _serialize = true,
                b'T' => notitle = true,
                b't' => {
                    let rest = &chars[j + 1..];
                    if !rest.is_empty() {
                        fstype_filter = Some(rest.to_vec());
                    } else if i + 1 < args.len() {
                        i += 1;
                        fstype_filter = Some(args[i].to_vec());
                    } else {
                        let _ = emit_stderr(
                            sys,
                            format!(
                                "{}: -t option requires an argument\n",
                                String::from_utf8_lossy(prog)
                            )
                            .as_bytes(),
                        );
                        return FSCK_EX_USAGE;
                    }
                    break;
                }
                b'V' => verbose += 1,
                b'?' => {
                    let h = format_help(prog);
                    return emit_out(sys, prog, &h);
                }
                _ => {
                    let mut forward = Vec::with_capacity(chars.len() - j + 1);
                    forward.push(b'-');
                    forward.extend_from_slice(&chars[j..]);
                    fs_args.push(forward);
                    break;
                }
            }
            j += 1;
        }
        i += 1;
    }

    if !notitle {
        let ver = format_ul_version(prog);
        if emit_out(sys, prog, &ver) != 0 {
            return FSCK_EX_ERROR;
        }
    }

    let fstab = read_fstab_entries(sys);
    let is_explicit = !devices.is_empty();
    let mut targets: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    if is_explicit {
        for dev in devices {
            let ftype = fstab
                .iter()
                .find(|e| e.spec == dev || e.mountpoint == dev)
                .map(|e| e.fstype.clone())
                .or_else(|| fstype_filter.clone())
                .unwrap_or_else(|| b"auto".to_vec());
            targets.push((dev, ftype));
        }
    } else if doall {
        for entry in fstab {
            if entry.passno <= 0
                || entry.fstype == b"none"
                || entry.fstype == b"swap"
                || entry.fstype == b"ignore"
            {
                continue;
            }
            if skip_root && entry.mountpoint == b"/" {
                continue;
            }
            targets.push((entry.spec, entry.fstype));
        }
    }

    let mut status = FSCK_EX_OK as u32;
    for (dev, mut fstype) in targets {
        if fstype == b"auto" {
            if let Some(probed) = probe_device_fstype(&dev, sys) {
                fstype = probed;
            } else if is_explicit {
                let msg = format!(
                    "{}: cannot determine filesystem type for {}\n",
                    String::from_utf8_lossy(prog),
                    String::from_utf8_lossy(&dev)
                );
                emit_stderr(sys, msg.as_bytes());
                status = fsck_merge_status(status, FSCK_EX_ERROR as u32);
                continue;
            }
        }
        if let Some(ref filter) = fstype_filter {
            let allowed = filter
                .split(|&b| b == b',')
                .any(|tok| tok == fstype.as_slice() || tok == b"auto");
            if !allowed {
                continue;
            }
        }
        if ignore_mounted && is_target_mounted(&dev, sys) {
            if verbose > 0 {
                let msg = format!(
                    "{}: skipping mounted filesystem {}\n",
                    String::from_utf8_lossy(prog),
                    String::from_utf8_lossy(&dev)
                );
                let _ = emit_out(sys, prog, msg.as_bytes());
            }
            continue;
        }
        let Some(helper_path) = find_fsck_prog(&fstype, sys) else {
            let msg = format!(
                "{}: error 2 (No such file or directory) while executing fsck.{} for {}\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(&fstype),
                String::from_utf8_lossy(&dev)
            );
            emit_stderr(sys, msg.as_bytes());
            status = fsck_merge_status(status, FSCK_EX_ERROR as u32);
            continue;
        };
        if noexecute || verbose > 0 {
            let mut line = format!(
                "[{} (1) -- {}] fsck.{}",
                String::from_utf8_lossy(&helper_path),
                String::from_utf8_lossy(&dev),
                String::from_utf8_lossy(&fstype)
            );
            for fa in &fs_args {
                line.push(' ');
                line.push_str(&String::from_utf8_lossy(fa));
            }
            line.push(' ');
            line.push_str(&String::from_utf8_lossy(&dev));
            line.push('\n');
            if emit_out(sys, prog, line.as_bytes()) != 0 {
                return FSCK_EX_ERROR;
            }
            if noexecute {
                continue;
            }
        }
        let lock_fd = if lock_devices {
            match sys.open_file_read(&dev) {
                Ok(fd) => {
                    if let Err(e) = sys.flock_exclusive(fd) {
                        let _ = sys.close_fd(fd);
                        let msg = format!(
                            "{}: cannot lock {}: errno {e}\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(&dev)
                        );
                        emit_stderr(sys, msg.as_bytes());
                        status = fsck_merge_status(status, FSCK_EX_ERROR as u32);
                        continue;
                    }
                    Some(fd)
                }
                Err(e) => {
                    let msg = format!(
                        "{}: cannot open {} for locking: errno {e}\n",
                        String::from_utf8_lossy(prog),
                        String::from_utf8_lossy(&dev)
                    );
                    emit_stderr(sys, msg.as_bytes());
                    status = fsck_merge_status(status, FSCK_EX_ERROR as u32);
                    continue;
                }
            }
        } else {
            None
        };
        let mut argv_owned: Vec<Vec<u8>> = Vec::with_capacity(fs_args.len() + 2);
        let mut prog_arg = Vec::from(&b"fsck."[..]);
        prog_arg.extend_from_slice(&fstype);
        argv_owned.push(prog_arg);
        argv_owned.extend(fs_args.iter().cloned());
        argv_owned.push(dev);
        let argv_refs: Vec<&[u8]> = argv_owned.iter().map(|v| v.as_slice()).collect();
        match sys.fork_exec_wait_ns(&helper_path, &argv_refs, None) {
            Ok(rc) => status = fsck_merge_status(status, rc as u32),
            Err(_) => status = fsck_merge_status(status, FSCK_EX_ERROR as u32),
        }
        if let Some(fd) = lock_fd {
            let _ = sys.close_fd(fd);
        }
    }

    status as i32
}
