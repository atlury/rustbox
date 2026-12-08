// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_warn, format_ul_warnx, parse_ul_s32_or_err, parse_ul_size_or_err,
    parse_ul_u32_or_err, parse_ul_u64_or_err, ul_size_to_human,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Endian {
    Native,
    Little,
    Big,
}

const MIN_GOODPAGES: u64 = 10;
const SIGNATURE_OFFSET: usize = 1024;
const DEFAULT_PAGE_SIZE: usize = 4096;

fn usage(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(rustbox_core::diag::short_program_name(program_name))
        .unwrap_or("mkswap");
    format!(
        concat!(
            "\nUsage:\n {prog} [options] device [size]\n\n",
            "Set up a Linux swap area.\n\n",
            "Options:\n",
            " -c, --check               check bad blocks before creating the swap area\n",
            " -f, --force               allow swap size area be larger than device\n",
            " -q, --quiet               suppress output and warning messages\n",
            " -p, --pagesize SIZE       specify page size in bytes\n",
            " -L, --label LABEL         specify label\n",
            " -v, --swapversion NUM     specify swap-space version number\n",
            " -U, --uuid UUID           specify the uuid to use\n",
            " -e, --endianness=<value>  specify the endianness to use (native, little or big)\n",
            " -o, --offset OFFSET       specify the offset in the device\n",
            " -s, --size SIZE           specify the size of a swap file in bytes\n",
            " -F, --file                create a swap file\n",
            "     --verbose             verbose output\n",
            "     --lock[=<mode>]       use exclusive device lock (yes, no or nonblock)\n",
            " -h, --help                display this help\n",
            " -V, --version             display version\n\n",
            "For more details see mkswap(8).\n"
        ),
        prog = prog
    )
    .into_bytes()
}

fn encode_u32(val: u32, end: Endian) -> [u8; 4] {
    match end {
        Endian::Native | Endian::Little => val.to_le_bytes(),
        Endian::Big => val.to_be_bytes(),
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_uuid_bytes(s: &[u8]) -> Option<[u8; 16]> {
    if s.len() != 36 {
        return None;
    }
    if s[8] != b'-' || s[13] != b'-' || s[18] != b'-' || s[23] != b'-' {
        return None;
    }
    let mut out = [0u8; 16];
    let mut idx = 0usize;
    let mut i = 0usize;
    while i < 36 {
        if s[i] == b'-' {
            i += 1;
            continue;
        }
        let hi = hex_val(s[i])?;
        let lo = hex_val(s[i + 1])?;
        out[idx] = (hi << 4) | lo;
        idx += 1;
        i += 2;
    }
    Some(out)
}

fn gen_random_uuid(sys: &mut dyn Sys) -> [u8; 16] {
    let mut buf = [0u8; 16];
    if sys.getrandom(&mut buf).is_err() {
        let sec = sys.clock_realtime_sec().unwrap_or(0) as u64;
        let pid = sys.getpid() as u64;
        let mut x = sec ^ pid.rotate_left(17) ^ 0x9e37_79b9_7f4a_7c15;
        for b in &mut buf {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
    }
    buf[6] = (buf[6] & 0x0f) | 0x40;
    buf[8] = (buf[8] & 0x3f) | 0x80;
    buf
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const OPT_LOCK: i32 = 256;
    const OPT_VERBOSE: i32 = 257;
    const SPECS: [OptSpec<'static>; 15] = [
        OptSpec { long: "check", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
        OptSpec { long: "force", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
        OptSpec { long: "quiet", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
        OptSpec { long: "pagesize", short: Some(b'p'), arg_kind: OptArgKind::Required, val: b'p' as i32 },
        OptSpec { long: "label", short: Some(b'L'), arg_kind: OptArgKind::Required, val: b'L' as i32 },
        OptSpec { long: "swapversion", short: Some(b'v'), arg_kind: OptArgKind::Required, val: b'v' as i32 },
        OptSpec { long: "uuid", short: Some(b'U'), arg_kind: OptArgKind::Required, val: b'U' as i32 },
        OptSpec { long: "endianness", short: Some(b'e'), arg_kind: OptArgKind::Required, val: b'e' as i32 },
        OptSpec { long: "offset", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
        OptSpec { long: "size", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
        OptSpec { long: "file", short: Some(b'F'), arg_kind: OptArgKind::None, val: b'F' as i32 },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "lock", short: None, arg_kind: OptArgKind::Optional, val: OPT_LOCK },
        OptSpec { long: "verbose", short: None, arg_kind: OptArgKind::None, val: OPT_VERBOSE },
    ];

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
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

    let mut check = false;
    let mut force = false;
    let mut quiet = false;
    let mut user_pagesize: Option<usize> = None;
    let mut opt_label: Option<Vec<u8>> = None;
    let mut version: i32 = 1;
    let mut opt_uuid: Option<Vec<u8>> = None;
    let mut endianness = Endian::Native;
    let mut offset: u64 = 0;
    let mut filesz: u64 = 0;
    let mut is_file = false;
    let mut seen_c = false;
    let mut seen_q = false;
    let mut lock_mode = crate::common::DeviceLockMode::No;

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                return if write_stdout_checked(sys, program_name, &usage(program_name), 1).is_err() {
                    1
                } else {
                    0
                };
            }
            OptEvent::Version => {
                let short = core::str::from_utf8(rustbox_core::diag::short_program_name(program_name))
                    .unwrap_or("mkswap");
                let ver = format!(
                    "{short} from util-linux 2.42.4 (features: extends-check, nocow, fallocate, blkid-check, uuid)\n"
                );
                return if write_stdout_checked(sys, program_name, ver.as_bytes(), 1).is_err() {
                    1
                } else {
                    0
                };
            }
            OptEvent::Option { val, arg } => match *val {
                x if x == b'h' as i32 => {
                    return if write_stdout_checked(sys, program_name, &usage(program_name), 1).is_err() {
                        1
                    } else {
                        0
                    };
                }
                x if x == b'V' as i32 => {
                    let short = core::str::from_utf8(rustbox_core::diag::short_program_name(program_name))
                        .unwrap_or("mkswap");
                    let ver = format!(
                        "{short} from util-linux 2.42.4 (features: extends-check, nocow, fallocate, blkid-check, uuid)\n"
                    );
                    return if write_stdout_checked(sys, program_name, ver.as_bytes(), 1).is_err() {
                        1
                    } else {
                        0
                    };
                }
                x if x == b'c' as i32 => {
                    if seen_q {
                        emit_stderr(sys, &format_ul_warnx(program_name, b"options --check and --quiet are mutually exclusive"));
                        emit_stderr(sys, &format_ul_try_help(program_name));
                        return 1;
                    }
                    seen_c = true;
                    check = true;
                }
                x if x == b'q' as i32 => {
                    if seen_c {
                        emit_stderr(sys, &format_ul_warnx(program_name, b"options --check and --quiet are mutually exclusive"));
                        emit_stderr(sys, &format_ul_try_help(program_name));
                        return 1;
                    }
                    seen_q = true;
                    quiet = true;
                }
                x if x == b'f' as i32 => force = true,
                x if x == b'p' as i32 => {
                    let a = arg.as_deref().unwrap_or(b"");
                    match parse_ul_u32_or_err(program_name, a, b"parsing page size failed") {
                        Ok(p) => user_pagesize = Some(p as usize),
                        Err(e) => { emit_stderr(sys, &e); return 1; }
                    }
                }
                x if x == b'L' as i32 => opt_label = arg.as_deref().map(|v| v.to_vec()),
                x if x == b'v' as i32 => {
                    let a = arg.as_deref().unwrap_or(b"");
                    match parse_ul_s32_or_err(program_name, a, b"parsing version number failed") {
                        Ok(v) => {
                            if v != 1 {
                                emit_stderr(
                                    sys,
                                    &format_ul_warnx(
                                        program_name,
                                        format!("swapspace version {v} is not supported").as_bytes(),
                                    ),
                                );
                                return 1;
                            }
                            version = v;
                        }
                        Err(e) => { emit_stderr(sys, &e); return 1; }
                    }
                }
                x if x == b'U' as i32 => opt_uuid = arg.as_deref().map(|v| v.to_vec()),
                x if x == b'e' as i32 => {
                    let a = arg.as_deref().unwrap_or(b"");
                    endianness = match a {
                        b"native" => Endian::Native,
                        b"little" => Endian::Little,
                        b"big" => Endian::Big,
                        _ => {
                            let s = core::str::from_utf8(a).unwrap_or("");
                            emit_stderr(
                                sys,
                                &format_ul_warnx(
                                    program_name,
                                    format!("invalid endianness {s} is not supported").as_bytes(),
                                ),
                            );
                            return 1;
                        }
                    };
                }
                x if x == b'o' as i32 => {
                    let a = arg.as_deref().unwrap_or(b"");
                    match parse_ul_u64_or_err(program_name, a, b"invalid offset") {
                        Ok(o) => offset = o,
                        Err(e) => { emit_stderr(sys, &e); return 1; }
                    }
                }
                x if x == b's' as i32 => {
                    let a = arg.as_deref().unwrap_or(b"");
                    match parse_ul_size_or_err(program_name, a, b"invalid size") {
                        Ok(s) => filesz = s,
                        Err(e) => { emit_stderr(sys, &e); return 1; }
                    }
                }
                x if x == b'F' as i32 => is_file = true,
                x if x == OPT_LOCK => {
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
                }
                _ => {}
            },
        }
    }

    if parsed.operands.len() > 2 {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"only one device argument is currently supported"),
        );
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let uuid = if let Some(ref u) = opt_uuid {
        if u == b"clear" {
            [0u8; 16]
        } else if u == b"random" || u == b"time" {
            gen_random_uuid(sys)
        } else if let Some(parsed_u) = parse_uuid_bytes(u) {
            parsed_u
        } else {
            emit_stderr(sys, &format_ul_warnx(program_name, b"error: parsing UUID failed"));
            return 1;
        }
    } else {
        gen_random_uuid(sys)
    };

    let pagesize = user_pagesize.unwrap_or(DEFAULT_PAGE_SIZE);
    if !(1024..=65536).contains(&pagesize) || !pagesize.is_power_of_two() {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, format!("Bad user-specified page size {pagesize}").as_bytes()),
        );
        return 1;
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"error: Nowhere to set up swap on?"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let devname = parsed.operands[0];
    let use_st = crate::common::check_device_use(sys, devname);
    if use_st.mounted || use_st.swap_active {
        let mut msg = devname.to_vec();
        msg.extend_from_slice(b": is mounted or active swap; will not make swapspace here");
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        return 1;
    }
    let mut npages = 0u64;
    if parsed.operands.len() == 2 {
        match parse_ul_u64_or_err(program_name, parsed.operands[1], b"invalid block count argument") {
            Ok(blks) => npages = blks / (pagesize as u64 / 1024),
            Err(e) => { emit_stderr(sys, &e); return 1; }
        }
    }

    let total_bytes: u64 = if is_file && filesz > 0 {
        filesz
    } else {
        let fd = match sys.open_file_read(devname) {
            Ok(fd) => fd,
            Err(errno) => {
                let mut msg = b"cannot open ".to_vec();
                msg.extend_from_slice(devname);
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                return 1;
            }
        };
        let sz = match sys.fstat_fd(fd) {
            Ok(st) if (st.mode & 0o170000) == 0o060000 => sys.blkdev_get_size_bytes(fd).unwrap_or(0),
            Ok(st) => st.size.max(0) as u64,
            Err(_) => 0,
        };
        let _ = sys.close_fd(fd);
        sz
    };

    if offset > total_bytes {
        emit_stderr(sys, &format_ul_warnx(program_name, b"offset larger than file size"));
        return 1;
    }
    let sz_pages = (total_bytes - offset) / pagesize as u64;
    if npages == 0 {
        npages = sz_pages;
    } else if npages > sz_pages && !force {
        let req_kib = npages * (pagesize as u64 / 1024);
        let dev_kib = sz_pages * (pagesize as u64 / 1024);
        emit_stderr(
            sys,
            &format_ul_warnx(
                program_name,
                format!("error: size {req_kib} KiB is larger than device size {dev_kib} KiB").as_bytes(),
            ),
        );
        return 1;
    }

    if npages < MIN_GOODPAGES {
        let min_kib = MIN_GOODPAGES * pagesize as u64 / 1024;
        emit_stderr(
            sys,
            &format_ul_warnx(
                program_name,
                format!("error: swap area needs to be at least {min_kib} KiB").as_bytes(),
            ),
        );
        return 1;
    }
    if npages > u32::MAX as u64 {
        npages = u32::MAX as u64;
    }

    let st_opt = sys.stat(devname, true).ok();
    let fd = if is_file {
        if let Some(st) = st_opt {
            if (st.mode & 0o170000) != 0o100000 {
                let s = core::str::from_utf8(devname).unwrap_or("");
                emit_stderr(
                    sys,
                    &format_ul_warnx(
                        program_name,
                        format!("cannot create swap file {s}: node isn't regular file").as_bytes(),
                    ),
                );
                return 1;
            }
            if let Err(errno) = sys.chmod_path(devname, 0o600) {
                let mut msg = b"cannot set permissions on swap file ".to_vec();
                msg.extend_from_slice(devname);
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                return 1;
            }
        }
        let fd = match sys.open_create_mode(devname, 0o600, false, false) {
            Ok(fd) => fd,
            Err(errno) => {
                let mut msg = b"cannot open ".to_vec();
                msg.extend_from_slice(devname);
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                return 1;
            }
        };
        let _ = sys.chmod_path(devname, 0o600);
        fd
    } else {
        if st_opt.is_none() {
            let mut msg = b"stat of ".to_vec();
            msg.extend_from_slice(devname);
            msg.extend_from_slice(b" failed");
            emit_stderr(sys, &format_ul_warn(program_name, &msg, 2));
            return 1;
        }
        match crate::safe_fs::open_block_or_image_verified(sys, devname, true, false) {
            Ok(vdev) => vdev.fd,
            Err(errno) => {
                let mut msg = b"cannot open ".to_vec();
                msg.extend_from_slice(devname);
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                return 1;
            }
        }
    };

    if let Err(errno) = crate::common::apply_device_lock(sys, fd, lock_mode) {
        let _ = sys.close_fd(fd);
        let mut msg = devname.to_vec();
        msg.extend_from_slice(b": failed to lock device");
        emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
        return 1;
    }

    if is_file && filesz > 0 {
        if let Err(errno) = sys.ftruncate_fd(fd, filesz as i64) {
            let _ = sys.close_fd(fd);
            let mut msg = b"couldn't allocate swap file ".to_vec();
            msg.extend_from_slice(devname);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return 1;
        }
    }

    let mut badpages: Vec<u32> = Vec::new();
    let max_badpages = (pagesize.saturating_sub(SIGNATURE_OFFSET + 128 + 10)) / 4;
    if check {
        let mut scan_buf = vec![0u8; pagesize];
        for p in 0..npages {
            let p_off = offset.saturating_add(p.saturating_mul(pagesize as u64)) as i64;
            match sys.pread_fd(fd, &mut scan_buf, p_off) {
                Ok(n) if n == pagesize => {}
                _ => {
                    if p == 0 {
                        let _ = sys.close_fd(fd);
                        emit_stderr(
                            sys,
                            &format_ul_warnx(program_name, b"swap header page 0 is unreadable"),
                        );
                        return 1;
                    }
                    if badpages.len() >= max_badpages {
                        let _ = sys.close_fd(fd);
                        emit_stderr(
                            sys,
                            &format_ul_warnx(program_name, b"too many bad pages"),
                        );
                        return 1;
                    }
                    badpages.push(p as u32);
                }
            }
        }
        if !badpages.is_empty() && !quiet {
            let msg = format!("{} bad page(s)\n", badpages.len());
            let _ = write_stdout_checked(sys, program_name, msg.as_bytes(), 1);
        }
    }

    if let Ok(st) = sys.fstat_fd(fd) {
        let ftype = st.mode & 0o170000;
        let perm_mask = if ftype == 0o060000 { 0o7007 } else { 0o7077 };
        if !quiet && (st.mode & perm_mask) != 0 {
            let s = core::str::from_utf8(devname).unwrap_or("");
            emit_stderr(
                sys,
                &format_ul_warnx(
                    program_name,
                    format!("{s}: insecure permissions {:04o}, fix with: chmod {:04o} {s}", st.mode & 0o7777, !perm_mask & 0o666).as_bytes(),
                ),
            );
        }
        if !quiet && sys.getuid() == 0 && ftype == 0o100000 && st.uid != 0 {
            let s = core::str::from_utf8(devname).unwrap_or("");
            emit_stderr(
                sys,
                &format_ul_warnx(
                    program_name,
                    format!("{s}: insecure file owner {}, fix with: chown 0:0 {s}", st.uid).as_bytes(),
                ),
            );
        }
    }

    if force {
        let _ = sys.lseek_set(fd, 0);
        let zeros = [0u8; 1024];
        if sys.write_fd(fd, &zeros).is_err() {
            let _ = sys.close_fd(fd);
            emit_stderr(sys, &format_ul_warnx(program_name, b"unable to erase bootbits sectors"));
            return 1;
        }
    }

    let bytes_sz = (npages - 1) * pagesize as u64;
    if !quiet {
        let h = ul_size_to_human(bytes_sz, true, true, true);
        let hs = core::str::from_utf8(&h).unwrap_or("");
        let msg = format!("Setting up swapspace version {version}, size = {hs} ({bytes_sz} bytes)\n");
        let _ = write_stdout_checked(sys, program_name, msg.as_bytes(), 1);
    }

    let mut page = vec![0u8; pagesize];
    let hdr = &mut page[SIGNATURE_OFFSET..];
    hdr[0..4].copy_from_slice(&encode_u32(version as u32, endianness));
    hdr[4..8].copy_from_slice(&encode_u32((npages - 1) as u32, endianness));
    hdr[8..12].copy_from_slice(&encode_u32(badpages.len() as u32, endianness));
    hdr[12..28].copy_from_slice(&uuid);
    if let Some(ref lbl) = opt_label {
        let n = lbl.len().min(15);
        hdr[28..28 + n].copy_from_slice(&lbl[..n]);
        hdr[28 + n] = 0;
        if !quiet && lbl.len() > 15 {
            emit_stderr(sys, &format_ul_warnx(program_name, b"Label was truncated."));
        }
    }
    for (bi, &bp) in badpages.iter().enumerate() {
        let off_b = 128 + bi * 4;
        if off_b + 4 <= hdr.len().saturating_sub(10) {
            hdr[off_b..off_b + 4].copy_from_slice(&encode_u32(bp, endianness));
        }
    }
    if !quiet {
        let lbl_part = if opt_label.is_some() {
            let end = hdr[28..44].iter().position(|&b| b == 0).unwrap_or(16);
            format!("LABEL={}, ", String::from_utf8_lossy(&hdr[28..28 + end]))
        } else {
            String::from("no label, ")
        };
        let ustr = rustbox_core::util_linux::uuid_unparse_lower(&uuid);
        let us = core::str::from_utf8(&ustr).unwrap_or("");
        let msg = format!("{lbl_part}UUID={us}\n");
        let _ = write_stdout_checked(sys, program_name, msg.as_bytes(), 1);
    }
    page[pagesize - 10..pagesize].copy_from_slice(b"SWAPSPACE2");

    let write_off = (SIGNATURE_OFFSET as u64 + offset) as i64;
    if sys.lseek_set(fd, write_off).is_err() {
        let _ = sys.close_fd(fd);
        emit_stderr(sys, &format_ul_warnx(program_name, b"unable to rewind swap-device"));
        return 1;
    }
    if let Err(errno) = sys.write_fd(fd, &page[SIGNATURE_OFFSET..]) {
        let _ = sys.close_fd(fd);
        let mut msg = devname.to_vec();
        msg.extend_from_slice(b": unable to write signature page");
        emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
        return 1;
    }
    if let Err(errno) = sys.fsync_fd(fd, false) {
        if errno != 22 && errno != 38 {
            let _ = sys.close_fd(fd);
            emit_stderr(sys, &format_ul_warn(program_name, b"fsync failed", errno));
            return 1;
        }
    }
    if let Err(errno) = sys.close_fd(fd) {
        emit_stderr(sys, &format_ul_warn(program_name, b"write failed", errno));
        return 1;
    }
    0
}

/// Used by `swapon --fixpgsz`: detects a Linux swap v1 header formatted for a different
/// page size (4 KiB..64 KiB) and re-initializes it for the running kernel's `sys.page_size()`
/// while preserving the existing UUID and volume label. Never clobbers non-swap devices.
pub(crate) fn reinit_swap_header_if_pagesize_mismatch(
    sys: &mut dyn Sys,
    prog: &[u8],
    devname: &[u8],
    verbose: bool,
) -> Result<(), i32> {
    let target_ps = sys.page_size();
    if !(1024..=65536).contains(&target_ps) || !target_ps.is_power_of_two() {
        return Err(22);
    }

    let vdev = crate::safe_fs::open_block_or_image_verified(sys, devname, true, false)?;
    let fd = vdev.fd;
    let dev_size = match sys.fstat_fd(fd) {
        Ok(st) if (st.mode & 0o170000) == 0o060000 => sys.blkdev_get_size_bytes(fd).unwrap_or(0),
        Ok(st) => st.size.max(0) as u64,
        Err(e) => {
            let _ = sys.close_fd(fd);
            return Err(e);
        }
    };
    let read_len = (dev_size as usize).min(65536);
    if read_len < SIGNATURE_OFFSET + 44 {
        let _ = sys.close_fd(fd);
        return Ok(());
    }

    let mut head = vec![0u8; read_len];
    let mut got = 0usize;
    while got < read_len {
        match sys.pread_fd(fd, &mut head[got..], got as i64) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) => {
                let _ = sys.close_fd(fd);
                return Err(e);
            }
        }
    }

    // Already matches running kernel page size?
    if got >= target_ps && &head[target_ps - 10..target_ps] == b"SWAPSPACE2" {
        let _ = sys.close_fd(fd);
        return Ok(());
    }

    // Probe supported swap page sizes to find a valid mismatched SWAPSPACE2 header.
    let candidates = [4096usize, 8192, 16384, 32768, 65536];
    let mut found_ps: Option<usize> = None;
    for &ps in &candidates {
        if ps != target_ps && got >= ps && &head[ps - 10..ps] == b"SWAPSPACE2" {
            found_ps = Some(ps);
            break;
        }
    }
    let Some(old_ps) = found_ps else {
        // Not a recognized swap header with mismatched pagesize: do NOT overwrite unknown data.
        let _ = sys.close_fd(fd);
        return Ok(());
    };

    let ver_le = u32::from_le_bytes([
        head[SIGNATURE_OFFSET],
        head[SIGNATURE_OFFSET + 1],
        head[SIGNATURE_OFFSET + 2],
        head[SIGNATURE_OFFSET + 3],
    ]);
    let ver_be = u32::from_be_bytes([
        head[SIGNATURE_OFFSET],
        head[SIGNATURE_OFFSET + 1],
        head[SIGNATURE_OFFSET + 2],
        head[SIGNATURE_OFFSET + 3],
    ]);
    if ver_le != 1 && ver_be != 1 {
        let _ = sys.close_fd(fd);
        return Ok(());
    }

    let npages = dev_size / (target_ps as u64);
    if npages < MIN_GOODPAGES {
        let _ = sys.close_fd(fd);
        return Err(22);
    }
    let npages = npages.min(u32::MAX as u64);

    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&head[SIGNATURE_OFFSET + 12..SIGNATURE_OFFSET + 28]);
    let mut label = [0u8; 16];
    label.copy_from_slice(&head[SIGNATURE_OFFSET + 28..SIGNATURE_OFFSET + 44]);

    if let Err(e) = crate::common::apply_device_lock(sys, fd, crate::common::DeviceLockMode::NonBlock) {
        let _ = sys.close_fd(fd);
        return Err(e);
    }

    // Wipe old signature location if it lies beyond the new page size.
    if old_ps > target_ps {
        let zeros = [0u8; 10];
        if let Err(e) = sys.pwrite_fd(fd, &zeros, (old_ps - 10) as i64) {
            let _ = sys.close_fd(fd);
            return Err(e);
        }
    }

    let mut page = vec![0u8; target_ps];
    let hdr = &mut page[SIGNATURE_OFFSET..];
    hdr[0..4].copy_from_slice(&encode_u32(1, Endian::Native));
    hdr[4..8].copy_from_slice(&encode_u32((npages - 1) as u32, Endian::Native));
    hdr[8..12].copy_from_slice(&encode_u32(0, Endian::Native));
    hdr[12..28].copy_from_slice(&uuid);
    hdr[28..44].copy_from_slice(&label);
    page[target_ps - 10..target_ps].copy_from_slice(b"SWAPSPACE2");

    if let Err(e) = sys.pwrite_fd(fd, &page[SIGNATURE_OFFSET..], SIGNATURE_OFFSET as i64) {
        let _ = sys.close_fd(fd);
        return Err(e);
    }
    if let Err(e) = sys.fsync_fd(fd, false) {
        if e != 22 && e != 38 {
            let _ = sys.close_fd(fd);
            return Err(e);
        }
    }
    sys.close_fd(fd)?;

    let mut msg = devname.to_vec();
    msg.extend_from_slice(
        format!(": reinitializing the swap (pagesize {old_ps} -> {target_ps})").as_bytes(),
    );
    if verbose {
        let mut out = format_ul_warnx(prog, &msg);
        if !out.ends_with(b"\n") {
            out.push(b'\n');
        }
        emit_stderr(sys, &out);
    } else {
        emit_stderr(sys, &format_ul_warnx(prog, &msg));
    }
    Ok(())
}
