// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx, minix_map_blocks,
    parse_ul_u64_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const MKFS_EX_OK: i32 = 0;
const MKFS_EX_ERROR: i32 = 8;
const MKFS_EX_USAGE: i32 = 16;

const BLOCK_SIZE: usize = 1024;
const ROOT_INO: usize = 1;

const MINIX_SUPER_MAGIC: u16 = 0x137F;
const MINIX_SUPER_MAGIC2: u16 = 0x138F;
const MINIX2_SUPER_MAGIC: u16 = 0x2468;
const MINIX2_SUPER_MAGIC2: u16 = 0x2478;
const MINIX3_SUPER_MAGIC: u16 = 0x4d5a;

const MINIX_VALID_FS: u16 = 0x0001;
const DEFAULT_MAX_BLOCKS: u64 = 65536;

fn usage(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(rustbox_core::diag::short_program_name(program_name))
        .unwrap_or("mkfs.minix");
    format!(
        concat!(
            "\nUsage:\n {prog} [options] /dev/name [blocks]\n\n",
            "Options:\n",
            " -1                      use Minix version 1\n",
            " -2, -v                  use Minix version 2\n",
            " -3                      use Minix version 3\n",
            " -n, --namelength <num>  maximum length of filenames\n",
            " -i, --inodes <num>      number of inodes for the filesystem\n",
            " -c, --check             check the device for bad blocks\n",
            " -l, --badblocks <file>  list of bad blocks from file\n",
            "     --lock[=<mode>]     use exclusive device lock (yes, no or nonblock)\n\n",
            " -h, --help              display this help\n",
            " -V, --version           display version\n\n",
            "For more details see mkfs.minix(8).\n"
        ),
        prog = prog
    )
    .into_bytes()
}

fn upper(num: u64, size: u64) -> u64 {
    num.div_ceil(size)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const SPECS: [OptSpec<'static>; 11] = [
        OptSpec { long: "check", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
        OptSpec { long: "namelength", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
        OptSpec { long: "inodes", short: Some(b'i'), arg_kind: OptArgKind::Required, val: b'i' as i32 },
        OptSpec { long: "badblocks", short: Some(b'l'), arg_kind: OptArgKind::Required, val: b'l' as i32 },
        OptSpec { long: "", short: Some(b'1'), arg_kind: OptArgKind::None, val: b'1' as i32 },
        OptSpec { long: "", short: Some(b'2'), arg_kind: OptArgKind::None, val: b'2' as i32 },
        OptSpec { long: "", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
        OptSpec { long: "", short: Some(b'3'), arg_kind: OptArgKind::None, val: b'3' as i32 },
        OptSpec { long: "lock", short: None, arg_kind: OptArgKind::Optional, val: 256 },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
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
            return MKFS_EX_USAGE;
        }
    };

    let mut fs_version: i32 = 1;
    let mut namelen: Option<u32> = None;
    let mut req_inodes: Option<u64> = None;
    let mut badblocks_file: Option<Vec<u8>> = None;
    let mut check_badblocks = false;
    let mut lock_mode = crate::common::DeviceLockMode::No;

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                return if write_stdout_checked(sys, program_name, &usage(program_name), 1).is_err() {
                    MKFS_EX_ERROR
                } else {
                    MKFS_EX_OK
                };
            }
            OptEvent::Version => {
                let ver = format_ul_version(program_name);
                return if write_stdout_checked(sys, program_name, &ver, 1).is_err() {
                    MKFS_EX_ERROR
                } else {
                    MKFS_EX_OK
                };
            }
            OptEvent::Option { val, arg } => match *val {
                x if x == b'h' as i32 => {
                    return if write_stdout_checked(sys, program_name, &usage(program_name), 1).is_err() {
                        MKFS_EX_ERROR
                    } else {
                        MKFS_EX_OK
                    };
                }
                x if x == b'V' as i32 => {
                    let ver = format_ul_version(program_name);
                    return if write_stdout_checked(sys, program_name, &ver, 1).is_err() {
                        MKFS_EX_ERROR
                    } else {
                        MKFS_EX_OK
                    };
                }
                x if x == b'1' as i32 => fs_version = 1,
                x if x == b'2' as i32 || x == b'v' as i32 => fs_version = 2,
                x if x == b'3' as i32 => fs_version = 3,
                x if x == b'n' as i32 => {
                    let a = arg.as_deref().unwrap_or(b"");
                    let v = match parse_ul_u64_or_err(program_name, a, b"failed to parse argument") {
                        Ok(v) => v,
                        Err(e) => { emit_stderr(sys, &e); return MKFS_EX_USAGE; }
                    };
                    if v != 14 && v != 30 {
                        emit_stderr(sys, &format_ul_warnx(program_name, b"unsupported name length"));
                        return MKFS_EX_USAGE;
                    }
                    namelen = Some(v as u32);
                }
                x if x == b'i' as i32 => {
                    let a = arg.as_deref().unwrap_or(b"");
                    let v = match parse_ul_u64_or_err(program_name, a, b"failed to parse argument") {
                        Ok(v) => v,
                        Err(e) => { emit_stderr(sys, &e); return MKFS_EX_USAGE; }
                    };
                    req_inodes = Some(v);
                }
                x if x == b'c' as i32 => check_badblocks = true,
                x if x == b'l' as i32 => badblocks_file = arg.as_deref().map(|v| v.to_vec()),
                256 => match crate::common::parse_device_lock_mode(arg.as_deref()) {
                    Ok(m) => lock_mode = m,
                    Err(()) => {
                        emit_stderr(
                            sys,
                            &format_ul_warnx(program_name, b"unsupported lock mode"),
                        );
                        return MKFS_EX_USAGE;
                    }
                },
                _ => {}
            },
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"no device specified"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return MKFS_EX_USAGE;
    }
    if parsed.operands.len() > 2 {
        emit_stderr(sys, &format_ul_try_help(program_name));
        return MKFS_EX_USAGE;
    }

    let devname = parsed.operands[0];
    let mut explicit_blocks: Option<u64> = None;
    if parsed.operands.len() == 2 {
        match parse_ul_u64_or_err(
            program_name,
            parsed.operands[1],
            b"failed to parse number of blocks",
        ) {
            Ok(b) => explicit_blocks = Some(b),
            Err(e) => { emit_stderr(sys, &e); return MKFS_EX_USAGE; }
        }
    }

    if fs_version == 3 && namelen.is_some() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"namelength is incompatible with minix v3"));
        return MKFS_EX_USAGE;
    }
    let namelen_eff = if fs_version == 3 { 60usize } else { namelen.unwrap_or(30) as usize };
    let dirsize = namelen_eff + if fs_version == 3 { 4 } else { 2 };

    let st = match sys.stat(devname, true) {
        Ok(s) => s,
        Err(errno) => {
            let mut msg = b"stat of ".to_vec();
            msg.extend_from_slice(devname);
            msg.extend_from_slice(b" failed");
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return MKFS_EX_ERROR;
        }
    };
    if (st.mode & 0o170000) == 0o040000 {
        let mut msg = b"cannot open ".to_vec();
        msg.extend_from_slice(devname);
        emit_stderr(sys, &format_ul_warn(program_name, &msg, 21));
        return MKFS_EX_ERROR;
    }
    let use_st = crate::common::check_device_use(sys, devname);
    if use_st.is_in_use() {
        let mut msg = devname.to_vec();
        msg.extend_from_slice(b": is mounted or in use; will not make a filesystem here");
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        return MKFS_EX_ERROR;
    }

    let dev_bytes = if (st.mode & 0o170000) == 0o060000 {
        if let Ok(fd) = sys.open_file_read(devname) {
            let b = sys.blkdev_get_size_bytes(fd).unwrap_or(0);
            let _ = sys.close_fd(fd);
            b
        } else {
            0
        }
    } else {
        st.size.max(0) as u64
    };
    let dev_blocks = dev_bytes / BLOCK_SIZE as u64;
    let mut blocks = explicit_blocks.unwrap_or(dev_blocks);
    if blocks < 10 {
        let mut msg = devname.to_vec();
        msg.extend_from_slice(b": number of blocks too small");
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        return MKFS_EX_ERROR;
    }
    if fs_version == 1 && blocks > DEFAULT_MAX_BLOCKS {
        blocks = DEFAULT_MAX_BLOCKS;
    }
    if blocks > u32::MAX as u64 {
        blocks = u32::MAX as u64;
    }

    let inodes_per_block = BLOCK_SIZE / if fs_version == 1 { 32 } else { 64 };
    let mut inodes = if let Some(req) = req_inodes {
        let max_ino = if fs_version == 1 { 65535u64 } else { u32::MAX as u64 };
        if req > max_ino { max_ino } else { req }
    } else if blocks >= 2_000_000_000 {
        65535
    } else if blocks >= 512_000_000 {
        32768
    } else if blocks >= 4_096_000 {
        16384
    } else if blocks >= 512_000 {
        8192
    } else if blocks >= 256_000 {
        4096
    } else {
        (blocks / 3).min(65535)
    };
    if inodes == 0 {
        inodes = 1;
    }
    inodes = upper(inodes + 1, inodes_per_block as u64) * inodes_per_block as u64 - 1;
    if inodes < 1 {
        inodes = 1;
    }

    let imap_blocks = u64::from(minix_map_blocks((1 + inodes) as u32));
    let mut zmap_blocks = u64::from(minix_map_blocks((1 + blocks) as u32));
    let inode_blocks = upper(inodes, inodes_per_block as u64);
    let mut firstdatazone = 2 + imap_blocks + zmap_blocks + inode_blocks;

    loop {
        let dz = blocks.saturating_sub(firstdatazone);
        let needed_zmap = u64::from(minix_map_blocks((1 + dz) as u32)).max(1);
        if needed_zmap == zmap_blocks {
            break;
        }
        zmap_blocks = needed_zmap;
        firstdatazone = 2 + imap_blocks + zmap_blocks + inode_blocks;
    }
    if blocks <= firstdatazone {
        let mut msg = devname.to_vec();
        msg.extend_from_slice(b": number of blocks too small");
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        return MKFS_EX_ERROR;
    }

    let mut bad_blocks: Vec<u64> = Vec::new();
    if let Some(ref bpath) = badblocks_file {
        match sys.read_file(bpath) {
            Ok(data) => {
                for tok in data.split(|&b| b == b'\n' || b == b' ' || b == b'\t' || b == b'\r') {
                    if !tok.is_empty() {
                        if let Ok(blk) = parse_ul_u64_or_err(program_name, tok, b"bad blocks") {
                            bad_blocks.push(blk);
                        }
                    }
                }
            }
            Err(errno) => {
                emit_stderr(sys, &format_ul_warn(program_name, b"unable to read bad-blocks file", errno));
                return MKFS_EX_ERROR;
            }
        }
    }

    let fd = match sys.open_file_rdwr(devname) {
        Ok(fd) => fd,
        Err(errno) => {
            let mut msg = b"cannot open ".to_vec();
            msg.extend_from_slice(devname);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return MKFS_EX_ERROR;
        }
    };
    if let Err(errno) = crate::common::apply_device_lock(sys, fd, lock_mode) {
        let _ = sys.close_fd(fd);
        let mut msg = devname.to_vec();
        msg.extend_from_slice(b": failed to lock device");
        emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
        return MKFS_EX_ERROR;
    }

    if check_badblocks {
        let mut scan_buf = [0u8; BLOCK_SIZE];
        for blk in 0..blocks {
            let off = (blk as i64).saturating_mul(BLOCK_SIZE as i64);
            match sys.pread_fd(fd, &mut scan_buf, off) {
                Ok(n) if n == BLOCK_SIZE => {}
                _ => {
                    if blk <= firstdatazone {
                        let _ = sys.close_fd(fd);
                        emit_stderr(
                            sys,
                            &format_ul_warnx(program_name, b"unreadable block in filesystem metadata area"),
                        );
                        return MKFS_EX_ERROR;
                    }
                    bad_blocks.push(blk);
                }
            }
        }
    }

    // Stream metadata blocks directly to the target without allocating a full-disk RAM image (N49).
    let write_block = |sys: &mut dyn Sys, blk_idx: u64, buf: &[u8]| -> Result<(), i32> {
        let off = (blk_idx as i64).saturating_mul(BLOCK_SIZE as i64);
        let mut written = 0usize;
        while written < buf.len() {
            match sys.pwrite_fd(fd, &buf[written..], off + written as i64) {
                Ok(0) => return Err(5),
                Ok(n) => written += n,
                Err(4) => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    };

    let zero_blk = [0u8; BLOCK_SIZE];
    if let Err(errno) = write_block(sys, 0, &zero_blk) {
        let _ = sys.close_fd(fd);
        emit_stderr(sys, &format_ul_warn(program_name, b"write error", errno));
        return MKFS_EX_ERROR;
    }

    let mut sb = [0u8; BLOCK_SIZE];
    if fs_version == 3 {
        sb[0..4].copy_from_slice(&(inodes as u32).to_le_bytes());
        sb[4..6].copy_from_slice(&0u16.to_le_bytes());
        sb[6..8].copy_from_slice(&(imap_blocks as u16).to_le_bytes());
        sb[8..10].copy_from_slice(&(zmap_blocks as u16).to_le_bytes());
        sb[10..12].copy_from_slice(&(firstdatazone as u16).to_le_bytes());
        sb[12..14].copy_from_slice(&0u16.to_le_bytes());
        sb[14..16].copy_from_slice(&0u16.to_le_bytes());
        sb[16..20].copy_from_slice(&0x7fff_ffffu32.to_le_bytes());
        sb[20..24].copy_from_slice(&(blocks as u32).to_le_bytes());
        sb[24..26].copy_from_slice(&MINIX3_SUPER_MAGIC.to_le_bytes());
        sb[26..28].copy_from_slice(&0u16.to_le_bytes());
        sb[28..32].copy_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
        sb[32] = 0;
    } else {
        let magic = match (fs_version, namelen_eff) {
            (1, 14) => MINIX_SUPER_MAGIC,
            (1, _) => MINIX_SUPER_MAGIC2,
            (_, 14) => MINIX2_SUPER_MAGIC,
            _ => MINIX2_SUPER_MAGIC2,
        };
        let maxsize: u32 = if fs_version == 1 {
            (7 + 512 + 512 * 512) * 1024
        } else {
            0x7fff_ffff
        };
        sb[0..2].copy_from_slice(&(inodes as u16).to_le_bytes());
        sb[2..4].copy_from_slice(&(blocks as u16).to_le_bytes());
        sb[4..6].copy_from_slice(&(imap_blocks as u16).to_le_bytes());
        sb[6..8].copy_from_slice(&(zmap_blocks as u16).to_le_bytes());
        sb[8..10].copy_from_slice(&(firstdatazone as u16).to_le_bytes());
        sb[10..12].copy_from_slice(&0u16.to_le_bytes());
        sb[12..16].copy_from_slice(&maxsize.to_le_bytes());
        sb[16..18].copy_from_slice(&magic.to_le_bytes());
        sb[18..20].copy_from_slice(&MINIX_VALID_FS.to_le_bytes());
        if fs_version == 2 {
            sb[20..24].copy_from_slice(&(blocks as u32).to_le_bytes());
        }
    }
    if let Err(errno) = write_block(sys, 1, &sb) {
        let _ = sys.close_fd(fd);
        emit_stderr(sys, &format_ul_warn(program_name, b"write error", errno));
        return MKFS_EX_ERROR;
    }

    let mut imap = vec![0u8; (imap_blocks as usize) * BLOCK_SIZE];
    imap[0] |= 0b0000_0011;
    let used_imap_bits = (inodes as usize) + 1;
    for bit in used_imap_bits..(imap_blocks as usize * BLOCK_SIZE * 8) {
        imap[bit / 8] |= 1 << (bit % 8);
    }
    if let Err(errno) = write_block(sys, 2, &imap) {
        let _ = sys.close_fd(fd);
        emit_stderr(sys, &format_ul_warn(program_name, b"write error", errno));
        return MKFS_EX_ERROR;
    }

    let mut zmap = vec![0u8; (zmap_blocks as usize) * BLOCK_SIZE];
    zmap[0] |= 0b0000_0011;
    let dz = (blocks - firstdatazone) as usize;
    for &b in &bad_blocks {
        if b >= firstdatazone && b < blocks {
            let bit = (b - firstdatazone + 1) as usize;
            zmap[bit / 8] |= 1 << (bit % 8);
        }
    }
    for bit in (dz + 1)..(zmap_blocks as usize * BLOCK_SIZE * 8) {
        zmap[bit / 8] |= 1 << (bit % 8);
    }
    if let Err(errno) = write_block(sys, 2 + imap_blocks, &zmap) {
        let _ = sys.close_fd(fd);
        emit_stderr(sys, &format_ul_warn(program_name, b"write error", errno));
        return MKFS_EX_ERROR;
    }

    let itab_start_blk = 2 + imap_blocks + zmap_blocks;
    let uid = sys.geteuid() as u16;
    let gid = sys.getegid() as u16;
    let now = sys.clock_realtime_sec().unwrap_or(0) as u32;
    let root_size = (2 * dirsize) as u32;
    let mut first_itab_blk = [0u8; BLOCK_SIZE];
    if fs_version == 1 {
        let ino = &mut first_itab_blk[0..32];
        ino[0..2].copy_from_slice(&0o040755u16.to_le_bytes());
        ino[2..4].copy_from_slice(&uid.to_le_bytes());
        ino[4..8].copy_from_slice(&root_size.to_le_bytes());
        ino[8..12].copy_from_slice(&now.to_le_bytes());
        ino[12] = gid as u8;
        ino[13] = 2;
        ino[14..16].copy_from_slice(&(firstdatazone as u16).to_le_bytes());
    } else {
        let ino = &mut first_itab_blk[0..64];
        ino[0..2].copy_from_slice(&0o040755u16.to_le_bytes());
        ino[2..4].copy_from_slice(&2u16.to_le_bytes());
        ino[4..6].copy_from_slice(&uid.to_le_bytes());
        ino[6..8].copy_from_slice(&gid.to_le_bytes());
        ino[8..12].copy_from_slice(&root_size.to_le_bytes());
        ino[12..16].copy_from_slice(&now.to_le_bytes());
        ino[16..20].copy_from_slice(&now.to_le_bytes());
        ino[20..24].copy_from_slice(&now.to_le_bytes());
        ino[24..28].copy_from_slice(&(firstdatazone as u32).to_le_bytes());
    }
    if let Err(errno) = write_block(sys, itab_start_blk, &first_itab_blk) {
        let _ = sys.close_fd(fd);
        emit_stderr(sys, &format_ul_warn(program_name, b"write error", errno));
        return MKFS_EX_ERROR;
    }
    for ib in 1..inode_blocks {
        if let Err(errno) = write_block(sys, itab_start_blk + ib, &zero_blk) {
            let _ = sys.close_fd(fd);
            emit_stderr(sys, &format_ul_warn(program_name, b"write error", errno));
            return MKFS_EX_ERROR;
        }
    }

    let mut root_blk = [0u8; BLOCK_SIZE];
    if fs_version == 3 {
        root_blk[0..4].copy_from_slice(&(ROOT_INO as u32).to_le_bytes());
        root_blk[4] = b'.';
        root_blk[dirsize..dirsize + 4].copy_from_slice(&(ROOT_INO as u32).to_le_bytes());
        root_blk[dirsize + 4..dirsize + 6].copy_from_slice(b"..");
    } else {
        root_blk[0..2].copy_from_slice(&(ROOT_INO as u16).to_le_bytes());
        root_blk[2] = b'.';
        root_blk[dirsize..dirsize + 2].copy_from_slice(&(ROOT_INO as u16).to_le_bytes());
        root_blk[dirsize + 2..dirsize + 4].copy_from_slice(b"..");
    }
    if let Err(errno) = write_block(sys, firstdatazone, &root_blk) {
        let _ = sys.close_fd(fd);
        emit_stderr(sys, &format_ul_warn(program_name, b"write error", errno));
        return MKFS_EX_ERROR;
    }

    if (st.mode & 0o170000) == 0o100000 {
        let target_len = blocks.saturating_mul(BLOCK_SIZE as u64) as i64;
        if (st.size) < target_len {
            if let Err(errno) = sys.ftruncate_fd(fd, target_len) {
                let _ = sys.close_fd(fd);
                emit_stderr(sys, &format_ul_warn(program_name, b"truncate failed", errno));
                return MKFS_EX_ERROR;
            }
        }
    }

    if let Err(errno) = sys.fsync_fd(fd, false) {
        if errno != 22 && errno != 38 {
            let _ = sys.close_fd(fd);
            emit_stderr(sys, &format_ul_warn(program_name, b"fsync failed", errno));
            return MKFS_EX_ERROR;
        }
    }
    if let Err(errno) = sys.close_fd(fd) {
        emit_stderr(sys, &format_ul_warn(program_name, b"write error", errno));
        return MKFS_EX_ERROR;
    }

    let maxsize_out: u64 = if fs_version == 1 {
        (7 + 512 + 512 * 512) * 1024
    } else {
        0x7fff_ffff
    };
    let summary = format!(
        "{inodes} inodes\n\
{blocks} blocks\n\
Firstdatazone={firstdatazone} ({firstdatazone})\n\
Zonesize={BLOCK_SIZE}\n\
Maxsize={maxsize_out}\n\n"
    );
    if write_stdout_checked(sys, program_name, summary.as_bytes(), 1).is_err() {
        return MKFS_EX_ERROR;
    }
    MKFS_EX_OK
}
