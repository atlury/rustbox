// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::{append_strerror, short_program_name};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{format_ul_version, fsck_merge_status, minix_map_blocks};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const FSCK_EX_OK: i32 = 0;
const FSCK_EX_NONDESTRUCT: i32 = 1;
const FSCK_EX_UNCORRECTED: i32 = 4;
const FSCK_EX_ERROR: i32 = 8;
const FSCK_EX_USAGE: i32 = 16;

const MINIX_BLOCK_SIZE: usize = 1024;
const MINIX_SUPER_MAGIC: u16 = 0x137F;
const MINIX_SUPER_MAGIC2: u16 = 0x138F;
const MINIX2_SUPER_MAGIC: u16 = 0x2468;
const MINIX2_SUPER_MAGIC2: u16 = 0x2478;
const MINIX3_SUPER_MAGIC: u16 = 0x4D5A;

const SPECS: [OptSpec<'static>; 9] = [
    OptSpec { long: "list", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "auto", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "repair", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "super", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "uncleared", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
    OptSpec { long: "force", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(short_program_name(program_name)).unwrap_or("fsck.minix");
    format!(
        "\nUsage:\n {prog} [options] <device>\n\n\
         Check the consistency of a Minix filesystem.\n\n\
         Options:\n \
         -l, --list       list all filenames\n \
         -a, --auto       automatic repair\n \
         -r, --repair     interactive repair\n \
         -v, --verbose    be verbose\n \
         -s, --super      output super-block information\n \
         -m, --uncleared  activate mode not cleared warnings\n \
         -f, --force      force check\n\n \
         -h, --help       display this help\n \
         -V, --version    display version\n\n\
         For more details see fsck.minix(8).\n",
        prog = prog
    )
    .into_bytes()
}

fn die(sys: &mut dyn Sys, program_name: &[u8], msg: &str) -> i32 {
    let mut err = format_ul_version(program_name);
    err.extend_from_slice(msg.as_bytes());
    err.push(b'\n');
    emit_stderr(sys, &err);
    FSCK_EX_ERROR
}

fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn bit_is_set(map: &[u8], bit: usize) -> bool {
    let byte_idx = bit / 8;
    let bit_idx = bit % 8;
    byte_idx < map.len() && ((map[byte_idx] >> bit_idx) & 1) != 0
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
            return FSCK_EX_USAGE;
        }
    };

    let mut automatic = false;
    let mut repair = false;
    let mut show = false;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help | OptEvent::Option { val: 104, .. } => {
                let h = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &h, FSCK_EX_ERROR) {
                    Ok(()) => FSCK_EX_OK,
                    Err(c) => c,
                };
            }
            OptEvent::Version | OptEvent::Option { val: 86, .. } => {
                let v = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &v, FSCK_EX_ERROR) {
                    Ok(()) => FSCK_EX_OK,
                    Err(c) => c,
                };
            }
            OptEvent::Option { val: 97, .. } => automatic = true,
            OptEvent::Option { val: 114, .. } => repair = true,
            OptEvent::Option { val: 115, .. } => show = true,
            _ => {}
        }
    }

    let prog = core::str::from_utf8(short_program_name(program_name)).unwrap_or("fsck.minix");
    if parsed.operands.is_empty() {
        emit_stderr(
            sys,
            format!(
                "{prog}: no device specified\nTry '{prog} --help' for more information.\n"
            )
            .as_bytes(),
        );
        return FSCK_EX_USAGE;
    }

    let dev = parsed.operands[0];
    if (automatic || repair) && crate::common::check_device_use(sys, dev).mounted {
        let msg = format!("{prog}: {}: filesystem is mounted; refusing writable check\n", String::from_utf8_lossy(dev));
        emit_stderr(sys, msg.as_bytes());
        return FSCK_EX_ERROR;
    }
    let fd = if automatic || repair {
        sys.open_file_rdwr(dev)
    } else {
        sys.open_file_read(dev)
    };
    let fd = match fd {
        Ok(f) => f,
        Err(e) => {
            let mut m = format_ul_version(program_name);
            m.extend_from_slice(b"cannot open ");
            m.extend_from_slice(dev);
            m.extend_from_slice(b": ");
            append_strerror(&mut m, e);
            m.push(b'\n');
            emit_stderr(sys, &m);
            return FSCK_EX_ERROR;
        }
    };

    if sys.lseek_whence(fd, MINIX_BLOCK_SIZE as i64, 0).is_err() {
        let _ = sys.close_fd(fd);
        return die(sys, program_name, "seek failed");
    }

    let mut sb = [0u8; MINIX_BLOCK_SIZE];
    let mut read_total = 0usize;
    while read_total < MINIX_BLOCK_SIZE {
        match sys.read_fd(fd, &mut sb[read_total..]) {
            Ok(0) => break,
            Ok(n) => read_total += n,
            Err(_) => {
                let _ = sys.close_fd(fd);
                return die(sys, program_name, "unable to read super block");
            }
        }
    }
    if read_total != MINIX_BLOCK_SIZE {
        let _ = sys.close_fd(fd);
        return die(sys, program_name, "unable to read super block");
    }

    let magic_v12 = le16(&sb, 16);
    let magic_v3 = le16(&sb, 24);
    let (fs_version, _namelen, ninodes, nzones, imap_blocks, zmap_blocks, first_data_zone, log_zone_size) =
        if magic_v12 == MINIX_SUPER_MAGIC {
            (1u8, 14usize, le16(&sb, 0) as u32, le16(&sb, 2) as u32, le16(&sb, 4) as u32, le16(&sb, 6) as u32, le16(&sb, 8) as u32, le16(&sb, 10) as u32)
        } else if magic_v12 == MINIX_SUPER_MAGIC2 {
            (1u8, 30usize, le16(&sb, 0) as u32, le16(&sb, 2) as u32, le16(&sb, 4) as u32, le16(&sb, 6) as u32, le16(&sb, 8) as u32, le16(&sb, 10) as u32)
        } else if magic_v12 == MINIX2_SUPER_MAGIC {
            (2u8, 14usize, le16(&sb, 0) as u32, le32(&sb, 20), le16(&sb, 4) as u32, le16(&sb, 6) as u32, le16(&sb, 8) as u32, le16(&sb, 10) as u32)
        } else if magic_v12 == MINIX2_SUPER_MAGIC2 {
            (2u8, 30usize, le16(&sb, 0) as u32, le32(&sb, 20), le16(&sb, 4) as u32, le16(&sb, 6) as u32, le16(&sb, 8) as u32, le16(&sb, 10) as u32)
        } else if magic_v3 == MINIX3_SUPER_MAGIC {
            (3u8, 60usize, le32(&sb, 0), le32(&sb, 20), le16(&sb, 6) as u32, le16(&sb, 8) as u32, le16(&sb, 10) as u32, le16(&sb, 12) as u32)
        } else {
            let _ = sys.close_fd(fd);
            return die(sys, program_name, "bad magic number in super-block");
        };

    if log_zone_size != 0 {
        let _ = sys.close_fd(fd);
        return die(sys, program_name, "Only 1k blocks/zones supported");
    }
    if ninodes == 0 || ninodes == u32::MAX {
        let _ = sys.close_fd(fd);
        return die(sys, program_name, "bad s_ninodes field in super-block");
    }
    if imap_blocks < minix_map_blocks(ninodes) {
        let _ = sys.close_fd(fd);
        return die(sys, program_name, "bad s_imap_blocks field in super-block");
    }
    if first_data_zone > nzones {
        let _ = sys.close_fd(fd);
        return die(sys, program_name, "bad s_firstdatazone field in super-block");
    }
    if zmap_blocks < minix_map_blocks(nzones - first_data_zone) {
        let _ = sys.close_fd(fd);
        return die(sys, program_name, "bad s_zmap_blocks field in super-block");
    }

    let imap_len = imap_blocks as usize * MINIX_BLOCK_SIZE;
    let zmap_len = zmap_blocks as usize * MINIX_BLOCK_SIZE;
    let mut imap = alloc::vec![0u8; imap_len];
    let mut zmap = alloc::vec![0u8; zmap_len];
    if sys.read_fd(fd, &mut imap) != Ok(imap_len) {
        let _ = sys.close_fd(fd);
        return die(sys, program_name, "Unable to read inode map");
    }
    if sys.read_fd(fd, &mut zmap) != Ok(zmap_len) {
        let _ = sys.close_fd(fd);
        return die(sys, program_name, "Unable to read zone map");
    }

    let inode_sz: usize = if fs_version == 1 { 32 } else { 64 };
    let itab_bytes = (ninodes as usize).saturating_mul(inode_sz);
    let itab_blocks = itab_bytes.div_ceil(MINIX_BLOCK_SIZE);
    let itab_len = itab_blocks.saturating_mul(MINIX_BLOCK_SIZE);
    let mut itab = alloc::vec![0u8; itab_len];
    let mut itab_read = 0usize;
    while itab_read < itab_len {
        match sys.read_fd(fd, &mut itab[itab_read..]) {
            Ok(0) => break,
            Ok(n) => itab_read += n,
            Err(_) => {
                let _ = sys.close_fd(fd);
                return die(sys, program_name, "Unable to read inode table");
            }
        }
    }
    if itab_read != itab_len {
        let _ = sys.close_fd(fd);
        return die(sys, program_name, "Unable to read inode table");
    }

    let mut out = String::new();
    let mut status = 0u32;
    let mut mark_err = |msg: &str| {
        out.push_str(msg);
        out.push('\n');
        status = fsck_merge_status(status, FSCK_EX_UNCORRECTED as u32);
    };

    if fs_version < 3 {
        let state_word = le16(&sb, 18);
        if (state_word & 0x0001) == 0 {
            mark_err("Filesystem is not marked clean.");
        }
    }
    if !bit_is_set(&imap, 1) {
        mark_err("Root inode not marked in use.");
    }

    // Validate all inodes, zone ranges, duplicate zone references, and bitmap consistency (N36).
    let mut zone_seen = alloc::vec![0u8; (nzones as usize).div_ceil(8).max(1)];
    let mut root_first_zone = 0u32;
    let mut root_size = 0u32;
    let mut root_is_dir = false;

    for ino in 1..=ninodes {
        let off = ((ino - 1) as usize) * inode_sz;
        let rec = &itab[off..off + inode_sz];
        let mode = le16(rec, 0);
        let ino_marked = bit_is_set(&imap, ino as usize);
        if mode == 0 {
            if ino_marked {
                mark_err(&format!("Inode {ino} marked in use in bitmap but mode is 0."));
            }
            continue;
        }
        if !ino_marked {
            mark_err(&format!("Inode {ino} in use but not marked in inode bitmap."));
        }
        let ftype = mode & 0o170000;
        let is_reg_or_dir_or_lnk = matches!(ftype, 0o040000 | 0o100000 | 0o120000);
        let (nlinks, fsize) = if fs_version == 1 {
            (rec[13] as u16, le32(rec, 4))
        } else {
            (le16(rec, 2), le32(rec, 8))
        };
        if nlinks == 0 {
            mark_err(&format!("Inode {ino} has zero link count."));
        }
        if ino == 1 {
            root_is_dir = ftype == 0o040000;
            root_size = fsize;
            if !root_is_dir {
                mark_err("Root inode is not a directory.");
            }
        }
        if !is_reg_or_dir_or_lnk {
            continue;
        }
        let mut zones = alloc::vec::Vec::new();
        if fs_version == 1 {
            for zi in 0..9usize {
                let z = le16(rec, 14 + zi * 2) as u32;
                if z != 0 {
                    zones.push((zi, z));
                }
            }
        } else {
            for zi in 0..10usize {
                let z = le32(rec, 24 + zi * 4);
                if z != 0 {
                    zones.push((zi, z));
                }
            }
        }
        if ino == 1 {
            if let Some(&(_, z0)) = zones.iter().find(|&&(zi, _)| zi == 0) {
                root_first_zone = z0;
            }
        }
        for &(_, z) in &zones {
            if z < first_data_zone || z >= nzones {
                mark_err(&format!("Inode {ino} references out-of-range zone {z}."));
                continue;
            }
            let zbit = (z - first_data_zone + 1) as usize;
            if !bit_is_set(&zmap, zbit) {
                mark_err(&format!("Zone {z} referenced by inode {ino} is not marked in zone bitmap."));
            }
            let byte_i = (z as usize) / 8;
            let bit_m = 1u8 << ((z as usize) % 8);
            if (zone_seen[byte_i] & bit_m) != 0 {
                mark_err(&format!("Zone {z} is referenced more than once (duplicate block)."));
            } else {
                zone_seen[byte_i] |= bit_m;
            }
        }
    }

    // Verify root directory contains valid '.' and '..' pointing to inode 1.
    if root_is_dir {
        let dir_ent_sz = _namelen + if fs_version == 3 { 4 } else { 2 };
        if root_first_zone < first_data_zone || root_first_zone >= nzones || (root_size as usize) < dir_ent_sz * 2 {
            mark_err("Root directory has missing or invalid data zone.");
        } else {
            let mut blk = [0u8; MINIX_BLOCK_SIZE];
            let off = (root_first_zone as i64) * (MINIX_BLOCK_SIZE as i64);
            if sys.pread_fd(fd, &mut blk, off) != Ok(MINIX_BLOCK_SIZE) {
                mark_err("Unable to read root directory block.");
            } else {
                let (e0_ino, e0_name) = if fs_version == 3 {
                    (le32(&blk, 0), &blk[4..dir_ent_sz])
                } else {
                    (le16(&blk, 0) as u32, &blk[2..dir_ent_sz])
                };
                let (e1_ino, e1_name) = if fs_version == 3 {
                    (le32(&blk, dir_ent_sz), &blk[dir_ent_sz + 4..dir_ent_sz * 2])
                } else {
                    (le16(&blk, dir_ent_sz) as u32, &blk[dir_ent_sz + 2..dir_ent_sz * 2])
                };
                fn trim_nul(s: &[u8]) -> &[u8] {
                    s.split(|&b| b == 0).next().unwrap_or(b"")
                }
                if e0_ino != 1 || trim_nul(e0_name) != b"." {
                    mark_err("Root directory '.' entry is invalid.");
                }
                if e1_ino != 1 || trim_nul(e1_name) != b".." {
                    mark_err("Root directory '..' entry is invalid.");
                }
            }
        }
    }

    let _ = sys.close_fd(fd);

    if show {
        out.push_str(&format!(
            "{ninodes} inodes\n{nzones} blocks\nFirstdatazone={first_data_zone}\nZonesize=1024\nVersion={fs_version}\n"
        ));
    }
    if (automatic || repair) && status != 0 {
        out.push_str("Repair requested but automatic minix repair is not implemented; errors remain uncorrected.\n");
    }
    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, program_name, out.as_bytes(), FSCK_EX_ERROR) {
            return c;
        }
    }
    if status != 0 {
        let _ = FSCK_EX_NONDESTRUCT;
    }
    status as i32
}
