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
    let _ = sys.close_fd(fd);

    let mut out = String::new();
    let mut status = 0u32;
    if !bit_is_set(&imap, 1) {
        out.push_str("Root inode not marked in use.\n");
        status = fsck_merge_status(status, FSCK_EX_UNCORRECTED as u32);
    }
    if show {
        out.push_str(&format!(
            "{ninodes} inodes\n{nzones} blocks\nFirstdatazone={first_data_zone}\nZonesize=1024\nVersion={fs_version}\n"
        ));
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
