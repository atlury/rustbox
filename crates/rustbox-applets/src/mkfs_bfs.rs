// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    bfs_default_inodes, bfs_inode_blocks, format_ul_try_help, format_ul_version, format_ul_warn,
    format_ul_warnx, parse_ul_u64_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const BFS_ROOT_INO: u16 = 2;
const BFS_BLOCKSIZE: usize = 512;
const BFS_SUPER_MAGIC: u32 = 0x1bad_face;
const BFS_DIR_TYPE: u32 = 2;
const S_IFDIR: u32 = 0o040000;

const OPT_VERSION: i32 = 128;
const OPT_LOCK: i32 = 129;

const SPECS: [OptSpec<'static>; 10] = [
    OptSpec {
        long: "inodes",
        short: Some(b'N'),
        arg_kind: OptArgKind::Required,
        val: b'N' as i32,
    },
    OptSpec {
        long: "vname",
        short: Some(b'V'),
        arg_kind: OptArgKind::Required,
        val: b'V' as i32,
    },
    OptSpec {
        long: "fname",
        short: Some(b'F'),
        arg_kind: OptArgKind::Required,
        val: b'F' as i32,
    },
    OptSpec {
        long: "verbose",
        short: Some(b'v'),
        arg_kind: OptArgKind::None,
        val: b'v' as i32,
    },
    OptSpec {
        long: "",
        short: Some(b'c'),
        arg_kind: OptArgKind::None,
        val: b'c' as i32,
    },
    OptSpec {
        long: "",
        short: Some(b'l'),
        arg_kind: OptArgKind::None,
        val: b'l' as i32,
    },
    OptSpec {
        long: "lock",
        short: None,
        arg_kind: OptArgKind::Optional,
        val: OPT_LOCK,
    },
    OptSpec {
        long: "version",
        short: None,
        arg_kind: OptArgKind::None,
        val: OPT_VERSION,
    },
    OptSpec {
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
    OptSpec {
        long: "",
        short: None,
        arg_kind: OptArgKind::None,
        val: 0,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] device [block-count]\n\nMake an SCO bfs filesystem.\n\nOptions:\n -N, --inodes=NUM    specify desired number of inodes\n -V, --vname=NAME    specify volume name\n -F, --fname=NAME    specify file system name\n -v, --verbose       explain what is being done\n -c                  this option is silently ignored\n -l                  this option is silently ignored\n --lock[=<mode>]     use exclusive device lock (yes, no or nonblock)\n -h, --help          display this help\n -V, --version       display version\n\nFor more details see mkfs.bfs(8).\n",
    );
    out
}

fn parse_signed_long(program_name: &[u8], arg: &[u8], errmsg: &[u8]) -> Result<i64, Vec<u8>> {
    let mut s = arg;
    while let Some(&b) = s.first() {
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
            s = &s[1..];
        } else {
            break;
        }
    }
    let (neg, digits) = if let Some(r) = s.strip_prefix(b"-") {
        (true, r)
    } else if let Some(r) = s.strip_prefix(b"+") {
        (false, r)
    } else {
        (false, s)
    };
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
        let mut msg = errmsg.to_vec();
        msg.extend_from_slice(b": '");
        msg.extend_from_slice(arg);
        msg.push(b'\'');
        return Err(format_ul_warnx(program_name, &msg));
    }
    let mut val = 0u64;
    let limit = if neg { (i64::MAX as u64) + 1 } else { i64::MAX as u64 };
    for &b in digits {
        let Some(next) = val.checked_mul(10).and_then(|v| v.checked_add((b - b'0') as u64)) else {
            let mut msg = errmsg.to_vec();
            msg.extend_from_slice(b": '");
            msg.extend_from_slice(arg);
            msg.push(b'\'');
            return Err(format_ul_warn(program_name, &msg, 34));
        };
        if next > limit {
            let mut msg = errmsg.to_vec();
            msg.extend_from_slice(b": '");
            msg.extend_from_slice(arg);
            msg.push(b'\'');
            return Err(format_ul_warn(program_name, &msg, 34));
        }
        val = next;
    }
    if neg {
        if val == (i64::MAX as u64) + 1 {
            Ok(i64::MIN)
        } else {
            Ok(-(val as i64))
        }
    } else {
        Ok(val as i64)
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if args.is_empty() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"not enough arguments"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }
    if args.len() == 1 && args[0] == b"-V" {
        let text = format_ul_version(program_name);
        return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
            0
        } else {
            1
        };
    }

    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS[..9],
        GetoptMode::Permute,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut inodes: i64 = 0;
    let mut volume: Option<&[u8]> = None;
    let mut fsname: Option<&[u8]> = None;
    let mut verbose = false;
    let mut lock_mode: Option<&[u8]> = None;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                    0
                } else {
                    1
                };
            }
            OptEvent::Version => {
                let text = format_ul_version(program_name);
                return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                    0
                } else {
                    1
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'h' as i32 => {
                    let text = help_text(program_name);
                    return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                        0
                    } else {
                        1
                    };
                }
                x if x == OPT_VERSION => {
                    let text = format_ul_version(program_name);
                    return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                        0
                    } else {
                        1
                    };
                }
                x if x == b'N' as i32 => {
                    match parse_signed_long(
                        program_name,
                        arg.unwrap_or_default(),
                        b"invalid number of inodes",
                    ) {
                        Ok(n) => inodes = n,
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return 1;
                        }
                    }
                }
                x if x == b'V' as i32 => {
                    if volume.is_some() {
                        emit_stderr(sys, &format_ul_warnx(program_name, b"more than one volume"));
                        return 1;
                    }
                    let v = arg.unwrap_or_default();
                    if v.is_empty() || v.len() > 6 {
                        emit_stderr(sys, &format_ul_warnx(program_name, b"volume name too long"));
                        return 1;
                    }
                    volume = Some(v);
                }
                x if x == b'F' as i32 => {
                    if fsname.is_some() {
                        emit_stderr(sys, &format_ul_warnx(program_name, b"more than one fsname"));
                        return 1;
                    }
                    let v = arg.unwrap_or_default();
                    if v.is_empty() || v.len() > 6 {
                        emit_stderr(sys, &format_ul_warnx(program_name, b"fsname name too long"));
                        return 1;
                    }
                    fsname = Some(v);
                }
                x if x == b'v' as i32 => verbose = true,
                x if x == b'c' as i32 || x == b'l' as i32 => {}
                x if x == OPT_LOCK => {
                    let m = arg.unwrap_or(b"1");
                    let m = m.strip_prefix(b"=").unwrap_or(m);
                    lock_mode = Some(m);
                }
                _ => return 1,
            },
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"no device specified"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let device = parsed.operands[0];
    if let Err(errno) = sys.stat(device, true) {
        let msg = format!("stat of {} failed", String::from_utf8_lossy(device));
        emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
        return 1;
    }

    let fd = match sys.open_file_rdwr(device) {
        Ok(fd) => fd,
        Err(errno) => {
            let msg = format!("cannot open {}", String::from_utf8_lossy(device));
            emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
            return 1;
        }
    };

    if let Some(lm) = lock_mode {
        if lm == b"1" || lm == b"yes" || lm == b"nonblock" {
            let nonblock = lm == b"nonblock";
            if let Err(errno) = sys.acquire_file_lock(fd, false, 2, nonblock, 0, 0, None) {
                let _ = sys.close_fd(fd);
                let msg = format!("cannot lock {}", String::from_utf8_lossy(device));
                emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                return 16;
            }
        } else if lm != b"0" && lm != b"no" {
            let _ = sys.close_fd(fd);
            let msg = format!("unsupported lock mode: {}", String::from_utf8_lossy(lm));
            emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
            return 16;
        }
    }

    let mut user_total_blocks: u64 = 0;
    if parsed.operands.len() == 2 {
        match parse_ul_u64_or_err(program_name, parsed.operands[1], b"invalid block-count") {
            Ok(b) => user_total_blocks = b,
            Err(e) => {
                let _ = sys.close_fd(fd);
                emit_stderr(sys, &e);
                return 1;
            }
        }
    } else if parsed.operands.len() > 2 {
        let _ = sys.close_fd(fd);
        emit_stderr(sys, &format_ul_warnx(program_name, b"bad usage"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let size_bytes = match sys.blkdev_get_size_bytes(fd) {
        Ok(b) => Ok(b),
        Err(err) => match sys.fstat_fd(fd) {
            Ok(st) if (st.mode & 0o170000) == 0o100000 => Ok(st.size.max(0) as u64),
            _ => Err(err),
        },
    };
    let mut total_blocks = match size_bytes {
        Ok(b) => {
            let tb = b >> 9;
            if user_total_blocks != 0 {
                if user_total_blocks > tb {
                    let _ = sys.close_fd(fd);
                    let msg = format!("blocks argument too large, max is {tb}");
                    emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                    return 1;
                }
                user_total_blocks
            } else {
                tb
            }
        }
        Err(errno) => {
            if user_total_blocks == 0 {
                let _ = sys.close_fd(fd);
                let msg = format!("cannot get size of {}", String::from_utf8_lossy(device));
                emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                return 1;
            }
            user_total_blocks
        }
    };
    let _ = &mut total_blocks;

    let inodes_u64 = if inodes == 0 {
        bfs_default_inodes(total_blocks)
    } else if inodes > 512 {
        let _ = sys.close_fd(fd);
        emit_stderr(sys, &format_ul_warnx(program_name, b"too many inodes - max is 512"));
        return 1;
    } else {
        inodes as u64
    };

    let ino_bytes = inodes_u64.wrapping_mul(64);
    let ino_blocks = bfs_inode_blocks(inodes_u64);
    let data_blocks = total_blocks.wrapping_sub(ino_blocks).wrapping_sub(1);
    if data_blocks < 32 {
        let _ = sys.close_fd(fd);
        let msg = format!("not enough space, need at least {} blocks", ino_blocks + 33);
        emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
        return 1;
    }

    let mut sb = [0u8; BFS_BLOCKSIZE];
    let s_start = (ino_bytes as u32).wrapping_add(BFS_BLOCKSIZE as u32);
    let s_end = (total_blocks.wrapping_mul(BFS_BLOCKSIZE as u64)).wrapping_sub(1) as u32;
    sb[0..4].copy_from_slice(&BFS_SUPER_MAGIC.to_le_bytes());
    sb[4..8].copy_from_slice(&s_start.to_le_bytes());
    sb[8..12].copy_from_slice(&s_end.to_le_bytes());
    sb[12..16].copy_from_slice(&(-1i32).to_le_bytes());
    sb[16..20].copy_from_slice(&(-1i32).to_le_bytes());
    sb[20..24].copy_from_slice(&(-1i32).to_le_bytes());
    sb[24..28].copy_from_slice(&(-1i32).to_le_bytes());
    if let Some(fs) = fsname {
        let n = fs.len().min(6);
        sb[28..28 + n].copy_from_slice(&fs[..n]);
    }
    if let Some(vol) = volume {
        let n = vol.len().min(6);
        sb[34..34 + n].copy_from_slice(&vol[..n]);
    }

    if verbose {
        let mut msg = Vec::new();
        msg.extend_from_slice(format!("Device: {}\n", String::from_utf8_lossy(device)).as_bytes());
        msg.extend_from_slice(b"Volume: <");
        msg.extend_from_slice(&sb[34..40]);
        msg.extend_from_slice(b">\nFSname: <");
        msg.extend_from_slice(&sb[28..34]);
        msg.extend_from_slice(b">\n");
        msg.extend_from_slice(format!("BlockSize: {BFS_BLOCKSIZE}\n").as_bytes());
        if ino_blocks == 1 {
            msg.extend_from_slice(format!("Inodes: {inodes_u64} (in 1 block)\n").as_bytes());
        } else {
            msg.extend_from_slice(
                format!("Inodes: {inodes_u64} (in {ino_blocks} blocks)\n").as_bytes(),
            );
        }
        msg.extend_from_slice(format!("Blocks: {total_blocks}\n").as_bytes());
        msg.extend_from_slice(
            format!(
                "Inode end: {}, Data end: {}\n",
                (s_start as i32) - 1,
                s_end as i32
            )
            .as_bytes(),
        );
        emit_stderr(sys, &msg);
    }

    if let Err(errno) = sys.write_fd(fd, &sb) {
        let _ = sys.close_fd(fd);
        emit_stderr(sys, &format_ul_warn(program_name, b"error writing superblock", errno));
        return 1;
    }

    let now = sys.clock_realtime_sec().unwrap_or(0) as u32;
    let first_block = (1 + ino_blocks) as u32;
    let last_block = first_block + (((inodes_u64 as u32) * 16 - 1) / (BFS_BLOCKSIZE as u32));
    let bytes_to_end = first_block * (BFS_BLOCKSIZE as u32) + 2 * 16 - 1;
    let mut ri = [0u8; 64];
    ri[0..2].copy_from_slice(&BFS_ROOT_INO.to_le_bytes());
    ri[4..8].copy_from_slice(&first_block.to_le_bytes());
    ri[8..12].copy_from_slice(&last_block.to_le_bytes());
    ri[12..16].copy_from_slice(&bytes_to_end.to_le_bytes());
    ri[16..20].copy_from_slice(&BFS_DIR_TYPE.to_le_bytes());
    ri[20..24].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
    ri[24..28].copy_from_slice(&0u32.to_le_bytes());
    ri[28..32].copy_from_slice(&1u32.to_le_bytes());
    ri[32..36].copy_from_slice(&2u32.to_le_bytes());
    ri[36..40].copy_from_slice(&now.to_le_bytes());
    ri[40..44].copy_from_slice(&now.to_le_bytes());
    ri[44..48].copy_from_slice(&now.to_le_bytes());

    if let Err(errno) = sys.write_fd(fd, &ri) {
        let _ = sys.close_fd(fd);
        emit_stderr(sys, &format_ul_warn(program_name, b"error writing root inode", errno));
        return 1;
    }

    let zero_inodes = vec![0u8; 64 * (inodes_u64.saturating_sub(1) as usize)];
    if !zero_inodes.is_empty() {
        if let Err(errno) = sys.write_fd(fd, &zero_inodes) {
            let _ = sys.close_fd(fd);
            emit_stderr(sys, &format_ul_warn(program_name, b"error writing inode", errno));
            return 1;
        }
    }

    let dir_off = ((1 + ino_blocks) * (BFS_BLOCKSIZE as u64)) as i64;
    if let Err(errno) = sys.lseek_set(fd, dir_off) {
        let _ = sys.close_fd(fd);
        emit_stderr(sys, &format_ul_warn(program_name, b"seek error", errno));
        return 1;
    }

    let mut dot = [0u8; 16];
    dot[0..2].copy_from_slice(&BFS_ROOT_INO.to_le_bytes());
    dot[2] = b'.';
    if let Err(errno) = sys.write_fd(fd, &dot) {
        let _ = sys.close_fd(fd);
        emit_stderr(sys, &format_ul_warn(program_name, b"error writing . entry", errno));
        return 1;
    }

    let mut dotdot = [0u8; 16];
    dotdot[0..2].copy_from_slice(&BFS_ROOT_INO.to_le_bytes());
    dotdot[2..4].copy_from_slice(b"..");
    if let Err(errno) = sys.write_fd(fd, &dotdot) {
        let _ = sys.close_fd(fd);
        emit_stderr(sys, &format_ul_warn(program_name, b"error writing .. entry", errno));
        return 1;
    }

    if let Err(errno) = sys.close_fd(fd) {
        let msg = format!("error closing {}", String::from_utf8_lossy(device));
        emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
        return 1;
    }
    0
}
