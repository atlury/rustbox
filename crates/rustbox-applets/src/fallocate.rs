// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_exclusive_err, format_ul_version, format_ul_warn, format_ul_warnx, ul_size_to_human,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const FALLOC_FL_KEEP_SIZE: i32 = 0x1;
const FALLOC_FL_PUNCH_HOLE: i32 = 0x2;
const FALLOC_FL_COLLAPSE_RANGE: i32 = 0x8;
const FALLOC_FL_ZERO_RANGE: i32 = 0x10;
const FALLOC_FL_INSERT_RANGE: i32 = 0x20;
const FALLOC_FL_WRITE_ZEROES: i32 = 0x80;

const SEEK_DATA: i32 = 3;
const SEEK_HOLE: i32 = 4;

const SPECS: [OptSpec<'static>; 14] = [
    OptSpec {
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
    OptSpec {
        long: "version",
        short: Some(b'V'),
        arg_kind: OptArgKind::None,
        val: b'V' as i32,
    },
    OptSpec {
        long: "keep-size",
        short: Some(b'n'),
        arg_kind: OptArgKind::None,
        val: b'n' as i32,
    },
    OptSpec {
        long: "punch-hole",
        short: Some(b'p'),
        arg_kind: OptArgKind::None,
        val: b'p' as i32,
    },
    OptSpec {
        long: "collapse-range",
        short: Some(b'c'),
        arg_kind: OptArgKind::None,
        val: b'c' as i32,
    },
    OptSpec {
        long: "dig-holes",
        short: Some(b'd'),
        arg_kind: OptArgKind::None,
        val: b'd' as i32,
    },
    OptSpec {
        long: "report-holes",
        short: Some(b'r'),
        arg_kind: OptArgKind::None,
        val: b'r' as i32,
    },
    OptSpec {
        long: "insert-range",
        short: Some(b'i'),
        arg_kind: OptArgKind::None,
        val: b'i' as i32,
    },
    OptSpec {
        long: "zero-range",
        short: Some(b'z'),
        arg_kind: OptArgKind::None,
        val: b'z' as i32,
    },
    OptSpec {
        long: "write-zeroes",
        short: Some(b'w'),
        arg_kind: OptArgKind::None,
        val: b'w' as i32,
    },
    OptSpec {
        long: "offset",
        short: Some(b'o'),
        arg_kind: OptArgKind::Required,
        val: b'o' as i32,
    },
    OptSpec {
        long: "length",
        short: Some(b'l'),
        arg_kind: OptArgKind::Required,
        val: b'l' as i32,
    },
    OptSpec {
        long: "posix",
        short: Some(b'x'),
        arg_kind: OptArgKind::None,
        val: b'x' as i32,
    },
    OptSpec {
        long: "verbose",
        short: Some(b'v'),
        arg_kind: OptArgKind::None,
        val: b'v' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] <filename>\n\nPreallocate space to, or deallocate space from a file.\n\nOptions:\n -c, --collapse-range remove a range from the file\n -d, --dig-holes      detect zeroes and replace with holes\n -i, --insert-range   insert a hole at range, shifting existing data\n -l, --length <num>   length for range operations, in bytes\n -n, --keep-size      maintain the apparent size of the file\n -o, --offset <num>   offset for range operations, in bytes\n -p, --punch-hole     replace a range with a hole (implies -n)\n -r, --report-holes   report file holes and data holes info\n -v, --verbose        verbose mode\n -w, --write-zeroes   write zeroes and ensure allocation of a range\n -x, --posix          use posix_fallocate(3) instead of fallocate(2)\n -z, --zero-range     zero and ensure allocation of a range\n\n -h, --help           display this help\n -V, --version        display version\n\nArguments:\n Values for <num> may be followed by a suffix: KiB, MiB,\n GiB, TiB, PiB, EiB, ZiB, or YiB (where the \"iB\" is optional).\n\nFor more details see fallocate(1).\n",
    );
    out
}

fn long_name_for(ch: u8) -> &'static [u8] {
    for sp in &SPECS {
        if sp.short == Some(ch) {
            return sp.long.as_bytes();
        }
    }
    b""
}

fn cvtnum(arg: &[u8]) -> i64 {
    let mut s = arg;
    while let Some(&b) = s.first() {
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
            s = &s[1..];
        } else {
            break;
        }
    }
    let digits = s.strip_prefix(b"+").unwrap_or(s);
    let dlen = digits.iter().take_while(|b| b.is_ascii_digit()).count();
    if dlen == 0 {
        return -1;
    }
    let mut base = 0u64;
    for &b in &digits[..dlen] {
        let Some(next) = base.checked_mul(10).and_then(|v| v.checked_add((b - b'0') as u64)) else {
            return -1;
        };
        base = next;
    }
    let mult: u64 = match &digits[dlen..] {
        b"" => 1,
        b"K" | b"KiB" => 1024u64,
        b"M" | b"MiB" => 1024u64.pow(2),
        b"G" | b"GiB" => 1024u64.pow(3),
        b"T" | b"TiB" => 1024u64.pow(4),
        b"P" | b"PiB" => 1024u64.pow(5),
        b"E" | b"EiB" => 1024u64.pow(6),
        b"KB" => 1000u64,
        b"MB" => 1000u64.pow(2),
        b"GB" => 1000u64.pow(3),
        b"TB" => 1000u64.pow(4),
        b"PB" => 1000u64.pow(5),
        b"EB" => 1000u64.pow(6),
        _ => return -1,
    };
    base.checked_mul(mult).map(|v| v as i64).unwrap_or(-1)
}

fn xfallocate(
    program_name: &[u8],
    fd: i32,
    mode: i32,
    offset: i64,
    length: i64,
    posix: bool,
    sys: &mut dyn Sys,
) -> bool {
    if let Err(errno) = sys.fallocate_fd(fd, mode, offset, length, posix) {
        if !posix && (mode & FALLOC_FL_KEEP_SIZE) != 0 && errno == 95 {
            emit_stderr(
                sys,
                &format_ul_warnx(program_name, b"fallocate failed: keep size mode is unsupported"),
            );
        } else {
            emit_stderr(sys, &format_ul_warn(program_name, b"fallocate failed", errno));
        }
        return false;
    }
    true
}

fn dig_holes(
    program_name: &[u8],
    filename: &[u8],
    fd: i32,
    mut file_off: i64,
    len: i64,
    report: bool,
    verbose: bool,
    sys: &mut dyn Sys,
) -> i32 {
    let st = match sys.fstat_fd(fd) {
        Ok(s) => s,
        Err(errno) => {
            let msg = format!("stat of {} failed", String::from_utf8_lossy(filename));
            emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
            return 1;
        }
    };
    let bufsz = (st.blksize.max(4096) as usize).min(65536);
    let filesz = st.size.max(0) as u64;
    let file_end = if len != 0 { file_off + len } else { 0 };
    if let Err(errno) = sys.lseek_set(fd, file_off) {
        let msg = format!("seek on {} failed", String::from_utf8_lossy(filename));
        emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
        return 1;
    }

    let mut fileholes_sz = 0u64;
    let mut nfileholes = 0u64;
    let mut dataholes_sz = 0u64;
    let mut ndataholes = 0u64;
    let mut hole_start = 0i64;
    let mut hole_sz = 0i64;
    let mut last_end = 0i64;
    let mut out = Vec::new();
    let mut buf = vec![0u8; bufsz];

    while file_end == 0 || file_off < file_end {
        let off = match sys.lseek_whence(fd, file_off, SEEK_DATA) {
            Ok(o) => {
                if file_end != 0 && o >= file_end {
                    break;
                }
                o
            }
            Err(6) => break,
            Err(_) => break,
        };
        let mut end = sys.lseek_whence(fd, off, SEEK_HOLE).unwrap_or(-1);
        if end > off && last_end < off {
            let sz = (off - last_end) as u64;
            fileholes_sz += sz;
            nfileholes += 1;
            if report && verbose {
                out.extend_from_slice(
                    format!("file hole: offset {last_end} - {off} ({sz} bytes)\n").as_bytes(),
                );
            }
        } else if off > end && end >= 0 {
            let sz = (off - end) as u64;
            fileholes_sz += sz;
            nfileholes += 1;
            if report && verbose {
                out.extend_from_slice(
                    format!("file hole: offset {end} - {off} ({sz} bytes)\n").as_bytes(),
                );
            }
        }
        last_end = end;
        if file_end != 0 && end > file_end {
            end = file_end;
        }
        if off < 0 || end < 0 || off == end {
            break;
        }
        let mut cur = off;
        while cur < end {
            let mut rsz = match sys.pread_fd(fd, &mut buf, cur) {
                Ok(n) => n as i64,
                Err(errno) => {
                    let msg = format!("{}: read failed", String::from_utf8_lossy(filename));
                    emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                    return 1;
                }
            };
            if end != 0 && rsz > 0 && cur > end - rsz {
                rsz = end - cur;
            }
            if rsz <= 0 {
                break;
            }
            if buf[..(rsz as usize)].iter().all(|&b| b == 0) {
                if hole_sz == 0 {
                    hole_start = cur;
                }
                hole_sz += rsz;
            } else if hole_sz != 0 {
                if !report && !xfallocate(program_name, fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, hole_start, hole_sz, false, sys) {
                    return 1;
                }
                let sz = hole_sz as u64;
                dataholes_sz += sz;
                ndataholes += 1;
                if report && verbose {
                    out.extend_from_slice(
                        format!(
                            "data hole: offset {hole_start} - {} ({sz} bytes)\n",
                            hole_start + hole_sz
                        )
                        .as_bytes(),
                    );
                }
                hole_sz = 0;
                hole_start = 0;
            }
            cur += rsz;
        }
        if hole_sz != 0 {
            let mut alloc_sz = hole_sz;
            if cur >= end {
                alloc_sz += st.blksize;
            }
            if !report && !xfallocate(program_name, fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, hole_start, alloc_sz, false, sys) {
                return 1;
            }
            let sz = hole_sz as u64;
            dataholes_sz += sz;
            ndataholes += 1;
            if report && verbose {
                out.extend_from_slice(
                    format!(
                        "data hole: offset {hole_start} - {} ({sz} bytes)\n",
                        hole_start + hole_sz
                    )
                    .as_bytes(),
                );
            }
            hole_sz = 0;
        }
        file_off = cur;
    }

    if report {
        let f_pct = if filesz != 0 {
            fileholes_sz as f64 / filesz as f64 * 100.0
        } else {
            0.0
        };
        let d_pct = if filesz != 0 {
            dataholes_sz as f64 / filesz as f64 * 100.0
        } else {
            0.0
        };
        let fh = ul_size_to_human(fileholes_sz, true, true, false);
        let dh = ul_size_to_human(dataholes_sz, true, true, false);
        out.extend_from_slice(
            format!(
                "\nSummary:\nfile holes: {nfileholes} holes, {} ({fileholes_sz} bytes, {f_pct:.2}% of the file)\ndata holes: {ndataholes} holes, {} ({dataholes_sz} bytes, {d_pct:.2}% of the file)\n",
                String::from_utf8_lossy(&fh),
                String::from_utf8_lossy(&dh),
            )
            .as_bytes(),
        );
    } else if verbose {
        let pct = if filesz != 0 {
            dataholes_sz as f64 / filesz as f64 * 100.0
        } else {
            0.0
        };
        let dh = ul_size_to_human(dataholes_sz, true, true, false);
        out.extend_from_slice(
            format!(
                "{}: {ndataholes} holes, {} ({dataholes_sz} bytes, {pct:.2}% of the file) converted to sparse holes.\n",
                String::from_utf8_lossy(filename),
                String::from_utf8_lossy(&dh),
            )
            .as_bytes(),
        );
    }
    if !out.is_empty() && write_stdout_checked(sys, program_name, &out, 1).is_err() {
        return 1;
    }
    0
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
            return 1;
        }
    };

    let mut mode: i32 = 0;
    let mut dig = false;
    let mut report = false;
    let mut posix = false;
    let mut verbose = false;
    let mut length: i64 = -2;
    let mut offset: i64 = 0;
    let mut g1: Option<u8> = None;
    let mut g2: Option<u8> = None;

    let check_excl = |ch: u8, slot: &mut Option<u8>, sys: &mut dyn Sys| -> bool {
        if let Some(prev) = *slot {
            if prev != ch {
                let (a, b) = if prev < ch { (prev, ch) } else { (ch, prev) };
                emit_stderr(
                    sys,
                    &format_ul_exclusive_err(program_name, long_name_for(a), long_name_for(b)),
                );
                return false;
            }
        }
        *slot = Some(ch);
        true
    };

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
                x if x == b'V' as i32 => {
                    let text = format_ul_version(program_name);
                    return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                        0
                    } else {
                        1
                    };
                }
                x if x == b'c' as i32 => {
                    if !check_excl(b'c', &mut g1, sys) || !check_excl(b'c', &mut g2, sys) {
                        return 1;
                    }
                    mode |= FALLOC_FL_COLLAPSE_RANGE;
                }
                x if x == b'd' as i32 => {
                    if !check_excl(b'd', &mut g1, sys) {
                        return 1;
                    }
                    dig = true;
                }
                x if x == b'i' as i32 => {
                    if !check_excl(b'i', &mut g1, sys) || !check_excl(b'i', &mut g2, sys) {
                        return 1;
                    }
                    mode |= FALLOC_FL_INSERT_RANGE;
                }
                x if x == b'l' as i32 => length = cvtnum(arg.unwrap_or_default()),
                x if x == b'n' as i32 => {
                    if !check_excl(b'n', &mut g2, sys) {
                        return 1;
                    }
                    mode |= FALLOC_FL_KEEP_SIZE;
                }
                x if x == b'o' as i32 => offset = cvtnum(arg.unwrap_or_default()),
                x if x == b'p' as i32 => {
                    if !check_excl(b'p', &mut g1, sys) {
                        return 1;
                    }
                    mode |= FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE;
                }
                x if x == b'r' as i32 => report = true,
                x if x == b'z' as i32 => {
                    if !check_excl(b'z', &mut g1, sys) {
                        return 1;
                    }
                    mode |= FALLOC_FL_ZERO_RANGE;
                }
                x if x == b'w' as i32 => {
                    if !check_excl(b'w', &mut g1, sys) || !check_excl(b'w', &mut g2, sys) {
                        return 1;
                    }
                    mode |= FALLOC_FL_WRITE_ZEROES;
                }
                x if x == b'x' as i32 => {
                    if !check_excl(b'x', &mut g1, sys) || !check_excl(b'x', &mut g2, sys) {
                        return 1;
                    }
                    posix = true;
                }
                x if x == b'v' as i32 => verbose = true,
                _ => return 1,
            },
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"no filename specified"));
        return 1;
    }
    if parsed.operands.len() > 1 {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"unexpected number of arguments"),
        );
        return 1;
    }
    let filename = parsed.operands[0];

    if dig || report {
        if length == -2 {
            length = 0;
        }
        if length < 0 {
            emit_stderr(sys, &format_ul_warnx(program_name, b"invalid length"));
            return 1;
        }
    } else {
        if length == -2 {
            emit_stderr(sys, &format_ul_warnx(program_name, b"no length argument specified"));
            return 1;
        }
        if length <= 0 {
            emit_stderr(sys, &format_ul_warnx(program_name, b"invalid length"));
            return 1;
        }
    }
    if offset < 0 {
        emit_stderr(sys, &format_ul_warnx(program_name, b"invalid offset"));
        return 1;
    }

    let create = !dig && (mode & !FALLOC_FL_WRITE_ZEROES) == 0;
    let fd = match sys.open_fallocate_file(filename, create) {
        Ok(fd) => fd,
        Err(errno) => {
            let msg = format!("cannot open {}", String::from_utf8_lossy(filename));
            emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
            return 1;
        }
    };

    if dig || report {
        let rc = dig_holes(program_name, filename, fd, offset, length, report, verbose, sys);
        if rc != 0 {
            let _ = sys.close_fd(fd);
            return rc;
        }
    } else {
        if !xfallocate(program_name, fd, mode, offset, length, posix, sys) {
            let _ = sys.close_fd(fd);
            return 1;
        }
        if verbose {
            let human = ul_size_to_human(length as u64, true, true, false);
            let verb = if (mode & FALLOC_FL_PUNCH_HOLE) != 0 {
                "hole created"
            } else if (mode & FALLOC_FL_COLLAPSE_RANGE) != 0 {
                "removed"
            } else if (mode & FALLOC_FL_INSERT_RANGE) != 0 {
                "inserted"
            } else if (mode & FALLOC_FL_ZERO_RANGE) != 0 {
                "zeroed"
            } else if (mode & FALLOC_FL_WRITE_ZEROES) != 0 {
                "written as zeroes"
            } else {
                "allocated"
            };
            let msg = format!(
                "{}: {} ({length} bytes) {verb}.\n",
                String::from_utf8_lossy(filename),
                String::from_utf8_lossy(&human),
            );
            if write_stdout_checked(sys, program_name, msg.as_bytes(), 1).is_err() {
                let _ = sys.close_fd(fd);
                return 1;
            }
        }
    }

    if let Err(errno) = sys.close_fd(fd) {
        let msg = format!("write failed: {}", String::from_utf8_lossy(filename));
        emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
        return 1;
    }
    0
}
