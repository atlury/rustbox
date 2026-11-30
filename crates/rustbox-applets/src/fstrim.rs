// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx, parse_ul_size_or_err,
    ul_size_to_human,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

const EXIT_ALL_FAILED: i32 = 1;
const EXIT_SOME_OK: i32 = 64;

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [options] -A|-a|<mountpoint>\n\nDiscard unused blocks on a mounted filesystem.\n\nOptions:\n -a, --all                trim mounted filesystems\n -A, --fstab              trim filesystems from /etc/fstab\n -I, --listed-in <list>   trim filesystems listed in specified files\n -o, --offset <num>       the offset in bytes to start discarding from\n -l, --length <num>       the number of bytes to discard\n -m, --minimum <num>      the minimum extent length to discard\n -t, --types <list>       limit the set of filesystem types\n -v, --verbose            print number of discarded bytes\n     --quiet-unsupported  suppress error messages if trim unsupported\n -n, --dry-run            does everything, but trim\n\n -h, --help          display this help\n -V, --version       display version\n\nArguments:\n Values for <num> may be followed by a suffix: KiB, MiB,\n GiB, TiB, PiB, EiB, ZiB, or YiB (where the \"iB\" is optional).\n\nFor more details see fstrim(8).\n"
    )
    .into_bytes()
}

fn unescape_mount_field(field: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(field.len());
    let mut i = 0;
    while i < field.len() {
        if field[i] == b'\\' && i + 3 < field.len() {
            let a = field[i + 1];
            let b = field[i + 2];
            let c = field[i + 3];
            if (b'0'..=b'7').contains(&a) && (b'0'..=b'7').contains(&b) && (b'0'..=b'7').contains(&c)
            {
                let v = ((a - b'0') << 6) | ((b - b'0') << 3) | (c - b'0');
                out.push(v);
                i += 4;
                continue;
            }
        }
        out.push(field[i]);
        i += 1;
    }
    out
}

fn trim_one(
    sys: &mut dyn Sys,
    prog: &[u8],
    path: &[u8],
    start: u64,
    len: u64,
    minlen: u64,
    dry_run: bool,
    verbose: bool,
    quiet_unsupported: bool,
    is_all: bool,
) -> Result<(), ()> {
    let fd = match sys.open_file_read(path) {
        Ok(fd) => fd,
        Err(e) => {
            let mut m = b"cannot open ".to_vec();
            m.extend_from_slice(path);
            emit_stderr(sys, &format_ul_warn(prog, &m, e));
            return Err(());
        }
    };
    let st = match sys.fstat_fd(fd) {
        Ok(st) => st,
        Err(e) => {
            let _ = sys.close_fd(fd);
            let mut m = b"stat of ".to_vec();
            m.extend_from_slice(path);
            m.extend_from_slice(b" failed");
            emit_stderr(sys, &format_ul_warn(prog, &m, e));
            return Err(());
        }
    };
    if (st.mode & 0o170000) != 0o040000 {
        let _ = sys.close_fd(fd);
        let mut m = Vec::from(path);
        m.extend_from_slice(b": not a directory");
        emit_stderr(sys, &format_ul_warnx(prog, &m));
        return Err(());
    }

    let trimmed = if dry_run {
        0
    } else {
        match sys.fitrim_ioctl(fd, start, len, minlen) {
            Ok(n) => n,
            Err(e) => {
                let _ = sys.close_fd(fd);
                if matches!(e, 9 | 25 | 38 | 95) {
                    if !quiet_unsupported && !is_all {
                        let mut m = Vec::from(path);
                        m.extend_from_slice(b": the discard operation is not supported");
                        emit_stderr(sys, &format_ul_warnx(prog, &m));
                    }
                    return if is_all { Ok(()) } else { Err(()) };
                }
                let mut m = Vec::from(path);
                m.extend_from_slice(b": FITRIM ioctl failed");
                emit_stderr(sys, &format_ul_warn(prog, &m, e));
                return Err(());
            }
        }
    };
    let _ = sys.close_fd(fd);

    if verbose {
        let h = ul_size_to_human(trimmed, true, true, false);
        let msg = if dry_run {
            format!(
                "{}: 0 B (dry run) trimmed\n",
                String::from_utf8_lossy(path)
            )
        } else {
            format!(
                "{}: {} ({} bytes) trimmed\n",
                String::from_utf8_lossy(path),
                String::from_utf8_lossy(&h),
                trimmed
            )
        };
        let _ = emit_out(sys, prog, msg.as_bytes());
    }
    Ok(())
}

fn match_types(types_filter: Option<&[u8]>, fstype: &[u8]) -> bool {
    let Some(flt) = types_filter else {
        return true;
    };
    let negate = flt.starts_with(b"no");
    let list = if negate { &flt[2..] } else { flt };
    let found = list.split(|&b| b == b',').any(|t| t == fstype);
    if negate { !found } else { found }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    const OPT_QUIET_UNSUPP: i32 = 256;
    let specs = [
        OptSpec { long: "all", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
        OptSpec { long: "fstab", short: Some(b'A'), arg_kind: OptArgKind::None, val: b'A' as i32 },
        OptSpec { long: "listed-in", short: Some(b'I'), arg_kind: OptArgKind::Required, val: b'I' as i32 },
        OptSpec { long: "dry-run", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
        OptSpec { long: "offset", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
        OptSpec { long: "length", short: Some(b'l'), arg_kind: OptArgKind::Required, val: b'l' as i32 },
        OptSpec { long: "minimum", short: Some(b'm'), arg_kind: OptArgKind::Required, val: b'm' as i32 },
        OptSpec { long: "types", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
        OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
        OptSpec { long: "quiet-unsupported", short: None, arg_kind: OptArgKind::None, val: OPT_QUIET_UNSUPP },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    ];

    let parsed = match parse_getopt_long(
        prog,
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
    let mut fstab = false;
    let mut listed_in: Option<&[u8]> = None;
    let mut dry_run = false;
    let mut start: u64 = 0;
    let mut len: u64 = u64::MAX;
    let mut minlen: u64 = 0;
    let mut types_filter: Option<&[u8]> = None;
    let mut verbose = false;
    let mut quiet_unsupported = false;
    let positionals = parsed.operands;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, prog, &format_help(prog)),
            OptEvent::Version => return emit_out(sys, prog, &format_ul_version(prog)),
            OptEvent::Option { val, arg } => match val {
                x if x == b'a' as i32 => all = true,
                x if x == b'A' as i32 => fstab = true,
                x if x == b'I' as i32 => {
                    listed_in = arg;
                    all = true;
                }
                x if x == b'n' as i32 => dry_run = true,
                x if x == b'o' as i32 => {
                    if let Some(v) = arg {
                        match parse_ul_size_or_err(prog, v, b"failed to parse offset") {
                            Ok(n) => start = n,
                            Err(e) => {
                                emit_stderr(sys, &e);
                                return 1;
                            }
                        }
                    }
                }
                x if x == b'l' as i32 => {
                    if let Some(v) = arg {
                        match parse_ul_size_or_err(prog, v, b"failed to parse length") {
                            Ok(n) => len = n,
                            Err(e) => {
                                emit_stderr(sys, &e);
                                return 1;
                            }
                        }
                    }
                }
                x if x == b'm' as i32 => {
                    if let Some(v) = arg {
                        match parse_ul_size_or_err(prog, v, b"failed to parse minimum discard length") {
                            Ok(n) => minlen = n,
                            Err(e) => {
                                emit_stderr(sys, &e);
                                return 1;
                            }
                        }
                    }
                }
                x if x == b't' as i32 => types_filter = arg,
                x if x == b'v' as i32 => verbose = true,
                OPT_QUIET_UNSUPP => quiet_unsupported = true,
                x if x == b'h' as i32 => return emit_out(sys, prog, &format_help(prog)),
                x if x == b'V' as i32 => return emit_out(sys, prog, &format_ul_version(prog)),
                _ => {}
            },
        }
    }

    if (all || fstab) && !positionals.is_empty() {
        let mut msg = format_ul_warnx(prog, b"unexpected number of arguments");
        msg.extend_from_slice(&format_ul_try_help(prog));
        emit_stderr(sys, &msg);
        return 1;
    }

    if !all && !fstab {
        if positionals.is_empty() {
            emit_stderr(sys, &format_ul_warnx(prog, b"no mountpoint specified"));
            return 1;
        }
        if positionals.len() > 1 {
            emit_stderr(sys, &format_ul_warnx(prog, b"unexpected number of arguments"));
            return 1;
        }
        return match trim_one(
            sys,
            prog,
            positionals[0],
            start,
            len,
            minlen,
            dry_run,
            verbose,
            quiet_unsupported,
            false,
        ) {
            Ok(()) => 0,
            Err(()) => EXIT_ALL_FAILED,
        };
    }

    // --all / --fstab / --listed-in path
    let src_files: Vec<&[u8]> = if let Some(list) = listed_in {
        list.split(|&b| b == b':').collect()
    } else if fstab {
        alloc::vec![b"/etc/fstab".as_slice()]
    } else {
        alloc::vec![b"/proc/self/mountinfo".as_slice()]
    };

    let mut targets: Vec<Vec<u8>> = Vec::new();
    let mut seen_srcs: Vec<Vec<u8>> = Vec::new();
    for path in src_files {
        let Ok(data) = sys.read_file(path) else {
            continue;
        };
        if path.ends_with(b"mountinfo") {
            for line in data.split(|&b| b == b'\n') {
                if line.is_empty() {
                    continue;
                }
                let fields: Vec<&[u8]> = line.split(|&b| b == b' ').collect();
                let Some(sep) = fields.iter().position(|&f| f == b"-") else {
                    continue;
                };
                if fields.len() <= sep + 2 || fields.len() < 5 {
                    continue;
                }
                let target = unescape_mount_field(fields[4]);
                let fstype = fields[sep + 1];
                let source = unescape_mount_field(fields[sep + 2]);
                if !source.starts_with(b"/") || !match_types(types_filter, fstype) {
                    continue;
                }
                if !seen_srcs.contains(&source) {
                    seen_srcs.push(source);
                    targets.push(target);
                }
            }
        } else {
            for line in data.split(|&b| b == b'\n') {
                let trim = line.trim_ascii();
                if trim.is_empty() || trim.starts_with(b"#") {
                    continue;
                }
                let cols: Vec<&[u8]> = trim
                    .split(|&b| b == b' ' || b == b'\t')
                    .filter(|c| !c.is_empty())
                    .collect();
                if cols.len() < 3 {
                    continue;
                }
                if cols[1] == b"none" || cols[2] == b"swap" || !match_types(types_filter, cols[2]) {
                    continue;
                }
                targets.push(unescape_mount_field(cols[1]));
            }
        }
    }

    let mut n_ok = 0usize;
    let mut n_err = 0usize;
    for t in &targets {
        match trim_one(
            sys,
            prog,
            t,
            start,
            len,
            minlen,
            dry_run,
            verbose,
            quiet_unsupported,
            true,
        ) {
            Ok(()) => n_ok += 1,
            Err(()) => n_err += 1,
        }
    }

    if n_err == 0 {
        0
    } else if n_ok == 0 {
        EXIT_ALL_FAILED
    } else {
        EXIT_SOME_OK
    }
}
