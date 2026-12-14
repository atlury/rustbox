// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::fnmatch_glob::fnmatch_noflags;
use rustbox_core::locale::LocaleKind;
use rustbox_core::mode::{mode_adjust, mode_compile};
use rustbox_core::passwd::{
    lookup_group_by_gid, lookup_group_by_name, lookup_passwd_by_name, lookup_passwd_by_uid,
};
use rustbox_core::posixtm::days_from_civil;
use rustbox_core::quote::{QuotingStyle, quote_with_style};
use rustbox_sedes::compat::{CompiledRegex, RegexSyntax, compile_regex_icase};
use rustbox_core::utmp::{MONTH_ABBR, unix_to_ymd_hms_utc};
use rustbox_sys::primitives::{FileKind, FileStat, Sys, TimeoutOutcome};

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};
const DAY_SECS: i64 = 86_400;
const NSEC_PER_SEC: i64 = 1_000_000_000;

fn parse_regextype(name: &[u8]) -> Option<RegexSyntax> {
    match name {
        b"findutils-default" | b"emacs" => Some(RegexSyntax::GnuDefault),
        b"ed" | b"grep" | b"posix-basic" | b"posix-minimal-basic" | b"sed" => Some(RegexSyntax::PosixBasic),
        b"gnu-awk" | b"posix-awk" | b"awk" | b"posix-egrep" | b"egrep" | b"posix-extended" => {
            Some(RegexSyntax::PosixExtended)
        }
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FollowMode {
    Never,
    CommandLine,
    Always,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CmpKind {
    Lt,
    Eq,
    Gt,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PermKind {
    Exact,
    AtLeast,
    Any,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TimeField {
    Atime,
    Ctime,
    Mtime,
    Btime,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NumField {
    Inum,
    Links,
    Uid,
    Gid,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutTarget {
    Stdout,
    Stderr,
    File(usize),
}

#[derive(Clone)]
enum FindExpr {
    True,
    False,
    Not(Box<FindExpr>),
    And(Box<FindExpr>, Box<FindExpr>),
    Or(Box<FindExpr>, Box<FindExpr>),
    Comma(Box<FindExpr>, Box<FindExpr>),
    Name {
        pat: Vec<u8>,
        icase: bool,
    },
    PathPat {
        pat: Vec<u8>,
        icase: bool,
    },
    LName {
        pat: Vec<u8>,
        icase: bool,
    },
    Regex(CompiledRegex),
    Type(u32),
    XType(u32),
    Empty,
    Prune,
    Quit,
    Delete,
    Print {
        nul: bool,
        file: OutTarget,
    },
    Printf {
        fmt: Vec<u8>,
        file: OutTarget,
    },
    Ls {
        file: OutTarget,
    },
    Exec {
        argv: Vec<Vec<u8>>,
        dir: bool,
        plus: bool,
        confirm: bool,
        batch_id: Option<usize>,
    },
    Size {
        cmp: CmpKind,
        val: u64,
        unit: u64,
    },
    Perm {
        kind: PermKind,
        file_bits: u32,
        dir_bits: u32,
    },
    Num {
        field: NumField,
        cmp: CmpKind,
        val: u64,
    },
    NoUser,
    NoGroup,
    SameFile {
        dev: u64,
        ino: u64,
    },
    TimeCmp {
        field: Option<TimeField>,
        cmp: CmpKind,
        ref_sec: i64,
        ref_nsec: i64,
        window: i64,
    },
    Newer {
        field: TimeField,
        ref_sec: i64,
        ref_nsec: i64,
    },
    Access(u32),
}

impl FindExpr {
    fn has_side_effect(&self) -> bool {
        match self {
            FindExpr::Delete
            | FindExpr::Print { .. }
            | FindExpr::Printf { .. }
            | FindExpr::Ls { .. }
            | FindExpr::Exec { .. } => true,
            FindExpr::Not(x) => x.has_side_effect(),
            FindExpr::And(a, b) | FindExpr::Or(a, b) | FindExpr::Comma(a, b) => {
                a.has_side_effect() || b.has_side_effect()
            }
            _ => false,
        }
    }
}

struct FindOpts {
    mindepth: Option<usize>,
    maxdepth: Option<usize>,
    depth_first: bool,
    follow_mode: FollowMode,
    daystart: bool,
    warn: bool,
    xdev: bool,
    ignore_readdir_race: bool,
    regex_syntax: RegexSyntax,
    files0_from: Option<Vec<u8>>,
    has_ok_action: bool,
    execute: bool,
    delete: bool,
}

struct OutFile {
    path: Vec<u8>,
    dev_ino: Option<(u64, u64)>,
    fd: i32,
}

struct ExecBatch {
    argv_tmpl: Vec<Vec<u8>>,
    pending_cwd: Option<Vec<u8>>,
    pending_paths: Vec<Vec<u8>>,
    pending_bytes: usize,
}

struct FindCtx {
    opts: FindOpts,
    out_files: Vec<OutFile>,
    exec_batches: Vec<ExecBatch>,
    stdout_buf: Vec<u8>,
    exit_status: i32,
    quit: bool,
    pruned: bool,
    saw_expr: bool,
    now_sec: i64,
    now_nsec: i64,
    cur_day_start_sec: i64,
    cur_day_start_nsec: i64,
    passwd: Vec<u8>,
    group_db: Vec<u8>,
    prog: Vec<u8>,
}

impl FindCtx {
    fn open_out_file(&mut self, sys: &mut Sys, path: &[u8]) -> Result<OutTarget, Vec<u8>> {
        if path == b"/dev/stdout" {
            return Ok(OutTarget::Stdout);
        }
        if path == b"/dev/stderr" {
            return Ok(OutTarget::Stderr);
        }
        if let Some(idx) = self.out_files.iter().position(|t| t.path.as_slice() == path) {
            return Ok(OutTarget::File(idx));
        }
        let fd = sys.open_write_target(path, false).map_err(|_| {
            find_err(
                &self.prog,
                &format!("{}: cannot open for writing", String::from_utf8_lossy(path)),
            )
        })?;
        let dev_ino = sys
            .fstat_fd(fd)
            .ok()
            .filter(|s| s.st_ino != 0)
            .map(|s| (s.st_dev, s.st_ino));
        if let Some(di) = dev_ino {
            if let Some(idx) = self.out_files.iter().position(|t| t.dev_ino == Some(di)) {
                let _ = sys.close_fd(fd);
                return Ok(OutTarget::File(idx));
            }
        }
        let idx = self.out_files.len();
        self.out_files.push(OutFile {
            path: path.to_vec(),
            dev_ino,
            fd,
        });
        Ok(OutTarget::File(idx))
    }

    fn emit_to_target(&mut self, sys: &mut Sys, target: OutTarget, data: &[u8]) {
        match target {
            OutTarget::Stdout => {
                self.stdout_buf.extend_from_slice(data);
                if self.stdout_buf.len() >= 65536 {
                    self.flush_stdout_buf(sys);
                }
            }
            OutTarget::Stderr => emit_stderr(sys, data),
            OutTarget::File(idx) => {
                if let Some(out) = self.out_files.get_mut(idx) {
                    if sys.write_fd(out.fd, data).is_err() {
                        self.exit_status = 1;
                    }
                }
            }
        }
    }

    fn flush_stdout_buf(&mut self, sys: &mut Sys) {
        if !self.stdout_buf.is_empty() {
            if write_stdout_checked(sys, &self.prog, &self.stdout_buf, 1).is_err() {
                self.exit_status = 1;
            }
            self.stdout_buf.clear();
        }
    }

    fn flush_all_out_files(&mut self, sys: &mut Sys) {
        self.flush_stdout_buf(sys);
        for out in self.out_files.drain(..) {
            if sys.close_fd(out.fd).is_err() {
                self.exit_status = 1;
            }
        }
    }

    fn err_msg(&mut self, sys: &mut Sys, msg: &[u8]) {
        emit_stderr(sys, msg);
        self.exit_status = 1;
    }
}

fn find_err(prog: &[u8], detail: &str) -> Vec<u8> {
    format!("{}: {}\n", String::from_utf8_lossy(prog), detail).into_bytes()
}

fn type_char_bit(c: u8) -> Option<u32> {
    match c {
        b'f' => Some(1),
        b'd' => Some(2),
        b'l' => Some(4),
        b'p' => Some(8),
        b'c' => Some(16),
        b'b' => Some(32),
        b's' => Some(64),
        b'D' => Some(128),
        _ => None,
    }
}

fn parse_type_mask(pred: &[u8], arg: &[u8], prog: &[u8]) -> Result<u32, Vec<u8>> {
    let pred_s = String::from_utf8_lossy(pred);
    if arg.is_empty() {
        return Err(find_err(
            prog,
            &format!("Arguments to {pred_s} should contain at least one letter"),
        ));
    }
    let mut mask = 0u32;
    let mut idx = 0usize;
    while idx < arg.len() {
        let ch = arg[idx];
        let Some(bit) = type_char_bit(ch) else {
            return Err(find_err(
                prog,
                &format!("Unknown argument to {pred_s}: {}", ch as char),
            ));
        };
        if (mask & bit) != 0 {
            return Err(find_err(
                prog,
                &format!(
                    "Duplicate file type '{}' in the argument list to {pred_s}.",
                    ch as char
                ),
            ));
        }
        mask |= bit;
        idx += 1;
        if idx < arg.len() {
            if arg[idx] != b',' {
                return Err(find_err(
                    prog,
                    &format!("Must separate multiple arguments to {pred_s} using: ','"),
                ));
            }
            idx += 1;
            if idx >= arg.len() {
                return Err(find_err(
                    prog,
                    &format!(
                        "Last file type in list argument to {pred_s} is missing, i.e., list is ending on: ','"
                    ),
                ));
            }
        }
    }
    Ok(mask)
}

fn mode_to_type_char(mode: u32) -> u8 {
    match mode & 0o170000 {
        0o100000 => b'f',
        0o040000 => b'd',
        0o120000 => b'l',
        0o010000 => b'p',
        0o020000 => b'c',
        0o060000 => b'b',
        0o140000 => b's',
        _ => b'?',
    }
}

fn parse_cmp_prefix(arg: &[u8]) -> (CmpKind, &[u8]) {
    if let Some(rest) = arg.strip_prefix(b"+") {
        (CmpKind::Gt, rest)
    } else if let Some(rest) = arg.strip_prefix(b"-") {
        (CmpKind::Lt, rest)
    } else {
        (CmpKind::Eq, arg)
    }
}

fn parse_u64_digits(s: &[u8]) -> Option<u64> {
    if s.is_empty() || !s.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    core::str::from_utf8(s).ok()?.parse::<u64>().ok()
}

fn parse_num_pred(pred: &[u8], arg: &[u8], prog: &[u8]) -> Result<(CmpKind, u64), Vec<u8>> {
    let (cmp, rest) = parse_cmp_prefix(arg);
    let Some(val) = parse_u64_digits(rest) else {
        return Err(find_err(
            prog,
            &format!(
                "non-numeric argument to {}: {}",
                String::from_utf8_lossy(pred),
                String::from_utf8_lossy(arg)
            ),
        ));
    };
    Ok((cmp, val))
}

fn parse_size_pred(arg: &[u8], prog: &[u8]) -> Result<(CmpKind, u64, u64), Vec<u8>> {
    if arg.is_empty() {
        return Err(find_err(prog, "Invalid argument `' to -size"));
    }
    let (cmp, rest) = parse_cmp_prefix(arg);
    if rest.is_empty() {
        return Err(find_err(
            prog,
            &format!("Invalid argument `{}' to -size", String::from_utf8_lossy(arg)),
        ));
    }
    let last = *rest.last().unwrap_or(&0);
    let (num_slice, unit) = if last.is_ascii_digit() {
        (rest, 512u64)
    } else {
        let u = match last {
            b'b' => 512,
            b'c' => 1,
            b'w' => 2,
            b'k' => 1024,
            b'M' => 1024 * 1024,
            b'G' => 1024 * 1024 * 1024,
            _ => {
                return Err(find_err(
                    prog,
                    &format!("Invalid argument `{}' to -size", String::from_utf8_lossy(arg)),
                ));
            }
        };
        (&rest[..rest.len() - 1], u)
    };
    let Some(val) = parse_u64_digits(num_slice) else {
        return Err(find_err(
            prog,
            &format!("Invalid argument `{}' to -size", String::from_utf8_lossy(arg)),
        ));
    };
    Ok((cmp, val, unit))
}

fn parse_perm_pred(arg: &[u8], prog: &[u8]) -> Result<(PermKind, u32, u32), Vec<u8>> {
    if arg.is_empty() {
        return Err(find_err(prog, "invalid mode `'"));
    }
    let (kind, mode_str) = if let Some(rest) = arg.strip_prefix(b"-") {
        (PermKind::AtLeast, rest)
    } else if let Some(rest) = arg.strip_prefix(b"/") {
        (PermKind::Any, rest)
    } else if let Some(rest) = arg.strip_prefix(b"+") {
        // POSIX obsolete `+mode` is invalid if symbolic starts with `+`? Wait: GNU find rejects `+0100`
        // unless it's a valid symbolic mode like `+x`.
        if rest.first().is_some_and(|b| b.is_ascii_digit()) {
            return Err(find_err(
                prog,
                &format!("invalid mode `{}'", String::from_utf8_lossy(arg)),
            ));
        }
        (PermKind::Exact, arg)
    } else {
        (PermKind::Exact, arg)
    };
    if mode_str.is_empty() {
        return Err(find_err(
            prog,
            &format!("invalid mode `{}'", String::from_utf8_lossy(arg)),
        ));
    }
    if mode_str.iter().all(|b| matches!(b, b'0'..=b'7')) {
        let mut bits = 0u32;
        for &b in mode_str {
            bits = (bits << 3) | u32::from(b - b'0');
        }
        if bits > 0o7777 {
            return Err(find_err(
                prog,
                &format!("invalid mode `{}'", String::from_utf8_lossy(arg)),
            ));
        }
        return Ok((kind, bits, bits));
    }
    let Some(changes) = mode_compile(mode_str) else {
        return Err(find_err(
            prog,
            &format!("invalid mode `{}'", String::from_utf8_lossy(arg)),
        ));
    };
    let file_bits = mode_adjust(0, false, 0, &changes) & 0o7777;
    let dir_bits = mode_adjust(0, true, 0, &changes) & 0o7777;
    Ok((kind, file_bits, dir_bits))
}

fn parse_float_str(s: &[u8]) -> Option<f64> {
    let text = core::str::from_utf8(s).ok()?;
    let val = text.parse::<f64>().ok()?;
    Some(val)
}

fn parse_relative_ts(
    pred: &[u8],
    arg: &[u8],
    origin_sec: i64,
    origin_nsec: i64,
    sec_per_unit: f64,
    adjust_gt_day: bool,
    prog: &[u8],
) -> Result<(CmpKind, i64, i64), Vec<u8>> {
    let (raw_cmp, rest) = parse_cmp_prefix(arg);
    let cmp = match raw_cmp {
        CmpKind::Lt => CmpKind::Gt,
        CmpKind::Gt => CmpKind::Lt,
        CmpKind::Eq => CmpKind::Eq,
    };
    let Some(offset) = parse_float_str(rest) else {
        return Err(find_err(
            prog,
            &format!(
                "invalid argument `{}' to `{}'",
                String::from_utf8_lossy(arg),
                String::from_utf8_lossy(pred)
            ),
        ));
    };
    if offset.is_nan() {
        return Err(find_err(
            prog,
            &format!(
                "invalid not-a-number argument: `{}'",
                String::from_utf8_lossy(rest)
            ),
        ));
    }
    if offset.is_infinite() {
        return Err(find_err(
            prog,
            &format!(
                "arithmetic overflow while converting {} to a number of seconds",
                String::from_utf8_lossy(arg)
            ),
        ));
    }
    let base_sec = if adjust_gt_day && cmp == CmpKind::Lt {
        origin_sec.saturating_add(DAY_SECS - 1)
    } else {
        origin_sec
    };
    let total_secs = offset * sec_per_unit;
    if total_secs.abs() > 4.0e18 {
        return Err(find_err(
            prog,
            &format!(
                "arithmetic overflow while converting {} to a number of seconds",
                String::from_utf8_lossy(arg)
            ),
        ));
    }
    let whole_secs = if total_secs >= 0.0 {
        total_secs as i64
    } else {
        -((-total_secs) as i64)
    };
    let frac = total_secs - (whole_secs as f64);
    let frac_ns = (frac * 1.0e9) as i64;
    let mut ref_sec = base_sec.saturating_sub(whole_secs);
    let mut ref_nsec = origin_nsec - frac_ns;
    if ref_nsec < 0 {
        ref_nsec += NSEC_PER_SEC;
        ref_sec = ref_sec.saturating_sub(1);
    } else if ref_nsec >= NSEC_PER_SEC {
        ref_nsec -= NSEC_PER_SEC;
        ref_sec = ref_sec.saturating_add(1);
    }
    Ok((cmp, ref_sec, ref_nsec))
}

fn parse_iso_timestamp(s: &[u8]) -> Option<(i64, i64)> {
    // Parse common GNU date formats like "YYYY-MM-DD HH:MM:SS[.NNNNNNNNN][ +/-HHMM|Z]" or "@epoch"
    let mut t = s.trim_ascii();
    if let Some(rest) = t.strip_prefix(b"@") {
        let (sec_s, ns_s) = if let Some(dot) = rest.iter().position(|&b| b == b'.') {
            (&rest[..dot], Some(&rest[dot + 1..]))
        } else {
            (rest, None)
        };
        let sec = core::str::from_utf8(sec_s).ok()?.parse::<i64>().ok()?;
        let nsec = if let Some(ns) = ns_s { parse_frac_ns(ns) } else { 0 };
        return Some((sec, nsec));
    }
    // Check timezone suffix at end
    let mut tz_offset_sec: i64 = 0;
    if let Some(rest) = t.strip_suffix(b"Z") {
        t = rest.trim_ascii_end();
    } else if t.len() >= 5 {
        let tail = &t[t.len() - 5..];
        if (tail[0] == b'+' || tail[0] == b'-') && tail[1..5].iter().all(|b| b.is_ascii_digit()) {
            let hh = i64::from(tail[1] - b'0') * 10 + i64::from(tail[2] - b'0');
            let mm = i64::from(tail[3] - b'0') * 10 + i64::from(tail[4] - b'0');
            let off = (hh * 3600) + (mm * 60);
            tz_offset_sec = if tail[0] == b'+' { off } else { -off };
            t = t[..t.len() - 5].trim_ascii_end();
        } else if t.len() >= 6 {
            let tail6 = &t[t.len() - 6..];
            if (tail6[0] == b'+' || tail6[0] == b'-')
                && tail6[3] == b':'
                && tail6[1..3].iter().all(|b| b.is_ascii_digit())
                && tail6[4..6].iter().all(|b| b.is_ascii_digit())
            {
                let hh = i64::from(tail6[1] - b'0') * 10 + i64::from(tail6[2] - b'0');
                let mm = i64::from(tail6[4] - b'0') * 10 + i64::from(tail6[5] - b'0');
                let off = (hh * 3600) + (mm * 60);
                tz_offset_sec = if tail6[0] == b'+' { off } else { -off };
                t = t[..t.len() - 6].trim_ascii_end();
            }
        }
    }
    let sep = t.iter().position(|&b| b == b' ' || b == b'T');
    let (date_part, time_part) = match sep {
        Some(idx) => (&t[..idx], Some(&t[idx + 1..])),
        None => (t, None),
    };
    let mut dp = date_part.split(|&b| b == b'-');
    let y = core::str::from_utf8(dp.next()?).ok()?.parse::<i64>().ok()?;
    let m = core::str::from_utf8(dp.next()?).ok()?.parse::<i64>().ok()?;
    let d = core::str::from_utf8(dp.next()?).ok()?.parse::<i64>().ok()?;
    if dp.next().is_some() {
        return None;
    }
    let (hh, mm, ss, nsec) = if let Some(tp) = time_part {
        let (hms, frac) = if let Some(dot) = tp.iter().position(|&b| b == b'.') {
            (&tp[..dot], Some(&tp[dot + 1..]))
        } else {
            (tp, None)
        };
        let mut tps = hms.split(|&b| b == b':');
        let hh = core::str::from_utf8(tps.next()?).ok()?.parse::<i64>().ok()?;
        let mm = tps
            .next()
            .and_then(|s| core::str::from_utf8(s).ok())
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        let ss = tps
            .next()
            .and_then(|s| core::str::from_utf8(s).ok())
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        let nsec = frac.map(parse_frac_ns).unwrap_or(0);
        (hh, mm, ss, nsec)
    } else {
        (0, 0, 0, 0)
    };
    let days = days_from_civil(y, m, d);
    let epoch = days * DAY_SECS + hh * 3600 + mm * 60 + ss - tz_offset_sec;
    Some((epoch, nsec))
}

fn parse_frac_ns(frac: &[u8]) -> i64 {
    let mut ns = 0i64;
    let mut mult = 100_000_000i64;
    for &b in frac {
        if !b.is_ascii_digit() || mult == 0 {
            break;
        }
        ns += i64::from(b - b'0') * mult;
        mult /= 10;
    }
    ns
}

fn validate_printf_fmt(sys: &mut Sys, fmt: &[u8], opts: &FindOpts, prog: &[u8]) -> Result<(), Vec<u8>> {
    let mut i = 0usize;
    let mut warned_esc = false;
    while i < fmt.len() {
        if fmt[i] == b'\\' {
            if i + 1 >= fmt.len() {
                if opts.warn && !warned_esc {
                    emit_stderr(sys, &find_err(prog, "warning: `\\' at end of format string"));
                }
                break;
            }
            let c = fmt[i + 1];
            match c {
                b'a' | b'b' | b'c' | b'f' | b'n' | b'r' | b't' | b'v' | b'\\' => {
                    i += 2;
                }
                b'0'..=b'7' => {
                    let mut j = i + 1;
                    let mut cnt = 0;
                    while j < fmt.len() && cnt < 3 && matches!(fmt[j], b'0'..=b'7') {
                        j += 1;
                        cnt += 1;
                    }
                    i = j;
                }
                _ => {
                    if opts.warn && !warned_esc {
                        let msg = format!(
                            "{}: warning: unrecognized escape `\\{}'\n",
                            String::from_utf8_lossy(prog),
                            c as char
                        );
                        emit_stderr(sys, msg.as_bytes());
                        warned_esc = true;
                    }
                    i += 2;
                }
            }
            continue;
        }
        if fmt[i] == b'%' {
            let start = i;
            i += 1;
            if i >= fmt.len() {
                return Err(find_err(prog, "error: % at end of format string"));
            }
            if fmt[i] == b'%' {
                i += 1;
                continue;
            }
            while i < fmt.len() && matches!(fmt[i], b'-' | b'+' | b' ' | b'0' | b'#') {
                i += 1;
            }
            while i < fmt.len() && fmt[i].is_ascii_digit() {
                i += 1;
            }
            if i < fmt.len() && fmt[i] == b'.' {
                i += 1;
                while i < fmt.len() && fmt[i].is_ascii_digit() {
                    i += 1;
                }
            }
            if i >= fmt.len() {
                return Err(find_err(
                    prog,
                    &format!(
                        "error: `{}' is not a valid format specification",
                        String::from_utf8_lossy(&fmt[start..])
                    ),
                ));
            }
            let spec = fmt[i];
            i += 1;
            match spec {
                b'a' | b'b' | b'c' | b'd' | b'D' | b'f' | b'g' | b'G' | b'h' | b'H' | b'i' | b'k' | b'l'
                | b'm' | b'M' | b'n' | b'p' | b'P' | b's' | b't' | b'u' | b'U' | b'y' | b'Y' => {}
                b'A' | b'C' | b'T' | b'B' => {
                    if i >= fmt.len() {
                        return Err(find_err(prog, "error: incomplete format directive"));
                    }
                    i += 1;
                }
                _ => {
                    return Err(find_err(
                        prog,
                        &format!("error: unrecognized format directive `%{}'", spec as char),
                    ));
                }
            }
            continue;
        }
        i += 1;
    }
    Ok(())
}

fn parse_find_expr(
    sys: &mut Sys,
    toks: &[&[u8]],
    pos: &mut usize,
    ctx: &mut FindCtx,
) -> Result<FindExpr, Vec<u8>> {
    let expr = parse_comma(sys, toks, pos, ctx)?;
    if *pos < toks.len() {
        if toks[*pos] == b")" {
            if !ctx.saw_expr {
                return Err(find_err(
                    &ctx.prog,
                    "invalid expression: expected expression before closing parentheses ')'.",
                ));
            }
            return Err(find_err(&ctx.prog, "invalid expression; you have too many ')'"));
        }
        return Err(find_err(
            &ctx.prog,
            &format!(
                "paths must precede expression: `{}'",
                String::from_utf8_lossy(toks[*pos])
            ),
        ));
    }
    Ok(expr)
}

fn parse_comma(
    sys: &mut Sys,
    toks: &[&[u8]],
    pos: &mut usize,
    ctx: &mut FindCtx,
) -> Result<FindExpr, Vec<u8>> {
    let mut left = parse_or(sys, toks, pos, ctx)?;
    while *pos < toks.len() && toks[*pos] == b"," {
        *pos += 1;
        if *pos >= toks.len() || toks[*pos] == b")" {
            return Err(find_err(&ctx.prog, "expected an expression after `,'"));
        }
        let right = parse_or(sys, toks, pos, ctx)?;
        left = FindExpr::Comma(Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_or(sys: &mut Sys, toks: &[&[u8]], pos: &mut usize, ctx: &mut FindCtx) -> Result<FindExpr, Vec<u8>> {
    let mut left = parse_and(sys, toks, pos, ctx)?;
    while *pos < toks.len() && (toks[*pos] == b"-o" || toks[*pos] == b"-or") {
        let op = toks[*pos];
        *pos += 1;
        if *pos >= toks.len() || toks[*pos] == b")" || toks[*pos] == b"," {
            return Err(find_err(
                &ctx.prog,
                &format!("expected an expression after `{}'", String::from_utf8_lossy(op)),
            ));
        }
        let right = parse_and(sys, toks, pos, ctx)?;
        left = FindExpr::Or(Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_and(sys: &mut Sys, toks: &[&[u8]], pos: &mut usize, ctx: &mut FindCtx) -> Result<FindExpr, Vec<u8>> {
    let mut left = parse_unary(sys, toks, pos, ctx)?;
    while *pos < toks.len() {
        let t = toks[*pos];
        if t == b"-o" || t == b"-or" || t == b"," || t == b")" {
            break;
        }
        if t == b"-a" || t == b"-and" {
            *pos += 1;
            if *pos >= toks.len()
                || toks[*pos] == b")"
                || toks[*pos] == b","
                || toks[*pos] == b"-o"
                || toks[*pos] == b"-or"
            {
                return Err(find_err(
                    &ctx.prog,
                    &format!("expected an expression after `{}'", String::from_utf8_lossy(t)),
                ));
            }
        }
        let right = parse_unary(sys, toks, pos, ctx)?;
        left = FindExpr::And(Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn need_arg<'a>(toks: &[&'a [u8]], pos: &mut usize, opt: &[u8], prog: &[u8]) -> Result<&'a [u8], Vec<u8>> {
    let Some(&arg) = toks.get(*pos) else {
        return Err(find_err(
            prog,
            &format!("missing argument to `{}'", String::from_utf8_lossy(opt)),
        ));
    };
    *pos += 1;
    Ok(arg)
}

fn stat_for_pred(sys: &Sys, path: &[u8], follow_mode: FollowMode) -> Result<FileStat, i32> {
    let follow = follow_mode != FollowMode::Never;
    match sys.stat(path, follow) {
        Ok(st) => Ok(st),
        Err(_) if follow => sys.stat(path, false),
        Err(e) => Err(e),
    }
}

fn parse_unary(
    sys: &mut Sys,
    toks: &[&[u8]],
    pos: &mut usize,
    ctx: &mut FindCtx,
) -> Result<FindExpr, Vec<u8>> {
    if *pos >= toks.len() {
        return Ok(FindExpr::True);
    }
    if toks[*pos] == b"!" || toks[*pos] == b"-not" {
        let op = toks[*pos];
        *pos += 1;
        ctx.saw_expr = true;
        if *pos >= toks.len() || toks[*pos] == b")" {
            return Err(find_err(
                &ctx.prog,
                &format!("expected an expression after `{}'", String::from_utf8_lossy(op)),
            ));
        }
        return Ok(FindExpr::Not(Box::new(parse_unary(sys, toks, pos, ctx)?)));
    }
    if toks[*pos] == b"(" {
        *pos += 1;
        ctx.saw_expr = true;
        if *pos >= toks.len() || toks[*pos] == b")" {
            return Err(find_err(
                &ctx.prog,
                "invalid expression; empty parentheses are not allowed.",
            ));
        }
        let inner = parse_comma(sys, toks, pos, ctx)?;
        if *pos < toks.len() && toks[*pos] == b")" {
            *pos += 1;
            return Ok(inner);
        }
        return Err(find_err(&ctx.prog, "invalid expression; expected `)'"));
    }
    if toks[*pos] == b")" {
        if !ctx.saw_expr {
            return Err(find_err(
                &ctx.prog,
                "invalid expression: expected expression before closing parentheses ')'.",
            ));
        }
        return Err(find_err(&ctx.prog, "invalid expression; you have too many ')'"));
    }

    let t = toks[*pos];
    *pos += 1;
    let is_positional_opt = matches!(
        t,
        b"-follow"
            | b"-daystart"
            | b"-warn"
            | b"-nowarn"
            | b"-xdev"
            | b"-mount"
            | b"-noleaf"
            | b"-ignore_readdir_race"
            | b"-noignore_readdir_race"
            | b"-regextype"
            | b"-files0-from"
            | b"-mindepth"
            | b"-maxdepth"
            | b"-depth"
            | b"-d"
    );
    if !is_positional_opt {
        ctx.saw_expr = true;
    }
    let prog = ctx.prog.clone();
    match t {
        b"-true" => Ok(FindExpr::True),
        b"-false" => Ok(FindExpr::False),
        b"-follow" => {
            ctx.opts.follow_mode = FollowMode::Always;
            Ok(FindExpr::True)
        }
        b"-daystart" => {
            ctx.opts.daystart = true;
            let day_rem = ctx.now_sec.rem_euclid(DAY_SECS);
            ctx.cur_day_start_sec = ctx.now_sec - day_rem;
            ctx.cur_day_start_nsec = 0;
            Ok(FindExpr::True)
        }
        b"-warn" => {
            ctx.opts.warn = true;
            Ok(FindExpr::True)
        }
        b"-nowarn" => {
            ctx.opts.warn = false;
            Ok(FindExpr::True)
        }
        b"-xdev" | b"-mount" => {
            ctx.opts.xdev = true;
            Ok(FindExpr::True)
        }
        b"-noleaf" => Ok(FindExpr::True),
        b"-ignore_readdir_race" => {
            ctx.opts.ignore_readdir_race = true;
            Ok(FindExpr::True)
        }
        b"-noignore_readdir_race" => {
            ctx.opts.ignore_readdir_race = false;
            Ok(FindExpr::True)
        }
        b"-regextype" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let Some(syn) = parse_regextype(arg) else {
                return Err(find_err(
                    &prog,
                    &format!(
                        "Unknown regular expression type {}; valid types are findutils-default, awk, egrep, ed, emacs, gnu-awk, grep, posix-awk, posix-basic, posix-egrep, posix-extended, posix-minimal-basic, sed.",
                        String::from_utf8_lossy(arg)
                    ),
                ));
            };
            ctx.opts.regex_syntax = syn;
            Ok(FindExpr::True)
        }
        b"-files0-from" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            ctx.opts.files0_from = Some(arg.to_vec());
            Ok(FindExpr::True)
        }
        b"-mindepth" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let Some(n) = parse_u64_digits(arg).map(|v| v as usize) else {
                return Err(find_err(
                    &prog,
                    &format!(
                        "Expected a positive decimal integer argument to -mindepth, but got {}",
                        String::from_utf8_lossy(arg)
                    ),
                ));
            };
            ctx.opts.mindepth = Some(n);
            Ok(FindExpr::True)
        }
        b"-maxdepth" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let Some(n) = parse_u64_digits(arg).map(|v| v as usize) else {
                return Err(find_err(
                    &prog,
                    &format!(
                        "Expected a positive decimal integer argument to -maxdepth, but got {}",
                        String::from_utf8_lossy(arg)
                    ),
                ));
            };
            ctx.opts.maxdepth = Some(n);
            Ok(FindExpr::True)
        }
        b"-depth" | b"-d" => {
            ctx.opts.depth_first = true;
            Ok(FindExpr::True)
        }
        b"-delete" => {
            ctx.opts.delete = true;
            ctx.opts.depth_first = true;
            Ok(FindExpr::Delete)
        }
        b"-prune" => Ok(FindExpr::Prune),
        b"-quit" => Ok(FindExpr::Quit),
        b"-name" | b"-iname" => {
            let pat = need_arg(toks, pos, t, &prog)?;
            if ctx.opts.warn && pat.contains(&b'/') && pat != b"/" {
                let msg = format!(
                    "{}: warning: `{}' matches against basenames only, but the given pattern contains a slash ('/'), so it will never evaluate to true\n",
                    String::from_utf8_lossy(&prog),
                    String::from_utf8_lossy(t)
                );
                emit_stderr(sys, msg.as_bytes());
            }
            Ok(FindExpr::Name {
                pat: pat.to_vec(),
                icase: t == b"-iname",
            })
        }
        b"-path" | b"-wholename" | b"-ipath" | b"-iwholename" => {
            let pat = need_arg(toks, pos, t, &prog)?;
            Ok(FindExpr::PathPat {
                pat: pat.to_vec(),
                icase: t == b"-ipath" || t == b"-iwholename",
            })
        }
        b"-lname" | b"-ilname" => {
            let pat = need_arg(toks, pos, t, &prog)?;
            Ok(FindExpr::LName {
                pat: pat.to_vec(),
                icase: t == b"-ilname",
            })
        }
        b"-regex" | b"-iregex" => {
            let pat = need_arg(toks, pos, t, &prog)?;
            let icase = t == b"-iregex";
            match compile_regex_icase(pat, ctx.opts.regex_syntax, icase) {
                Ok(re) => Ok(FindExpr::Regex(re)),
                Err(e) => Err(find_err(&prog, &String::from_utf8_lossy(e))),
            }
        }
        b"-type" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            Ok(FindExpr::Type(parse_type_mask(t, arg, &prog)?))
        }
        b"-xtype" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            Ok(FindExpr::XType(parse_type_mask(t, arg, &prog)?))
        }
        b"-empty" => Ok(FindExpr::Empty),
        b"-readable" => Ok(FindExpr::Access(4)),
        b"-writable" => Ok(FindExpr::Access(2)),
        b"-executable" => Ok(FindExpr::Access(1)),
        b"-size" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let (cmp, val, unit) = parse_size_pred(arg, &prog)?;
            Ok(FindExpr::Size { cmp, val, unit })
        }
        b"-perm" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let (kind, file_bits, dir_bits) = parse_perm_pred(arg, &prog)?;
            Ok(FindExpr::Perm {
                kind,
                file_bits,
                dir_bits,
            })
        }
        b"-inum" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let (cmp, val) = parse_num_pred(t, arg, &prog)?;
            Ok(FindExpr::Num {
                field: NumField::Inum,
                cmp,
                val,
            })
        }
        b"-links" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let (cmp, val) = parse_num_pred(t, arg, &prog)?;
            Ok(FindExpr::Num {
                field: NumField::Links,
                cmp,
                val,
            })
        }
        b"-uid" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let (cmp, val) = parse_num_pred(t, arg, &prog)?;
            Ok(FindExpr::Num {
                field: NumField::Uid,
                cmp,
                val,
            })
        }
        b"-gid" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let (cmp, val) = parse_num_pred(t, arg, &prog)?;
            Ok(FindExpr::Num {
                field: NumField::Gid,
                cmp,
                val,
            })
        }
        b"-user" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let uid = if let Some(rec) = lookup_passwd_by_name(&ctx.passwd, arg) {
                u64::from(rec.uid)
            } else if let Some(n) = parse_u64_digits(arg).filter(|&v| v <= u64::from(u32::MAX)) {
                n
            } else {
                return Err(find_err(
                    &prog,
                    &format!(
                        "invalid user name or UID argument to -user: '{}'",
                        String::from_utf8_lossy(arg)
                    ),
                ));
            };
            Ok(FindExpr::Num {
                field: NumField::Uid,
                cmp: CmpKind::Eq,
                val: uid,
            })
        }
        b"-group" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let gid = if let Some(g) = lookup_group_by_name(&ctx.group_db, arg) {
                u64::from(g)
            } else if let Some(n) = parse_u64_digits(arg).filter(|&v| v <= u64::from(u32::MAX)) {
                n
            } else {
                return Err(find_err(
                    &prog,
                    &format!(
                        "invalid group name or GID argument to -group: '{}'",
                        String::from_utf8_lossy(arg)
                    ),
                ));
            };
            Ok(FindExpr::Num {
                field: NumField::Gid,
                cmp: CmpKind::Eq,
                val: gid,
            })
        }
        b"-nouser" => Ok(FindExpr::NoUser),
        b"-nogroup" => Ok(FindExpr::NoGroup),
        b"-samefile" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let Ok(st) = stat_for_pred(sys, arg, ctx.opts.follow_mode) else {
                return Err(find_err(
                    &prog,
                    &format!("`{}': No such file or directory", String::from_utf8_lossy(arg)),
                ));
            };
            Ok(FindExpr::SameFile {
                dev: st.st_dev,
                ino: st.st_ino,
            })
        }
        b"-amin" | b"-cmin" | b"-mmin" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let field = match t {
                b"-amin" => TimeField::Atime,
                b"-cmin" => TimeField::Ctime,
                _ => TimeField::Mtime,
            };
            let (cmp, ref_sec, ref_nsec) =
                parse_relative_ts(t, arg, ctx.now_sec - 60, ctx.now_nsec, 60.0, false, &prog)?;
            Ok(FindExpr::TimeCmp {
                field: Some(field),
                cmp,
                ref_sec,
                ref_nsec,
                window: 60,
            })
        }
        b"-atime" | b"-ctime" | b"-mtime" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let field = match t {
                b"-atime" => TimeField::Atime,
                b"-ctime" => TimeField::Ctime,
                _ => TimeField::Mtime,
            };
            let (cmp, ref_sec, ref_nsec) = parse_relative_ts(
                t,
                arg,
                ctx.cur_day_start_sec,
                ctx.cur_day_start_nsec,
                DAY_SECS as f64,
                !ctx.opts.daystart,
                &prog,
            )?;
            Ok(FindExpr::TimeCmp {
                field: Some(field),
                cmp,
                ref_sec,
                ref_nsec,
                window: DAY_SECS,
            })
        }
        b"-used" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let (cmp, ref_sec, ref_nsec) = parse_relative_ts(t, arg, 0, 0, DAY_SECS as f64, false, &prog)?;
            Ok(FindExpr::TimeCmp {
                field: None,
                cmp,
                ref_sec,
                ref_nsec,
                window: DAY_SECS,
            })
        }
        b"-newer" | b"-anewer" | b"-cnewer" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let Ok(st) = stat_for_pred(sys, arg, ctx.opts.follow_mode) else {
                return Err(find_err(
                    &prog,
                    &format!("`{}': No such file or directory", String::from_utf8_lossy(arg)),
                ));
            };
            let (field, ref_sec, ref_nsec) = match t {
                b"-anewer" => (TimeField::Atime, st.st_atime, st.st_atime_nsec),
                b"-cnewer" => (TimeField::Ctime, st.st_ctime, st.st_ctime_nsec),
                _ => (TimeField::Mtime, st.st_mtime, st.st_mtime_nsec),
            };
            Ok(FindExpr::Newer {
                field,
                ref_sec,
                ref_nsec,
            })
        }
        _ if t.starts_with(b"-newer") && t.len() == 8 => {
            let x = match t[6] {
                b'a' => TimeField::Atime,
                b'c' => TimeField::Ctime,
                b'm' => TimeField::Mtime,
                b'B' => TimeField::Btime,
                _ => {
                    return Err(find_err(
                        &prog,
                        &format!("unknown predicate `{}'", String::from_utf8_lossy(t)),
                    ));
                }
            };
            let y = t[7];
            let arg = need_arg(toks, pos, t, &prog)?;
            let (ref_sec, ref_nsec) = if y == b't' {
                let Some(ts) = parse_iso_timestamp(arg) else {
                    return Err(find_err(
                        &prog,
                        &format!(
                            "I cannot figure out how to interpret `{}' as a date or time",
                            String::from_utf8_lossy(arg)
                        ),
                    ));
                };
                ts
            } else {
                let Ok(st) = stat_for_pred(sys, arg, ctx.opts.follow_mode) else {
                    return Err(find_err(
                        &prog,
                        &format!("`{}': No such file or directory", String::from_utf8_lossy(arg)),
                    ));
                };
                match y {
                    b'a' => (st.st_atime, st.st_atime_nsec),
                    b'c' => (st.st_ctime, st.st_ctime_nsec),
                    b'm' => (st.st_mtime, st.st_mtime_nsec),
                    b'B' => sys
                        .birth(arg, ctx.opts.follow_mode != FollowMode::Never)
                        .ok_or_else(|| find_err(&prog, "birth time unavailable"))?,
                    _ => {
                        return Err(find_err(
                            &prog,
                            &format!("unknown predicate `{}'", String::from_utf8_lossy(t)),
                        ));
                    }
                }
            };
            Ok(FindExpr::Newer {
                field: x,
                ref_sec,
                ref_nsec,
            })
        }
        b"-print" => Ok(FindExpr::Print {
            nul: false,
            file: OutTarget::Stdout,
        }),
        b"-print0" => Ok(FindExpr::Print {
            nul: true,
            file: OutTarget::Stdout,
        }),
        b"-fprint" => {
            let f = need_arg(toks, pos, t, &prog)?;
            let id = ctx.open_out_file(sys, f)?;
            Ok(FindExpr::Print { nul: false, file: id })
        }
        b"-fprint0" => {
            let f = need_arg(toks, pos, t, &prog)?;
            let id = ctx.open_out_file(sys, f)?;
            Ok(FindExpr::Print { nul: true, file: id })
        }
        b"-printf" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            validate_printf_fmt(sys, arg, &ctx.opts, &prog)?;
            Ok(FindExpr::Printf {
                fmt: arg.to_vec(),
                file: OutTarget::Stdout,
            })
        }
        b"-fprintf" => {
            let f = need_arg(toks, pos, t, &prog)?;
            let arg = need_arg(toks, pos, t, &prog)?;
            validate_printf_fmt(sys, arg, &ctx.opts, &prog)?;
            let id = ctx.open_out_file(sys, f)?;
            Ok(FindExpr::Printf {
                fmt: arg.to_vec(),
                file: id,
            })
        }
        b"-ls" => Ok(FindExpr::Ls {
            file: OutTarget::Stdout,
        }),
        b"-fls" => {
            let f = need_arg(toks, pos, t, &prog)?;
            let id = ctx.open_out_file(sys, f)?;
            Ok(FindExpr::Ls { file: id })
        }
        b"-exec" | b"-execdir" | b"-ok" | b"-okdir" => {
            ctx.opts.execute = true;
            let dir = t == b"-execdir" || t == b"-okdir";
            let confirm = t == b"-ok" || t == b"-okdir";
            if dir {
                if let Some(path_val) = sys.env_var(b"PATH") {
                    let has_relative = path_val.is_empty()
                        || path_val
                            .split(|&b| b == b':')
                            .any(|comp| comp.is_empty() || !comp.starts_with(b"/"));
                    if has_relative {
                        return Err(find_err(
                            &prog,
                            "The relative path or empty entry is included in the PATH environment variable, which is insecure in combination with the -execdir action of find. Please remove that entry from $PATH",
                        ));
                    }
                }
            }
            if confirm {
                ctx.opts.has_ok_action = true;
            }
            let mut argv: Vec<Vec<u8>> = Vec::new();
            let mut plus = false;
            while *pos < toks.len() {
                let tok = toks[*pos];
                if tok == b";" {
                    *pos += 1;
                    break;
                }
                if tok == b"+" && !confirm && argv.last().is_some_and(|a| a.as_slice() == b"{}") {
                    // Ensure no other argument contains `{}`.
                    let prior_has_braces = argv[..argv.len() - 1]
                        .iter()
                        .any(|a| a.windows(2).any(|w| w == b"{}"));
                    if prior_has_braces {
                        return Err(find_err(
                            &prog,
                            "Only one instance of {} is supported with -exec ... +",
                        ));
                    }
                    argv.pop();
                    *pos += 1;
                    plus = true;
                    break;
                }
                argv.push(tok.to_vec());
                *pos += 1;
                if *pos == toks.len() {
                    return Err(find_err(
                        &prog,
                        &format!("missing argument to `{}'", String::from_utf8_lossy(t)),
                    ));
                }
            }
            if argv.is_empty() {
                return Err(find_err(
                    &prog,
                    &format!("missing argument to `{}'", String::from_utf8_lossy(t)),
                ));
            }
            if plus {
                // Verify no embedded `{}` remained in command args.
                if argv.iter().any(|a| a.windows(2).any(|w| w == b"{}")) {
                    return Err(find_err(
                        &prog,
                        "Only one instance of {} is supported with -exec ... +",
                    ));
                }
            }
            let batch_id = if plus {
                let id = ctx.exec_batches.len();
                ctx.exec_batches.push(ExecBatch {
                    argv_tmpl: argv.clone(),
                    pending_cwd: None,
                    pending_paths: Vec::new(),
                    pending_bytes: 0,
                });
                Some(id)
            } else {
                None
            };
            Ok(FindExpr::Exec {
                argv,
                dir,
                plus,
                confirm,
                batch_id,
            })
        }
        _ => Err(find_err(
            &prog,
            &format!("unknown predicate `{}'", String::from_utf8_lossy(t)),
        )),
    }
}

fn find_relative_p<'a>(path: &'a [u8], root: &[u8]) -> &'a [u8] {
    if path == root {
        return b"";
    }
    if path.starts_with(root) {
        let mut rest = &path[root.len()..];
        while rest.starts_with(b"/") {
            rest = &rest[1..];
        }
        return rest;
    }
    path
}

fn find_dirname_h(path: &[u8]) -> Vec<u8> {
    if path.is_empty() {
        return b".".to_vec();
    }
    let mut end = path.len();
    // Matches GNU find print.c: remove trailing slashes only when there is a non-slash before index 0?
    // Wait: `if (pname < s && *(s+1) == '/') *(s+1) = '\0';`
    let mut s = end;
    while s > 0 && path[s - 1] == b'/' {
        s -= 1;
    }
    if s > 1 && s < end {
        end = s;
    }
    let sub = &path[..end];
    if let Some(sl) = sub.iter().rposition(|&b| b == b'/') {
        sub[..sl].to_vec()
    } else {
        b".".to_vec()
    }
}

fn find_basename_f(path: &[u8]) -> Vec<u8> {
    if path.is_empty() {
        return Vec::new();
    }
    if path.iter().all(|&b| b == b'/') {
        return b"/".to_vec();
    }
    let mut end = path.len();
    while end > 0 && path[end - 1] == b'/' {
        end -= 1;
    }
    let had_trailing = end < path.len();
    let trimmed = &path[..end];
    let base = trimmed.rsplit(|&b| b == b'/').next().unwrap_or(trimmed);
    let mut out = base.to_vec();
    if had_trailing {
        out.push(b'/');
    }
    out
}

fn format_mode_string(mode: u32) -> [u8; 10] {
    let mut m = [b'-'; 10];
    m[0] = match mode & 0o170000 {
        0o040000 => b'd',
        0o120000 => b'l',
        0o020000 => b'c',
        0o060000 => b'b',
        0o010000 => b'p',
        0o140000 => b's',
        _ => b'-',
    };
    let bits = [
        (0o400, b'r'),
        (0o200, b'w'),
        (0o100, b'x'),
        (0o040, b'r'),
        (0o020, b'w'),
        (0o010, b'x'),
        (0o004, b'r'),
        (0o002, b'w'),
        (0o001, b'x'),
    ];
    for (idx, &(mask, ch)) in bits.iter().enumerate() {
        if (mode & mask) != 0 {
            m[idx + 1] = ch;
        }
    }
    if (mode & 0o4000) != 0 {
        m[3] = if (mode & 0o100) != 0 { b's' } else { b'S' };
    }
    if (mode & 0o2000) != 0 {
        m[6] = if (mode & 0o010) != 0 { b's' } else { b'S' };
    }
    if (mode & 0o1000) != 0 {
        m[9] = if (mode & 0o001) != 0 { b't' } else { b'T' };
    }
    m
}

fn format_field(
    val: &[u8],
    left: bool,
    zero_pad: bool,
    width: Option<usize>,
    prec: Option<usize>,
    is_num: bool,
) -> Vec<u8> {
    let mut s = val;
    if !is_num {
        if let Some(p) = prec {
            if s.len() > p {
                s = &s[..p];
            }
        }
    }
    let w = width.unwrap_or(0);
    if s.len() >= w {
        return s.to_vec();
    }
    let pad = w - s.len();
    let pad_ch = if !left && zero_pad && is_num { b'0' } else { b' ' };
    let mut out = Vec::with_capacity(w);
    if left {
        out.extend_from_slice(s);
        out.resize(w, b' ');
    } else if pad_ch == b'0' && (s.starts_with(b"-") || s.starts_with(b"+")) {
        out.push(s[0]);
        for _ in 0..pad {
            out.push(b'0');
        }
        out.extend_from_slice(&s[1..]);
    } else {
        for _ in 0..pad {
            out.push(pad_ch);
        }
        out.extend_from_slice(s);
    }
    out
}

fn format_find_time_char(sec: i64, nsec: i64, ch: u8) -> Vec<u8> {
    let (y, m, d, hh, mm, ss) = unix_to_ymd_hms_utc(sec);
    let days_since_epoch = sec.div_euclid(DAY_SECS);
    // 1970-01-01 was Thursday (wday=4).
    let wday = (days_since_epoch + 4).rem_euclid(7);
    let jan1_days = days_from_civil(y, 1, 1);
    let yday = days_since_epoch - jan1_days; // 0..365
    let ns_clamped = nsec.clamp(0, 999_999_999);
    let wday_abbr = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    let mon_idx = (m as usize).saturating_sub(1).min(11);
    match ch {
        b'@' => format!("{sec}.{ns_clamped:09}0").into_bytes(),
        b'+' => format!("{y:04}-{m:02}-{d:02}+{hh:02}:{mm:02}:{ss:02}.{ns_clamped:09}0").into_bytes(),
        b'H' => format!("{hh:02}").into_bytes(),
        b'I' => {
            let h12 = if hh % 12 == 0 { 12 } else { hh % 12 };
            format!("{h12:02}").into_bytes()
        }
        b'k' => format!("{hh:2}").into_bytes(),
        b'l' => {
            let h12 = if hh % 12 == 0 { 12 } else { hh % 12 };
            format!("{h12:2}").into_bytes()
        }
        b'M' => format!("{mm:02}").into_bytes(),
        b'S' => format!("{ss:02}.{ns_clamped:09}0").into_bytes(),
        b'T' => format!("{hh:02}:{mm:02}:{ss:02}.{ns_clamped:09}0").into_bytes(),
        b'X' => format!("{hh:02}:{mm:02}:{ss:02}").into_bytes(),
        b'p' => {
            if hh < 12 {
                b"AM".to_vec()
            } else {
                b"PM".to_vec()
            }
        }
        b'P' => {
            if hh < 12 {
                b"am".to_vec()
            } else {
                b"pm".to_vec()
            }
        }
        b'r' => {
            let h12 = if hh % 12 == 0 { 12 } else { hh % 12 };
            let ampm = if hh < 12 { "AM" } else { "PM" };
            format!("{h12:02}:{mm:02}:{ss:02} {ampm}").into_bytes()
        }
        b'R' => format!("{hh:02}:{mm:02}").into_bytes(),
        b'd' => format!("{d:02}").into_bytes(),
        b'e' => format!("{d:2}").into_bytes(),
        b'D' | b'x' => format!("{m:02}/{d:02}/{:02}", y.rem_euclid(100)).into_bytes(),
        b'F' => format!("{y:04}-{m:02}-{d:02}").into_bytes(),
        b'j' => format!("{:03}", yday + 1).into_bytes(),
        b'm' => format!("{m:02}").into_bytes(),
        b'y' => format!("{:02}", y.rem_euclid(100)).into_bytes(),
        b'Y' => format!("{y:04}").into_bytes(),
        b'a' | b'A' => wday_abbr[wday as usize].as_bytes().to_vec(),
        b'b' | b'h' | b'B' => MONTH_ABBR[mon_idx].to_vec(),
        b'w' => format!("{wday}").into_bytes(),
        b'u' => {
            let u = if wday == 0 { 7 } else { wday };
            format!("{u}").into_bytes()
        }
        b'U' => {
            let week = (yday + 7 - wday) / 7;
            format!("{week:02}").into_bytes()
        }
        b'W' => {
            let mon_wday = (wday + 6) % 7;
            let week = (yday + 7 - mon_wday) / 7;
            format!("{week:02}").into_bytes()
        }
        b's' => format!("{sec}").into_bytes(),
        b'Z' => b"UTC".to_vec(),
        b'c' => format!(
            "{} {} {:2} {hh:02}:{mm:02}:{ss:02}.{ns_clamped:09}0 {y:04}",
            wday_abbr[wday as usize],
            String::from_utf8_lossy(MONTH_ABBR[mon_idx]),
            d
        )
        .into_bytes(),
        other => alloc::vec![b'%', other],
    }
}

fn resolve_type_y(sys: &Sys, path: &[u8], follow_effective: bool) -> u8 {
    if !follow_effective {
        if let Ok(st) = sys.stat(path, false) {
            return mode_to_type_char(st.st_mode);
        }
        return b'?';
    }
    match sys.stat(path, true) {
        Ok(st) => mode_to_type_char(st.st_mode),
        Err(40) => b'L', // ELOOP
        Err(2) | Err(20) => {
            // Broken symlink?
            if let Ok(FileKind::Symlink) = sys.lstat_kind(path) {
                b'N'
            } else {
                b'?'
            }
        }
        Err(_) => b'?',
    }
}

#[allow(clippy::too_many_arguments)]
fn format_printf(
    sys: &Sys,
    ctx: &FindCtx,
    fmt: &[u8],
    path: &[u8],
    root: &[u8],
    depth: usize,
    st: &FileStat,
) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut stop_c = false;
    while i < fmt.len() {
        if fmt[i] == b'\\' && i + 1 < fmt.len() {
            match fmt[i + 1] {
                b'a' => out.push(0x07),
                b'b' => out.push(0x08),
                b'c' => {
                    stop_c = true;
                    break;
                }
                b'f' => out.push(0x0c),
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'v' => out.push(0x0b),
                b'\\' => out.push(b'\\'),
                b'0'..=b'7' => {
                    let mut val = 0u8;
                    let mut j = i + 1;
                    let mut cnt = 0;
                    while j < fmt.len() && cnt < 3 && matches!(fmt[j], b'0'..=b'7') {
                        val = val.wrapping_mul(8).wrapping_add(fmt[j] - b'0');
                        j += 1;
                        cnt += 1;
                    }
                    out.push(val);
                    i = j;
                    continue;
                }
                c => {
                    out.push(b'\\');
                    out.push(c);
                }
            }
            i += 2;
            continue;
        }
        if fmt[i] == b'%' && i + 1 < fmt.len() {
            i += 1;
            if fmt[i] == b'%' {
                out.push(b'%');
                i += 1;
                continue;
            }
            let mut left = false;
            let mut plus_sign = false;
            let mut zero_pad = false;
            while i < fmt.len() {
                match fmt[i] {
                    b'-' => left = true,
                    b'+' => plus_sign = true,
                    b'0' => zero_pad = true,
                    b' ' | b'#' => {}
                    _ => break,
                }
                i += 1;
            }
            let mut width: Option<usize> = None;
            if i < fmt.len() && fmt[i].is_ascii_digit() {
                let mut w = 0usize;
                while i < fmt.len() && fmt[i].is_ascii_digit() {
                    w = w.saturating_mul(10).saturating_add(usize::from(fmt[i] - b'0'));
                    i += 1;
                }
                width = Some(w);
            }
            let mut prec: Option<usize> = None;
            if i < fmt.len() && fmt[i] == b'.' {
                i += 1;
                let mut p = 0usize;
                while i < fmt.len() && fmt[i].is_ascii_digit() {
                    p = p.saturating_mul(10).saturating_add(usize::from(fmt[i] - b'0'));
                    i += 1;
                }
                prec = Some(p);
            }
            if i >= fmt.len() {
                break;
            }
            let spec = fmt[i];
            i += 1;
            let mut is_num = false;
            let raw: Vec<u8> = match spec {
                b'p' => path.to_vec(),
                b'P' => find_relative_p(path, root).to_vec(),
                b'f' => find_basename_f(path),
                b'h' => find_dirname_h(path),
                b'H' => root.to_vec(),
                b'd' => {
                    is_num = true;
                    if plus_sign {
                        format!("+{depth}").into_bytes()
                    } else {
                        format!("{depth}").into_bytes()
                    }
                }
                b'i' => {
                    is_num = true;
                    format!("{}", st.st_ino).into_bytes()
                }
                b's' => {
                    is_num = true;
                    format!("{}", st.st_size).into_bytes()
                }
                b'b' => {
                    is_num = true;
                    format!("{}", st.st_blocks).into_bytes()
                }
                b'k' => {
                    is_num = true;
                    format!("{}", (st.st_blocks + 1) / 2).into_bytes()
                }
                b'm' => {
                    is_num = true;
                    format!("{:o}", st.st_mode & 0o7777).into_bytes()
                }
                b'M' => format_mode_string(st.st_mode).to_vec(),
                b'n' => {
                    is_num = true;
                    format!("{}", st.st_nlink).into_bytes()
                }
                b'U' => {
                    is_num = true;
                    format!("{}", st.st_uid).into_bytes()
                }
                b'u' => lookup_passwd_by_uid(&ctx.passwd, st.st_uid)
                    .map(|r| r.name.to_vec())
                    .unwrap_or_else(|| format!("{}", st.st_uid).into_bytes()),
                b'G' => {
                    is_num = true;
                    format!("{}", st.st_gid).into_bytes()
                }
                b'g' => lookup_group_by_gid(&ctx.group_db, st.st_gid)
                    .map(|r| r.to_vec())
                    .unwrap_or_else(|| format!("{}", st.st_gid).into_bytes()),
                b'D' => {
                    is_num = true;
                    format!("{}", st.st_dev).into_bytes()
                }
                b'l' => {
                    if (st.st_mode & 0o170000) == 0o120000 {
                        sys.readlink(path).unwrap_or_default()
                    } else {
                        Vec::new()
                    }
                }
                b'y' => alloc::vec![mode_to_type_char(st.st_mode)],
                b'Y' => {
                    let ch = if (st.st_mode & 0o170000) == 0o120000 {
                        resolve_type_y(sys, path, true)
                    } else {
                        mode_to_type_char(st.st_mode)
                    };
                    alloc::vec![ch]
                }
                b'a' => format_find_time_char(st.st_atime, st.st_atime_nsec, b'c'),
                b'c' => format_find_time_char(st.st_ctime, st.st_ctime_nsec, b'c'),
                b't' => format_find_time_char(st.st_mtime, st.st_mtime_nsec, b'c'),
                b'A' | b'C' | b'T' | b'B' => {
                    let sub = if i < fmt.len() {
                        let c = fmt[i];
                        i += 1;
                        c
                    } else {
                        b'c'
                    };
                    let (sec, nsec) = match spec {
                        b'A' => (st.st_atime, st.st_atime_nsec),
                        b'C' => (st.st_ctime, st.st_ctime_nsec),
                        b'B' => match sys.birth(path, st.st_mode & 0o170000 != 0o120000) {
                            Some(ts) => ts,
                            None => continue,
                        },
                        _ => (st.st_mtime, st.st_mtime_nsec),
                    };
                    format_find_time_char(sec, nsec, sub)
                }
                other => alloc::vec![b'%', other],
            };
            out.extend_from_slice(&format_field(&raw, left, zero_pad, width, prec, is_num));
            continue;
        }
        out.push(fmt[i]);
        i += 1;
    }
    (out, stop_c)
}

fn format_ls_line(sys: &Sys, ctx: &FindCtx, path: &[u8], st: &FileStat) -> Vec<u8> {
    let mode_str = format_mode_string(st.st_mode);
    let user = lookup_passwd_by_uid(&ctx.passwd, st.st_uid)
        .map(|r| String::from_utf8_lossy(r.name).into_owned())
        .unwrap_or_else(|| format!("{}", st.st_uid));
    let group = lookup_group_by_gid(&ctx.group_db, st.st_gid)
        .map(|r| String::from_utf8_lossy(r).into_owned())
        .unwrap_or_else(|| format!("{}", st.st_gid));
    let kb = (st.st_blocks + 1) / 2;
    let (y, m, d, hh, mm, _) = unix_to_ymd_hms_utc(st.st_mtime);
    let mon = String::from_utf8_lossy(MONTH_ABBR[(m as usize).saturating_sub(1).min(11)]);
    let _ = y;
    let mut line = format!(
        "{:>9} {:>4} {} {:>3} {:<8} {:<8} {:>8} {} {:2} {:02}:{:02} ",
        st.st_ino,
        kb,
        String::from_utf8_lossy(&mode_str),
        st.st_nlink,
        user,
        group,
        st.st_size,
        mon,
        d,
        hh,
        mm
    )
    .into_bytes();
    line.extend_from_slice(path);
    if (st.st_mode & 0o170000) == 0o120000 {
        if let Ok(tgt) = sys.readlink(path) {
            push_bytes!(line, b" -> ", &tgt);
        }
    }
    line.push(b'\n');
    line
}

fn cmp_u64(val: u64, target: u64, cmp: CmpKind) -> bool {
    match cmp {
        CmpKind::Lt => val < target,
        CmpKind::Eq => val == target,
        CmpKind::Gt => val > target,
    }
}

fn cmp_ts(a_sec: i64, a_nsec: i64, b_sec: i64, b_nsec: i64) -> core::cmp::Ordering {
    a_sec.cmp(&b_sec).then_with(|| a_nsec.cmp(&b_nsec))
}

fn split_execdir_path(path: &[u8]) -> (&[u8], Vec<u8>) {
    if path == b"/" {
        return (b"/", b"/".to_vec());
    }
    let mut end = path.len();
    while end > 1 && path[end - 1] == b'/' {
        end -= 1;
    }
    let trimmed = &path[..end];
    if trimmed == b"/" {
        return (b"/", b"/".to_vec());
    }
    if let Some(sl) = trimmed.iter().rposition(|&b| b == b'/') {
        let dir = if sl == 0 { b"/" } else { &trimmed[..sl] };
        let mut arg = b"./".to_vec();
        arg.extend_from_slice(&trimmed[sl + 1..]);
        (dir, arg)
    } else {
        let mut arg = b"./".to_vec();
        arg.extend_from_slice(trimmed);
        (b".", arg)
    }
}

fn subst_braces(tmpl: &[u8], repl: &[u8]) -> Vec<u8> {
    if tmpl == b"{}" {
        return repl.to_vec();
    }
    let mut out = Vec::with_capacity(tmpl.len());
    let mut i = 0usize;
    while i < tmpl.len() {
        if i + 1 < tmpl.len() && tmpl[i] == b'{' && tmpl[i + 1] == b'}' {
            out.extend_from_slice(repl);
            i += 2;
        } else {
            out.push(tmpl[i]);
            i += 1;
        }
    }
    out
}

fn run_find_child(sys: &mut Sys, argv: &[Vec<u8>], cwd: Option<&[u8]>) -> TimeoutOutcome {
    if let Err(e) = sys.spawn_search(argv, cwd, None) {
        return TimeoutOutcome::ExecFailed(e);
    }
    match sys.wait_any_child(false) {
        Ok(Some((_, o))) => o,
        Err(e) => TimeoutOutcome::WaitFailed(e),
        _ => TimeoutOutcome::WaitFailed(10),
    }
}

fn flush_exec_batch(sys: &mut Sys, ctx: &mut FindCtx, batch_id: usize) {
    let (argv_owned, cwd) = {
        let b = &mut ctx.exec_batches[batch_id];
        if b.pending_paths.is_empty() {
            return;
        }
        let mut argv = b.argv_tmpl.clone();
        argv.extend(b.pending_paths.drain(..));
        b.pending_bytes = 0;
        let cwd = b.pending_cwd.take();
        (argv, cwd)
    };
    ctx.flush_stdout_buf(sys);
    let outcome = run_find_child(sys, &argv_owned, cwd.as_deref());
    match outcome {
        TimeoutOutcome::Exited { code: 0, .. } => {}
        _ => ctx.exit_status = 1,
    }
}

fn flush_all_exec_batches(sys: &mut Sys, ctx: &mut FindCtx) {
    for id in 0..ctx.exec_batches.len() {
        flush_exec_batch(sys, ctx, id);
    }
}

fn dtype_to_mode(d_type: u8) -> Option<u32> {
    match d_type {
        1 => Some(0o010000),
        2 => Some(0o020000),
        6 => Some(0o060000),
        8 => Some(0o100000),
        10 => Some(0o120000),
        12 => Some(0o140000),
        _ => None,
    }
}

fn fnmatch_icase_fast(pat: &[u8], text: &[u8]) -> bool {
    if pat.len() <= 256 && text.len() <= 256 {
        let mut p_buf = [0u8; 256];
        let mut t_buf = [0u8; 256];
        for (d, &s) in p_buf[..pat.len()].iter_mut().zip(pat) {
            *d = s.to_ascii_lowercase();
        }
        for (d, &s) in t_buf[..text.len()].iter_mut().zip(text) {
            *d = s.to_ascii_lowercase();
        }
        fnmatch_noflags(&p_buf[..pat.len()], &t_buf[..text.len()])
    } else {
        let p_low: Vec<u8> = pat.iter().map(|b| b.to_ascii_lowercase()).collect();
        let t_low: Vec<u8> = text.iter().map(|b| b.to_ascii_lowercase()).collect();
        fnmatch_noflags(&p_low, &t_low)
    }
}

fn stat_with_diag(
    sys: &mut Sys,
    ctx: &mut FindCtx,
    path: &[u8],
    depth: usize,
    follow_effective: bool,
) -> Option<FileStat> {
    match sys.stat(path, follow_effective) {
        Ok(s) => Some(s),
        Err(e) => {
            if follow_effective && (e == 2 || e == 20) {
                if let Ok(lst) = sys.stat(path, false) {
                    Some(lst)
                } else {
                    if !(depth > 0 && ctx.opts.ignore_readdir_race && e == 2) {
                        let msg = format!(
                            "{}: `{}': No such file or directory\n",
                            String::from_utf8_lossy(&ctx.prog),
                            String::from_utf8_lossy(path)
                        );
                        ctx.err_msg(sys, msg.as_bytes());
                    }
                    None
                }
            } else if follow_effective && e == 40 {
                let msg = format!(
                    "{}: `{}': Too many levels of symbolic links\n",
                    String::from_utf8_lossy(&ctx.prog),
                    String::from_utf8_lossy(path)
                );
                ctx.err_msg(sys, msg.as_bytes());
                None
            } else {
                if !(depth > 0 && ctx.opts.ignore_readdir_race && e == 2) {
                    let msg = format!(
                        "{}: `{}': No such file or directory\n",
                        String::from_utf8_lossy(&ctx.prog),
                        String::from_utf8_lossy(path)
                    );
                    ctx.err_msg(sys, msg.as_bytes());
                }
                None
            }
        }
    }
}

fn ensure_stat<'a>(
    sys: &mut Sys,
    ctx: &mut FindCtx,
    path: &[u8],
    depth: usize,
    follow_effective: bool,
    st_cache: &'a mut Option<FileStat>,
) -> Option<&'a FileStat> {
    if st_cache.is_none() {
        *st_cache = stat_with_diag(sys, ctx, path, depth, follow_effective);
    }
    st_cache.as_ref()
}

#[allow(clippy::too_many_arguments)]
fn eval_find_expr(
    sys: &mut Sys,
    ctx: &mut FindCtx,
    expr: &FindExpr,
    path: &[u8],
    root: &[u8],
    depth: usize,
    st_cache: &mut Option<FileStat>,
    known_mode: u32,
    follow_effective: bool,
) -> bool {
    if ctx.quit {
        return false;
    }
    match expr {
        FindExpr::True => true,
        FindExpr::False => false,
        FindExpr::Not(e) => {
            !eval_find_expr(sys, ctx, e, path, root, depth, st_cache, known_mode, follow_effective)
        }
        FindExpr::And(a, b) => {
            eval_find_expr(sys, ctx, a, path, root, depth, st_cache, known_mode, follow_effective)
                && !ctx.quit
                && eval_find_expr(sys, ctx, b, path, root, depth, st_cache, known_mode, follow_effective)
        }
        FindExpr::Or(a, b) => {
            eval_find_expr(sys, ctx, a, path, root, depth, st_cache, known_mode, follow_effective)
                || (!ctx.quit
                    && eval_find_expr(sys, ctx, b, path, root, depth, st_cache, known_mode, follow_effective))
        }
        FindExpr::Comma(a, b) => {
            let _ = eval_find_expr(sys, ctx, a, path, root, depth, st_cache, known_mode, follow_effective);
            if ctx.quit {
                return false;
            }
            eval_find_expr(sys, ctx, b, path, root, depth, st_cache, known_mode, follow_effective)
        }
        FindExpr::Prune => {
            if !ctx.opts.depth_first {
                ctx.pruned = true;
            }
            true
        }
        FindExpr::Quit => {
            ctx.quit = true;
            true
        }
        FindExpr::Delete => {
            let Some(st) = ensure_stat(sys, ctx, path, depth, follow_effective, st_cache) else {
                return false;
            };
            if path == b"." || sys.search_remove(path, st).is_ok() {
                true
            } else {
                emit_stderr(
                    sys,
                    &find_err(
                        &ctx.prog,
                        &format!("cannot delete {}", String::from_utf8_lossy(path)),
                    ),
                );
                ctx.exit_status = 1;
                false
            }
        }
        FindExpr::Name { pat, icase } => {
            let base = if !path.is_empty() && path.iter().all(|&b| b == b'/') {
                b"/".as_slice()
            } else {
                let mut end = path.len();
                while end > 0 && path[end - 1] == b'/' {
                    end -= 1;
                }
                let trimmed = &path[..end];
                trimmed.rsplit(|&b| b == b'/').next().unwrap_or(trimmed)
            };
            if *icase {
                fnmatch_icase_fast(pat, base)
            } else {
                fnmatch_noflags(pat, base)
            }
        }
        FindExpr::PathPat { pat, icase } => {
            if *icase {
                fnmatch_icase_fast(pat, path)
            } else {
                fnmatch_noflags(pat, path)
            }
        }
        FindExpr::LName { pat, icase } => {
            let mode = st_cache.as_ref().map_or(known_mode, |s| s.st_mode);
            if (mode & 0o170000) != 0o120000 {
                return false;
            }
            let Ok(tgt) = sys.readlink(path) else {
                return false;
            };
            if *icase {
                fnmatch_icase_fast(pat, &tgt)
            } else {
                fnmatch_noflags(pat, &tgt)
            }
        }
        FindExpr::Regex(re) => {
            matches!(re.match_anchored_expr(path), Some((end, _)) if end == path.len())
        }
        FindExpr::Type(mask) => {
            let mode = st_cache.as_ref().map_or(known_mode, |s| s.st_mode);
            let tc = mode_to_type_char(mode);
            type_char_bit(tc).is_some_and(|b| (mask & b) != 0)
        }
        FindExpr::XType(mask) => {
            let ystat_follow = !follow_effective;
            let x_mode = match sys.stat(path, ystat_follow) {
                Ok(s) => s.st_mode,
                Err(_) if ystat_follow => st_cache.as_ref().map_or(known_mode, |s| s.st_mode),
                Err(_) => return false,
            };
            let tc = mode_to_type_char(x_mode);
            type_char_bit(tc).is_some_and(|b| (mask & b) != 0)
        }
        FindExpr::Empty => {
            let Some(st) = ensure_stat(sys, ctx, path, depth, follow_effective, st_cache) else {
                return false;
            };
            let fmt = st.st_mode & 0o170000;
            if fmt == 0o100000 {
                st.st_size == 0
            } else if fmt == 0o040000 {
                sys.search_entries(path)
                    .map(|e| e.iter().all(|(n, _)| n == b"." || n == b".."))
                    .unwrap_or(false)
            } else {
                false
            }
        }
        FindExpr::Access(mode) => sys.euidaccess(path, *mode as i32).is_ok(),
        FindExpr::Size { cmp, val, unit } => {
            let Some(st) = ensure_stat(sys, ctx, path, depth, follow_effective, st_cache) else {
                return false;
            };
            let sz = st.st_size.max(0) as u64;
            let units = if *unit == 1 {
                sz
            } else {
                sz.saturating_add(*unit - 1) / *unit
            };
            cmp_u64(units, *val, *cmp)
        }
        FindExpr::Perm {
            kind,
            file_bits,
            dir_bits,
        } => {
            let Some(st) = ensure_stat(sys, ctx, path, depth, follow_effective, st_cache) else {
                return false;
            };
            let is_dir = (st.st_mode & 0o170000) == 0o040000;
            let mask = if is_dir { *dir_bits } else { *file_bits };
            let fmode = st.st_mode & 0o7777;
            match kind {
                PermKind::Exact => fmode == mask,
                PermKind::AtLeast => (fmode & mask) == mask,
                PermKind::Any => mask == 0 || (fmode & mask) != 0,
            }
        }
        FindExpr::Num { field, cmp, val } => {
            let Some(st) = ensure_stat(sys, ctx, path, depth, follow_effective, st_cache) else {
                return false;
            };
            let actual = match field {
                NumField::Inum => st.st_ino,
                NumField::Links => st.st_nlink as u64,
                NumField::Uid => u64::from(st.st_uid),
                NumField::Gid => u64::from(st.st_gid),
            };
            cmp_u64(actual, *val, *cmp)
        }
        FindExpr::NoUser => {
            let Some(st) = ensure_stat(sys, ctx, path, depth, follow_effective, st_cache) else {
                return false;
            };
            lookup_passwd_by_uid(&ctx.passwd, st.st_uid).is_none()
        }
        FindExpr::NoGroup => {
            let Some(st) = ensure_stat(sys, ctx, path, depth, follow_effective, st_cache) else {
                return false;
            };
            lookup_group_by_gid(&ctx.group_db, st.st_gid).is_none()
        }
        FindExpr::SameFile { dev, ino } => {
            let Some(st) = ensure_stat(sys, ctx, path, depth, follow_effective, st_cache) else {
                return false;
            };
            st.st_dev == *dev && st.st_ino == *ino
        }
        FindExpr::TimeCmp {
            field,
            cmp,
            ref_sec,
            ref_nsec,
            window,
        } => {
            let (ts_sec, ts_nsec) = match field {
                Some(TimeField::Btime) => match sys.birth(path, follow_effective) {
                    Some(ts) => ts,
                    None => return false,
                },
                other => {
                    let Some(st) = ensure_stat(sys, ctx, path, depth, follow_effective, st_cache)
                    else {
                        return false;
                    };
                    match other {
                        Some(TimeField::Atime) => (st.st_atime, st.st_atime_nsec),
                        Some(TimeField::Ctime) => (st.st_ctime, st.st_ctime_nsec),
                        Some(TimeField::Mtime) => (st.st_mtime, st.st_mtime_nsec),
                        Some(TimeField::Btime) => unreachable!(),
                        None => {
                            if cmp_ts(st.st_atime, st.st_atime_nsec, st.st_ctime, st.st_ctime_nsec)
                                == core::cmp::Ordering::Less
                            {
                                return false;
                            }
                            let mut d_sec = st.st_ctime - st.st_atime;
                            let mut d_nsec = st.st_ctime_nsec - st.st_atime_nsec;
                            if d_nsec < 0 {
                                d_nsec += NSEC_PER_SEC;
                                d_sec -= 1;
                            }
                            (d_sec, d_nsec)
                        }
                    }
                }
            };
            match cmp {
                CmpKind::Gt => cmp_ts(ts_sec, ts_nsec, *ref_sec, *ref_nsec) == core::cmp::Ordering::Greater,
                CmpKind::Lt => cmp_ts(ts_sec, ts_nsec, *ref_sec, *ref_nsec) == core::cmp::Ordering::Less,
                CmpKind::Eq => {
                    let delta = (ts_sec - *ref_sec) as f64 + ((ts_nsec - *ref_nsec) as f64) / 1.0e9;
                    delta > 0.0 && delta <= (*window as f64)
                }
            }
        }
        FindExpr::Newer {
            field,
            ref_sec,
            ref_nsec,
        } => {
            let (ts_sec, ts_nsec) = match field {
                TimeField::Btime => match sys.birth(path, follow_effective) {
                    Some(ts) => ts,
                    None => return false,
                },
                other => {
                    let Some(st) = ensure_stat(sys, ctx, path, depth, follow_effective, st_cache)
                    else {
                        return false;
                    };
                    match other {
                        TimeField::Atime => (st.st_atime, st.st_atime_nsec),
                        TimeField::Ctime => (st.st_ctime, st.st_ctime_nsec),
                        TimeField::Mtime => (st.st_mtime, st.st_mtime_nsec),
                        TimeField::Btime => unreachable!(),
                    }
                }
            };
            cmp_ts(ts_sec, ts_nsec, *ref_sec, *ref_nsec) == core::cmp::Ordering::Greater
        }
        FindExpr::Print { nul, file } => {
            let term = if *nul { [0u8] } else { [b'\n'] };
            if *file == OutTarget::Stdout {
                ctx.stdout_buf.extend_from_slice(path);
                ctx.stdout_buf.push(term[0]);
                if ctx.stdout_buf.len() >= 65536 {
                    ctx.flush_stdout_buf(sys);
                }
            } else {
                ctx.emit_to_target(sys, *file, path);
                ctx.emit_to_target(sys, *file, &term);
            }
            true
        }
        FindExpr::Printf { fmt, file } => {
            let Some(st) = ensure_stat(sys, ctx, path, depth, follow_effective, st_cache) else {
                return false;
            };
            let st_val = *st;
            let (rendered, stop_c) = format_printf(sys, ctx, fmt, path, root, depth, &st_val);
            ctx.emit_to_target(sys, *file, &rendered);
            if stop_c && *file == OutTarget::Stdout {
                ctx.flush_stdout_buf(sys);
            }
            true
        }
        FindExpr::Ls { file } => {
            let Some(st) = ensure_stat(sys, ctx, path, depth, follow_effective, st_cache) else {
                return false;
            };
            let st_val = *st;
            let line = format_ls_line(sys, ctx, path, &st_val);
            ctx.emit_to_target(sys, *file, &line);
            true
        }
        FindExpr::Exec {
            argv,
            dir,
            plus,
            confirm,
            batch_id,
        } => {
            if *plus {
                let id = batch_id.unwrap_or(0);
                let (cwd_opt, arg_val) = if *dir {
                    let (d, a) = split_execdir_path(path);
                    (Some(d.to_vec()), a)
                } else {
                    (None, path.to_vec())
                };
                let need_flush = {
                    let b = &ctx.exec_batches[id];
                    let cwd_changed = *dir && b.pending_cwd.is_some() && b.pending_cwd != cwd_opt;
                    let too_big = !b.pending_paths.is_empty() && b.pending_bytes + arg_val.len() + 1 > 65_536;
                    cwd_changed || too_big
                };
                if need_flush {
                    flush_exec_batch(sys, ctx, id);
                }
                let b = &mut ctx.exec_batches[id];
                if b.pending_cwd.is_none() {
                    b.pending_cwd = cwd_opt;
                }
                b.pending_bytes += arg_val.len() + 1;
                b.pending_paths.push(arg_val);
                return true;
            }
            let (cwd_opt, repl) = if *dir {
                let (d, a) = split_execdir_path(path);
                (Some(d), a)
            } else {
                (None, path.to_vec())
            };
            let argv_owned: Vec<Vec<u8>> = argv.iter().map(|a| subst_braces(a, &repl)).collect();
            if *confirm {
                let mut prompt = b"< ".to_vec();
                for (idx, a) in argv_owned.iter().enumerate() {
                    if idx > 0 {
                        prompt.push(b' ');
                    }
                    prompt.extend_from_slice(a);
                }
                prompt.extend_from_slice(b" > ? ");
                emit_stderr(sys, &prompt);
                let mut buf = [0u8; 64];
                let mut n = 0usize;
                let mut pos_ch = [0u8; 1];
                while n < buf.len() {
                    match sys.read_stdin(&mut pos_ch) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            buf[n] = pos_ch[0];
                            n += 1;
                            if pos_ch[0] == b'\n' {
                                break;
                            }
                        }
                    }
                }
                if n == 0 || !matches!(buf[0], b'y' | b'Y') {
                    return false;
                }
            }
            ctx.flush_stdout_buf(sys);
            matches!(
                run_find_child(sys, &argv_owned, cwd_opt),
                TimeoutOutcome::Exited { code: 0, .. }
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_find(
    sys: &mut Sys,
    ctx: &mut FindCtx,
    path: &[u8],
    root: &[u8],
    depth: usize,
    hint_dtype: u8,
    expr: &FindExpr,
    ancestors: &mut Vec<(u64, u64)>,
    root_dev: Option<u64>,
) {
    if ctx.quit {
        return;
    }
    let follow_effective = match ctx.opts.follow_mode {
        FollowMode::Always => true,
        FollowMode::CommandLine => depth == 0,
        FollowMode::Never => false,
    };
    let (mut st_cache, known_mode) =
        if depth > 0 && !follow_effective && !ctx.opts.xdev
            && let Some(m) = dtype_to_mode(hint_dtype)
        {
            (None, m)
        } else {
            let Some(s) = stat_with_diag(sys, ctx, path, depth, follow_effective) else {
                return;
            };
            let m = s.st_mode;
            (Some(s), m)
        };

    let is_dir = (known_mode & 0o170000) == 0o040000;
    let effective_root_dev = root_dev.or_else(|| st_cache.as_ref().map(|s| s.st_dev));
    let crossed = ctx.opts.xdev
        && root_dev.is_some_and(|d| st_cache.as_ref().is_some_and(|s| d != s.st_dev));

    let loop_detected = is_dir
        && follow_effective
        && st_cache
            .as_ref()
            .is_some_and(|s| ancestors.contains(&(s.st_dev, s.st_ino)));
    if loop_detected {
        let msg = format!(
            "{}: File system loop detected; `{}' is part of the same file system loop as an ancestor.\n",
            String::from_utf8_lossy(&ctx.prog),
            String::from_utf8_lossy(path)
        );
        ctx.err_msg(sys, msg.as_bytes());
        return;
    }

    let min_ok = ctx.opts.mindepth.map(|m| depth >= m).unwrap_or(true);
    let max_ok = ctx.opts.maxdepth.map(|m| depth <= m).unwrap_or(true);
    ctx.pruned = false;
    if max_ok && !ctx.opts.depth_first && min_ok {
        eval_find_expr(
            sys,
            ctx,
            expr,
            path,
            root,
            depth,
            &mut st_cache,
            known_mode,
            follow_effective,
        );
    }
    if ctx.quit {
        return;
    }
    let can_descend = ctx.opts.maxdepth.map(|m| depth < m).unwrap_or(true) && !ctx.pruned;
    if is_dir && can_descend && !crossed {
        if let Some(s) = &st_cache {
            ancestors.push((s.st_dev, s.st_ino));
        }
        match sys.search_entries(path) {
            Ok(entries) => {
                let mut child = path.to_vec();
                if !child.ends_with(b"/") {
                    child.push(b'/');
                }
                let prefix_len = child.len();
                for (name, child_dtype) in entries {
                    if ctx.quit {
                        break;
                    }
                    if name == b"." || name == b".." {
                        continue;
                    }
                    child.truncate(prefix_len);
                    child.extend_from_slice(&name);
                    walk_find(
                        sys,
                        ctx,
                        &child,
                        root,
                        depth + 1,
                        child_dtype,
                        expr,
                        ancestors,
                        effective_root_dev,
                    );
                }
            }
            Err(_) => {
                let msg = format!(
                    "{}: `{}': Permission denied\n",
                    String::from_utf8_lossy(&ctx.prog),
                    String::from_utf8_lossy(path)
                );
                ctx.err_msg(sys, msg.as_bytes());
            }
        }
        if st_cache.is_some() {
            ancestors.pop();
        }
    }
    if !ctx.quit && max_ok && ctx.opts.depth_first && min_ok {
        eval_find_expr(
            sys,
            ctx,
            expr,
            path,
            root,
            depth,
            &mut st_cache,
            known_mode,
            follow_effective,
        );
    }
}

pub fn run_find_applet(prog: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let mut i = 0usize;
    let mut follow_mode = FollowMode::Never;
    while i < args.len() {
        let a = args[i];
        match a {
            b"-L" => follow_mode = FollowMode::Always,
            b"-P" => follow_mode = FollowMode::Never,
            b"-H" => follow_mode = FollowMode::CommandLine,
            b"-D" => {
                emit_stderr(sys, b"find: unsupported diagnostic option\n");
                return 1;
            }
            b"--" => {
                i += 1;
                break;
            }
            b"--help" => {
                if let Err(c) =
                    write_stdout_checked(sys, prog, b"Usage: find [-HLP] [PATH...] [EXPRESSION]\n", 1)
                {
                    return c;
                }
                return 0;
            }
            b"--version" => {
                if let Err(c) = write_stdout_checked(sys, prog, b"find (Rustbox) 0.1.0\n", 1) {
                    return c;
                }
                return 0;
            }
            _ => break,
        }
        i += 1;
    }

    let mut roots: Vec<Vec<u8>> = Vec::new();
    while i < args.len() {
        let a = args[i];
        if (a.starts_with(b"-") && a.len() > 1) || a == b"!" || a == b"(" {
            break;
        }
        roots.push(a.to_vec());
        i += 1;
    }

    let (now_sec, now_nsec) = sys.clock_realtime_timespec().unwrap_or_default();
    let mut ctx = FindCtx {
        opts: FindOpts {
            mindepth: None,
            maxdepth: None,
            depth_first: false,
            follow_mode,
            daystart: false,
            warn: !is_posixly_correct(sys),
            xdev: false,
            ignore_readdir_race: false,
            regex_syntax: RegexSyntax::GnuDefault,
            files0_from: None,
            has_ok_action: false,
            execute: false,
            delete: false,
        },
        out_files: Vec::new(),
        exec_batches: Vec::new(),
        stdout_buf: Vec::new(),
        exit_status: 0,
        quit: false,
        pruned: false,
        saw_expr: false,
        now_sec,
        now_nsec,
        cur_day_start_sec: now_sec - DAY_SECS,
        cur_day_start_nsec: now_nsec,
        passwd: sys.env_file(b"/etc/passwd").unwrap_or_default(),
        group_db: sys.env_file(b"/etc/group").unwrap_or_default(),
        prog: prog.to_vec(),
    };

    let mut pos = 0usize;
    let expr = if i < args.len() {
        match parse_find_expr(sys, &args[i..], &mut pos, &mut ctx) {
            Ok(e) => {
                if !e.has_side_effect() {
                    FindExpr::And(
                        Box::new(e),
                        Box::new(FindExpr::Print {
                            nul: false,
                            file: OutTarget::Stdout,
                        }),
                    )
                } else {
                    e
                }
            }
            Err(msg) => {
                emit_stderr(sys, &msg);
                return 1;
            }
        }
    } else {
        FindExpr::Print {
            nul: false,
            file: OutTarget::Stdout,
        }
    };

    if let Some(ref f0) = ctx.opts.files0_from {
        if !roots.is_empty() {
            let msg = format!(
                "{}: extra operand `{}'\nfile operands cannot be combined with -files0-from\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(&roots[0])
            );
            emit_stderr(sys, msg.as_bytes());
            return 1;
        }
        let is_stdin_path = f0.as_slice() == b"-";
        if ctx.opts.has_ok_action && is_stdin_path {
            let msg = format!(
                "{}: option -files0-from reading from standard input cannot be combined with -ok, -okdir\n",
                String::from_utf8_lossy(prog)
            );
            emit_stderr(sys, msg.as_bytes());
            return 1;
        }
        if ctx.opts.has_ok_action {
            if let (Ok(st_f), Ok(st_in)) = (sys.stat(f0, true), sys.fstat_fd(0)) {
                if st_f.st_dev == st_in.st_dev && st_f.st_ino == st_in.st_ino && st_f.st_ino != 0 {
                    let msg = format!(
                        "{}: option -files0-from: standard input must not refer to the same file when combined with -ok, -okdir: `{}'\n",
                        String::from_utf8_lossy(prog),
                        String::from_utf8_lossy(f0),
                    );
                    emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
            }
        }
        let data = if f0.as_slice() == b"-" {
            match sys.env_file(b"-") {
                Ok(d) => d,
                Err(_) => return 1,
            }
        } else {
            match sys.env_file(f0) {
                Ok(d) => d,
                Err(e) => {
                    let msg = if e == 21 {
                        format!(
                            "{}: `{}': read error: Is a directory\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(f0)
                        )
                    } else {
                        let reason = match e {
                            13 => "Permission denied",
                            20 => "Not a directory",
                            _ => "No such file or directory",
                        };
                        format!(
                            "{}: cannot open `{}' for reading: {}\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(f0),
                            reason
                        )
                    };
                    emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
            }
        };
        if !data.is_empty() {
            let body = data.strip_suffix(b"\0").unwrap_or(&data);
            let src_name = if f0.as_slice() == b"-" {
                String::from("(standard input)")
            } else {
                String::from_utf8_lossy(f0).into_owned()
            };
            for (idx, part) in body.split(|&b| b == 0).enumerate() {
                if part.is_empty() {
                    let msg = format!(
                        "{}: `{}':{}: invalid zero-length file name\n",
                        String::from_utf8_lossy(prog),
                        src_name,
                        idx + 1
                    );
                    ctx.err_msg(sys, msg.as_bytes());
                    continue;
                }
                roots.push(part.to_vec());
            }
        }
    } else if roots.is_empty() {
        roots.push(b".".to_vec());
    }

    if let Err(e) = sys.start_search(
        &roots,
        ctx.opts.follow_mode != FollowMode::Never,
        ctx.opts.execute || ctx.opts.delete || !ctx.out_files.is_empty(),
    ) {
        emit_stderr(sys, e.as_bytes());
        return 1;
    }
    let mut ancestors = Vec::new();
    for root in &roots {
        if ctx.quit {
            break;
        }
        walk_find(sys, &mut ctx, root, root, 0, 0, &expr, &mut ancestors, None);
    }
    flush_all_exec_batches(sys, &mut ctx);
    ctx.flush_all_out_files(sys);
    ctx.exit_status
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum XargsExcl {
    MaxArgs,
    MaxLines,
    Replace,
}

impl XargsExcl {
    fn long_name(self) -> &'static str {
        match self {
            XargsExcl::MaxArgs => "--max-args",
            XargsExcl::MaxLines => "--max-lines",
            XargsExcl::Replace => "--replace",
        }
    }

    fn pair_name(self) -> &'static str {
        match self {
            XargsExcl::MaxArgs => "--max-args/-n",
            XargsExcl::MaxLines => "--max-lines/-l",
            XargsExcl::Replace => "--replace/-I/-i",
        }
    }
}

fn emit_xargs_excl_warn(sys: &mut Sys, prev: XargsExcl, next: XargsExcl) {
    let msg = format!(
        "xargs: warning: options {} and {} are mutually exclusive, ignoring previous {} value\n",
        prev.long_name(),
        next.pair_name(),
        prev.long_name()
    );
    emit_stderr(sys, msg.as_bytes());
}

fn set_xargs_max_args(
    sys: &mut Sys,
    n: usize,
    max_args: &mut Option<usize>,
    max_lines: &mut Option<usize>,
    replace_str: &mut Option<Vec<u8>>,
) {
    if max_lines.take().is_some() {
        emit_xargs_excl_warn(sys, XargsExcl::MaxLines, XargsExcl::MaxArgs);
    }
    if replace_str.is_some() {
        if n == 1 {
            // GNU xargs ignores -n1 when --replace/-I/-i is active (sv.gnu.org/patch/?1500).
            *max_args = None;
            return;
        }
        *replace_str = None;
        emit_xargs_excl_warn(sys, XargsExcl::Replace, XargsExcl::MaxArgs);
    }
    *max_args = Some(n);
}

fn set_xargs_max_lines(
    sys: &mut Sys,
    n: usize,
    max_args: &mut Option<usize>,
    max_lines: &mut Option<usize>,
    replace_str: &mut Option<Vec<u8>>,
) {
    if max_args.take().is_some() {
        emit_xargs_excl_warn(sys, XargsExcl::MaxArgs, XargsExcl::MaxLines);
    }
    if replace_str.take().is_some() {
        emit_xargs_excl_warn(sys, XargsExcl::Replace, XargsExcl::MaxLines);
    }
    *max_lines = Some(n);
}

fn set_xargs_replace(
    sys: &mut Sys,
    val: Vec<u8>,
    max_args: &mut Option<usize>,
    max_lines: &mut Option<usize>,
    replace_str: &mut Option<Vec<u8>>,
) {
    if max_args.take().is_some() {
        emit_xargs_excl_warn(sys, XargsExcl::MaxArgs, XargsExcl::Replace);
    }
    if max_lines.take().is_some() {
        emit_xargs_excl_warn(sys, XargsExcl::MaxLines, XargsExcl::Replace);
    }
    *replace_str = Some(val);
}

fn is_xargs_blank(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn is_xargs_space(b: u8) -> bool {
    is_xargs_blank(b) || matches!(b, b'\n' | b'\r' | 0x0b | 0x0c)
}

pub(super) struct Input {
    reader: rustbox_sys::stream::Reader,
    buf: [u8; 8192],
    pos: usize,
    end: usize,
}
impl Input {
    pub(super) fn open(name: &[u8]) -> Result<Self, String> {
        Ok(Self::from_reader(rustbox_sys::stream::Operand::explicit(name).open()?))
    }
    pub(super) fn from_reader(reader: rustbox_sys::stream::Reader) -> Self {
        Self { reader, buf: [0; 8192], pos: 0, end: 0 }
    }
    pub(super) fn byte(&mut self) -> Result<Option<u8>, String> {
        if self.pos == self.end {
            self.end = self.reader.read(&mut self.buf)?;
            self.pos = 0;
            if self.end == 0 {
                return Ok(None);
            }
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(Some(b))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LineState {
    Space,
    Norm,
    Quote(u8),
    Backslash,
}

fn read_xargs_line_token(
    reader: &mut Input,
    sys: &mut Sys,
    replace_mode: bool,
    eof_str: Option<&[u8]>,
    eof_reached: &mut bool,
    lineno: &mut usize,
    first_on_line: &mut bool,
    nul_warned: &mut bool,
) -> Result<Option<Vec<u8>>, Vec<u8>> {
    if *eof_reached {
        return Ok(None);
    }
    let mut state = LineState::Space;
    let mut prevc: Option<u8> = None;
    let mut seen_arg = false;
    let mut buf = Vec::new();

    loop {
        if buf.len() >= 131072 {
            return Err(b"xargs: argument exceeds Linux string limit\n".to_vec());
        }
        let Some(c) = reader.byte().map_err(|e| e.into_bytes())? else {
            *eof_reached = true;
            if matches!(state, LineState::Quote(_)) {
                let q = if let LineState::Quote(qc) = state {
                    qc
                } else {
                    b'\''
                };
                let kind = if q == b'"' { "double" } else { "single" };
                return Err(format!(
                    "xargs: unmatched {kind} quote; by default quotes are special to xargs unless you use the -0 option\n"
                )
                .into_bytes());
            }
            if !seen_arg && buf.is_empty() {
                return Ok(None);
            }
            if let Some(eof) = eof_str {
                if !eof.is_empty() && buf.as_slice() == eof {
                    return Ok(None);
                }
            }
            *lineno += 1;
            *first_on_line = true;
            return Ok(Some(buf));
        };

        match state {
            LineState::Space => {
                if is_xargs_space(c) {
                    prevc = Some(c);
                    continue;
                }
                state = LineState::Norm;
            }
            LineState::Quote(qc) => {
                if c == b'\n' {
                    let kind = if qc == b'"' { "double" } else { "single" };
                    return Err(format!(
                        "xargs: unmatched {kind} quote; by default quotes are special to xargs unless you use the -0 option\n"
                    )
                    .into_bytes());
                }
                if c == qc {
                    state = LineState::Norm;
                    seen_arg = true;
                    prevc = Some(c);
                    continue;
                }
                if c == 0 && !*nul_warned {
                    emit_stderr(
                        sys,
                        b"xargs: WARNING: a NUL character occurred in the input.  It cannot be passed through in the argument list.  Did you mean to use the --null option?\n",
                    );
                    *nul_warned = true;
                } else {
                    buf.push(c);
                }
                prevc = Some(c);
                continue;
            }
            LineState::Backslash => {
                state = LineState::Norm;
                seen_arg = true;
                if c == 0 && !*nul_warned {
                    emit_stderr(
                        sys,
                        b"xargs: WARNING: a NUL character occurred in the input.  It cannot be passed through in the argument list.  Did you mean to use the --null option?\n",
                    );
                    *nul_warned = true;
                } else {
                    buf.push(c);
                }
                prevc = Some(c);
                continue;
            }
            LineState::Norm => {}
        }

        // LineState::Norm
        if c == b'\n' {
            let prev_blank = prevc.is_some_and(is_xargs_blank);
            if !prev_blank {
                *lineno += 1;
            }
            if buf.is_empty() && !seen_arg {
                state = LineState::Space;
                prevc = Some(c);
                continue;
            }
            if let Some(eof) = eof_str {
                if !eof.is_empty() && buf.as_slice() == eof {
                    *eof_reached = true;
                    return Ok(None);
                }
            }
            *first_on_line = true;
            return Ok(Some(buf));
        }
        seen_arg = true;
        if !replace_mode && is_xargs_blank(c) {
            if let Some(eof) = eof_str {
                if !eof.is_empty() && buf.as_slice() == eof {
                    *eof_reached = true;
                    return Ok(None);
                }
            }
            *first_on_line = false;
            return Ok(Some(buf));
        }
        match c {
            b'\\' => {
                state = LineState::Backslash;
                prevc = Some(c);
                continue;
            }
            b'\'' | b'"' => {
                state = LineState::Quote(c);
                prevc = Some(c);
                continue;
            }
            0 => {
                if !*nul_warned {
                    emit_stderr(
                        sys,
                        b"xargs: WARNING: a NUL character occurred in the input.  It cannot be passed through in the argument list.  Did you mean to use the --null option?\n",
                    );
                    *nul_warned = true;
                }
            }
            _ => buf.push(c),
        }
        prevc = Some(c);
    }
}

fn read_xargs_delim_token(
    reader: &mut Input,
    delim: u8,
    eof_reached: &mut bool,
    lineno: &mut usize,
) -> Result<Option<Vec<u8>>, Vec<u8>> {
    if *eof_reached {
        return Ok(None);
    }
    let mut buf = Vec::new();
    loop {
        if reader.pos == reader.end {
            reader.end = reader.reader.read(&mut reader.buf).map_err(|e| e.into_bytes())?;
            reader.pos = 0;
            if reader.end == 0 {
                *eof_reached = true;
                if buf.is_empty() {
                    return Ok(None);
                }
                *lineno += 1;
                return Ok(Some(buf));
            }
        }
        let rem = &reader.buf[reader.pos..reader.end];
        if let Some(rel) = rustbox_sedes::bytes::memchr(delim, rem) {
            if buf.len() + rel >= 131072 {
                return Err(b"xargs: argument exceeds Linux string limit\n".to_vec());
            }
            buf.extend_from_slice(&rem[..rel]);
            reader.pos += rel + 1;
            *lineno += 1;
            return Ok(Some(buf));
        }
        if buf.len() + rem.len() >= 131072 {
            return Err(b"xargs: argument exceeds Linux string limit\n".to_vec());
        }
        buf.extend_from_slice(rem);
        reader.pos = reader.end;
    }
}

fn xargs_cmd_bytes(cmd: &[Vec<u8>]) -> usize {
    cmd.iter().map(|a| a.len() + 1).sum()
}

struct XargsRunner {
    trace: bool,
    interactive: bool,
    locale: LocaleKind,
    input: Option<bool>,
    max_procs: usize,
    running: Vec<(i32, Vec<u8>)>,
    status: i32,
}

impl XargsRunner {
    fn handle_outcome(sys: &mut Sys, cmd0: &[u8], outcome: TimeoutOutcome, status: &mut i32) -> Option<i32> {
        match outcome {
            TimeoutOutcome::Exited { code: 0, .. } => None,
            TimeoutOutcome::Exited { code: 255, .. } => {
                let msg = format!(
                    "{}: exited with status 255; aborting\n",
                    String::from_utf8_lossy(cmd0)
                );
                emit_stderr(sys, msg.as_bytes());
                Some(124)
            }
            TimeoutOutcome::Exited { .. } => {
                *status = 123;
                None
            }
            TimeoutOutcome::Signaled { sig, .. } => {
                let msg = format!("{}: terminated by signal {sig}\n", String::from_utf8_lossy(cmd0));
                emit_stderr(sys, msg.as_bytes());
                Some(125)
            }
            TimeoutOutcome::ExecFailed(e) => {
                let rc = if e == 2 { 127 } else { 126 };
                emit_stderr(
                    sys,
                    format!("{}: cannot execute\n", String::from_utf8_lossy(cmd0)).as_bytes(),
                );
                Some(rc)
            }
            TimeoutOutcome::ForkFailed(_) | TimeoutOutcome::WaitFailed(_) => {
                *status = 123;
                None
            }
        }
    }

    fn reap_one(&mut self, sys: &mut Sys, nohang: bool) -> Result<bool, i32> {
        match sys.wait_any_child(nohang) {
            Ok(Some((pid, outcome))) => {
                let idx = self.running.iter().position(|(p, _)| *p == pid).ok_or(1)?;
                let cmd0 = self.running.swap_remove(idx).1;
                if let Some(fatal) = Self::handle_outcome(sys, &cmd0, outcome, &mut self.status) {
                    return Err(fatal);
                }
                Ok(true)
            }
            Ok(None) => Ok(false),

            Err(_) => {
                self.running.clear();
                Err(1)
            }
        }
    }

    fn drain_nonblocking(&mut self, sys: &mut Sys) -> Result<(), i32> {
        while !self.running.is_empty() {
            match self.reap_one(sys, true) {
                Ok(true) => continue,
                Ok(false) => break,
                Err(fatal) => return Err(fatal),
            }
        }
        Ok(())
    }

    fn finish(mut self, sys: &mut Sys) -> Result<i32, i32> {
        let mut error = None;
        while !self.running.is_empty() {
            if let Err(e) = self.reap_one(sys, false) {
                error.get_or_insert(e);
            }
        }
        error.map_or(Ok(self.status), Err)
    }

    fn finish_with_fatal(self, sys: &mut Sys, fatal: i32) -> i32 {
        let _ = self.finish(sys);
        fatal
    }

    fn submit(&mut self, sys: &mut Sys, cmd: &[Vec<u8>]) -> Option<i32> {
        if let Err(fatal) = self.drain_nonblocking(sys) {
            return Some(fatal);
        }
        while self.max_procs > 0 && self.running.len() >= self.max_procs {
            match self.reap_one(sys, false) {
                Ok(true) => {}
                Ok(false) => break,

                Err(fatal) => return Some(fatal),
            }
        }

        if self.trace || self.interactive {
            let mut line = Vec::new();
            for (idx, a) in cmd.iter().enumerate() {
                if idx > 0 {
                    line.push(b' ');
                }
                line.extend_from_slice(&quote_with_style(a, QuotingStyle::ShellEscape, self.locale));
            }
            if self.interactive {
                line.extend_from_slice(b"?...");
                emit_stderr(sys, &line);
                match sys.tty_confirm() {
                    Ok(true) => (),
                    Ok(false) => return None,
                    Err(_) => return Some(1),
                }
            } else {
                line.push(b'\n');
                emit_stderr(sys, &line);
            }
        }
        match sys.spawn_search(cmd, None, self.input) {
            Ok(pid) => {
                self.running.push((pid, cmd[0].clone()));
                if self.max_procs == 1 {
                    self.reap_one(sys, false).err()
                } else {
                    None
                }
            }

            Err(e) => {
                let rc = if e == 2 { 127 } else { 126 };
                emit_stderr(
                    sys,
                    format!("{}: cannot execute\n", String::from_utf8_lossy(&cmd[0])).as_bytes(),
                );
                Some(rc)
            }
        }
    }
}

pub fn run_xargs_applet(prog: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec as O, parse_getopt_long};
    let locale = current_locale(sys);
    let mut delim: Option<u8> = None;
    let mut max_args: Option<usize> = None;
    let mut max_lines: Option<usize> = None;
    let mut max_chars: Option<usize> = None;
    let mut replace_str: Option<Vec<u8>> = None;
    let mut eof_str: Option<Vec<u8>> = None;
    let mut arg_file: Option<Vec<u8>> = None;
    let mut no_run_empty = false;
    let mut trace = false;
    let mut interactive = false;
    let mut exit_if_too_big = false;
    let mut show_limits = false;
    let mut max_procs: Option<usize> = None;
    let mut open_tty = false;
    let specs = &[
        O::flag("null", b'0'),
        O::flag("no-run-if-empty", b'r'),
        O::flag("verbose", b't'),
        O::flag("interactive", b'p'),
        O::flag("exit", b'x'),
        O::flag("open-tty", b'o'),
        O::long_flag("show-limits", 256),
        O::req("arg-file", b'a'),
        O::req("delimiter", b'd'),
        O::req("max-args", b'n'),
        O::req("max-chars", b's'),
        O::req("max-procs", b'P'),
        O::short_req(b'E'),
        O::opt("eof", b'e'),
        O::short_req(b'L'),
        O::opt("max-lines", b'l'),
        O::short_req(b'I'),
        O::opt("replace", b'i'),
    ];
    let opts = match parse_getopt_long(prog, args, specs, GetoptMode::StopAtFirstNonOpt, false, locale) {
        Ok(opts) => opts,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 1;
        }
    };
    for event in opts.events {
        let (key,arg)=match event{
            OptEvent::Help=>return write_stdout_checked(sys,prog,b"Usage: xargs [-0oprtx] [-a FILE] [-d DELIM] [-E EOF] [-I TEXT] [-L LINES] [-n COUNT] [-P JOBS] [-s BYTES] [COMMAND [ARG...]]\n",1).err().unwrap_or(0),
            OptEvent::Version=>return write_stdout_checked(sys,prog,b"xargs (Rustbox) 0.1.0\n",1).err().unwrap_or(0),
            OptEvent::Option{val:256,..}=>{show_limits=true;continue;},
            OptEvent::Option{val,arg}=>(val as u8,arg),
        };
        let val = arg.unwrap_or_default();
        match key {
            b'0' => delim = Some(0),
            b'r' => no_run_empty = true,
            b't' => trace = true,
            b'p' => interactive = true,
            b'x' => exit_if_too_big = true,
            b'o' => open_tty = true,
            b'a' => arg_file = Some(val.to_vec()),
            b'd' => {
                let rendered = if val.len() == 1 {
                    val.to_vec()
                } else {
                    rustbox_core::echo::render_echo(&[b"-ne", val], false)
                };
                let [byte] = rendered.as_slice() else {
                    emit_stderr(sys, b"xargs: expected one delimiter byte\n");
                    return 1;
                };
                delim = Some(*byte);
            }
            b'E' | b'e' => eof_str = arg.filter(|v| !v.is_empty()).map(<[u8]>::to_vec),
            b'i' | b'I' => set_xargs_replace(
                sys,
                arg.unwrap_or(b"{}").to_vec(),
                &mut max_args,
                &mut max_lines,
                &mut replace_str,
            ),
            _ => {
                let n = core::str::from_utf8(arg.unwrap_or(b"1"))
                    .ok()
                    .and_then(|v| v.parse::<usize>().ok());
                let Some(n) = n.filter(|&n| n != 0 || key == b'P') else {
                    emit_stderr(sys, b"xargs: invalid numeric option\n");
                    return 1;
                };
                match key {
                    b'n' => set_xargs_max_args(sys, n, &mut max_args, &mut max_lines, &mut replace_str),
                    b'l' | b'L' => {
                        set_xargs_max_lines(sys, n, &mut max_args, &mut max_lines, &mut replace_str)
                    }
                    b's' => max_chars = Some(n),
                    b'P' => max_procs = Some(n),
                    _ => return 1,
                }
            }
        }
    }
    if show_limits {
        let env: usize = sys.env_raw_entries().iter().map(|e| e.len() + 1).sum();
        let msg = format!(
            "Your environment variables take up {env} bytes\nSize of command buffer we are actually using: {}\n",
            max_chars.unwrap_or(131072)
        );
        emit_stderr(sys, msg.as_bytes());
    }

    let cmd: Vec<Vec<u8>> = if !opts.operands.is_empty() {
        opts.operands.iter().map(|s| s.to_vec()).collect()
    } else {
        alloc::vec![b"echo".to_vec()]
    };

    if replace_str.as_ref().is_some_and(|r| r.is_empty()) {
        emit_stderr(sys, b"xargs: empty replacement string\n");
        return 1;
    }
    let mut reader = match Input::open(arg_file.as_deref().unwrap_or(b"-")) {
        Ok(r) => r,
        Err(e) => {
            emit_stderr(sys, e.as_bytes());
            return 1;
        }
    };

    let raw_delim = delim;
    let mut eof_reached = false;
    let mut lineno = 0usize;
    let mut first_on_line = true;
    let mut nul_warned = false;
    let char_limit = max_chars.unwrap_or(131_072);

    let mut runner = XargsRunner {
        trace,
        interactive,
        locale,
        input: if open_tty {
            Some(true)
        } else if arg_file.as_deref().is_none_or(|p| p == b"-") {
            Some(false)
        } else {
            None
        },
        max_procs: max_procs.unwrap_or(1),
        running: Vec::new(),
        status: 0,
    };

    let base_bytes = xargs_cmd_bytes(&cmd);

    if let Some(ref rep) = replace_str {
        loop {
            let line_opt = if let Some(d) = raw_delim {
                match read_xargs_delim_token(&mut reader, d, &mut eof_reached, &mut lineno) {
                    Ok(v) => v,
                    Err(e) => {
                        emit_stderr(sys, &e);
                        return runner.finish_with_fatal(sys, 1);
                    }
                }
            } else {
                match read_xargs_line_token(
                    &mut reader,
                    sys,
                    true,
                    eof_str.as_deref(),
                    &mut eof_reached,
                    &mut lineno,
                    &mut first_on_line,
                    &mut nul_warned,
                ) {
                    Ok(v) => v,
                    Err(msg) => {
                        emit_stderr(sys, &msg);
                        return runner.finish_with_fatal(sys, 1);
                    }
                }
            };
            let Some(line) = line_opt else {
                break;
            };
            let mut argv_owned = Vec::with_capacity(cmd.len());
            for part in &cmd {
                let mut replaced = Vec::new();
                let mut k = 0usize;
                while k < part.len() {
                    if !rep.is_empty() && part[k..].starts_with(rep) {
                        if replaced.len().saturating_add(line.len()) > char_limit {
                            emit_stderr(sys, b"xargs: command too long\n");
                            return runner.finish_with_fatal(sys, 1);
                        }
                        replaced.extend_from_slice(&line);
                        k += rep.len();
                    } else {
                        replaced.push(part[k]);
                        k += 1;
                    }
                }
                argv_owned.push(replaced);
            }
            if xargs_cmd_bytes(&argv_owned) > char_limit {
                emit_stderr(sys, b"xargs: argument list too long\n");
                return runner.finish_with_fatal(sys, 1);
            }
            if let Some(fatal) = runner.submit(sys, &argv_owned) {
                return runner.finish_with_fatal(sys, fatal);
            }
        }
        let status = match runner.finish(sys) {
            Ok(s) => s,
            Err(fatal) => fatal,
        };
        return status;
    }

    let effective_exit_if_too_big = exit_if_too_big || max_lines.is_some();
    let mut batch: Vec<Vec<u8>> = cmd.clone();
    let mut batch_items = 0usize;
    let mut cur_bytes = base_bytes;
    let mut batch_lines_start = 0usize;
    let mut ran_any = false;

    loop {
        let prev_lineno = lineno;
        let item_opt = if let Some(d) = raw_delim {
            match read_xargs_delim_token(&mut reader, d, &mut eof_reached, &mut lineno) {
                Ok(v) => v,
                Err(e) => {
                    emit_stderr(sys, &e);
                    return runner.finish_with_fatal(sys, 1);
                }
            }
        } else {
            match read_xargs_line_token(
                &mut reader,
                sys,
                false,
                eof_str.as_deref(),
                &mut eof_reached,
                &mut lineno,
                &mut first_on_line,
                &mut nul_warned,
            ) {
                Ok(v) => v,
                Err(msg) => {
                    if batch_items > 0 && !effective_exit_if_too_big {
                        if let Some(fatal) = runner.submit(sys, &batch) {
                            let _ = fatal;
                        }
                    }
                    emit_stderr(sys, &msg);
                    return runner.finish_with_fatal(sys, 1);
                }
            }
        };
        let Some(item) = item_opt else {
            break;
        };

        let over_lines = batch_items > 0 && max_lines.is_some_and(|ml| prev_lineno - batch_lines_start >= ml);
        if over_lines {
            ran_any = true;
            if let Some(fatal) = runner.submit(sys, &batch) {
                return runner.finish_with_fatal(sys, fatal);
            }
            batch = cmd.clone();
            batch_items = 0;
            cur_bytes = base_bytes;
            batch_lines_start = prev_lineno;
        }

        let add_bytes = item.len() + 1;
        let over_chars = batch_items > 0 && cur_bytes + add_bytes > char_limit;
        if over_chars {
            if effective_exit_if_too_big && (max_args.is_some() || max_lines.is_some()) {
                emit_stderr(sys, b"xargs: argument list too long\n");
                return runner.finish_with_fatal(sys, 1);
            }
            ran_any = true;
            if let Some(fatal) = runner.submit(sys, &batch) {
                return runner.finish_with_fatal(sys, fatal);
            }
            batch = cmd.clone();
            batch_items = 0;
            cur_bytes = base_bytes;
            batch_lines_start = prev_lineno;
        }

        if cur_bytes + add_bytes > char_limit {
            emit_stderr(sys, b"xargs: argument list too long\n");
            return runner.finish_with_fatal(sys, 1);
        }
        batch.push(item);
        batch_items += 1;
        cur_bytes += add_bytes;

        if max_args.is_some_and(|ma| batch_items >= ma) {
            ran_any = true;
            if let Some(fatal) = runner.submit(sys, &batch) {
                return runner.finish_with_fatal(sys, fatal);
            }
            batch = cmd.clone();
            batch_items = 0;
            cur_bytes = base_bytes;
            batch_lines_start = lineno;
        }
    }

    if batch_items > 0 {
        ran_any = true;
        if let Some(fatal) = runner.submit(sys, &batch) {
            return runner.finish_with_fatal(sys, fatal);
        }
    }
    if !ran_any && !no_run_empty {
        if let Some(fatal) = runner.submit(sys, &cmd) {
            return runner.finish_with_fatal(sys, fatal);
        }
    }
    let status = match runner.finish(sys) {
        Ok(s) => s,
        Err(fatal) => fatal,
    };
    status
}
