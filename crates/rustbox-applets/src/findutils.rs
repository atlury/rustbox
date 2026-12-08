// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::dev_text_tools::{
    locate02_escape_hi, locate02_escape_lo, locate02_escape_unpack, locate02_is_single_byte,
};
use rustbox_core::fnmatch_glob::fnmatch_noflags;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mode::{mode_adjust, mode_compile};
use rustbox_core::passwd::{
    lookup_group_by_gid, lookup_group_by_name, lookup_passwd_by_name, lookup_passwd_by_uid,
};
use rustbox_core::posixtm::days_from_civil;
use rustbox_core::quote::{QuotingStyle, quote_with_style};
use rustbox_core::regex_bre::{CompiledRegex, RegexSyntax, compile_regex_icase};
use rustbox_core::utmp::{MONTH_ABBR, unix_to_ymd_hms_utc};
use rustbox_sys::{FileKind, FileStat, Sys, TimeoutOutcome};

use crate::common::{
    current_locale, emit_stderr, finish_stdout, is_posixly_correct, read_all_stdin,
    write_stdout_checked,
};
use crate::wave27_catalog::{
    FIND_HELP, FIND_VERSION, LOCATE_HELP, LOCATE_VERSION, UPDATEDB_HELP, UPDATEDB_VERSION,
    XARGS_HELP, XARGS_VERSION,
};

const DAY_SECS: i64 = 86_400;
const NSEC_PER_SEC: i64 = 1_000_000_000;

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
    Name { pat: Vec<u8>, icase: bool },
    PathPat { pat: Vec<u8>, icase: bool },
    LName { pat: Vec<u8>, icase: bool },
    Regex(CompiledRegex),
    Type(u32),
    XType(u32),
    Empty,
    Prune,
    Quit,
    Delete,
    Print { nul: bool, file: OutTarget },
    Printf { fmt: Vec<u8>, file: OutTarget },
    Ls { file: OutTarget },
    Exec {
        argv: Vec<Vec<u8>>,
        dir: bool,
        plus: bool,
        confirm: bool,
        batch_id: Option<usize>,
    },
    Size { cmp: CmpKind, val: u64, unit: u64 },
    Perm { kind: PermKind, file_bits: u32, dir_bits: u32 },
    Num { field: NumField, cmp: CmpKind, val: u64 },
    NoUser,
    NoGroup,
    SameFile { dev: u64, ino: u64 },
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
}

struct OutFile {
    path: Vec<u8>,
    dev_ino: Option<(u64, u64)>,
    buf: Vec<u8>,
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
    fn open_out_file(&mut self, sys: &mut dyn Sys, path: &[u8]) -> Result<OutTarget, Vec<u8>> {
        if path == b"/dev/stdout" {
            return Ok(OutTarget::Stdout);
        }
        if path == b"/dev/stderr" {
            return Ok(OutTarget::Stderr);
        }
        if let Some(idx) = self.out_files.iter().position(|t| t.path.as_slice() == path) {
            return Ok(OutTarget::File(idx));
        }
        let fd = sys.open_create_mode(path, 0o666, true, false).map_err(|_| {
            find_err(
                &self.prog,
                &format!(
                    "{}: cannot open for writing",
                    String::from_utf8_lossy(path)
                ),
            )
        })?;
        let dev_ino = sys
            .fstat_fd(fd)
            .ok()
            .filter(|s| s.ino != 0)
            .map(|s| (s.dev, s.ino));
        let _ = sys.close_fd(fd);
        if let Some(di) = dev_ino {
            if let Some(idx) = self.out_files.iter().position(|t| t.dev_ino == Some(di)) {
                return Ok(OutTarget::File(idx));
            }
        }
        let idx = self.out_files.len();
        self.out_files.push(OutFile {
            path: path.to_vec(),
            dev_ino,
            buf: Vec::new(),
        });
        Ok(OutTarget::File(idx))
    }

    fn emit_to_target(&mut self, sys: &mut dyn Sys, target: OutTarget, data: &[u8]) {
        match target {
            OutTarget::Stdout => self.stdout_buf.extend_from_slice(data),
            OutTarget::Stderr => emit_stderr(sys, data),
            OutTarget::File(idx) => {
                if let Some(out) = self.out_files.get_mut(idx) {
                    out.buf.extend_from_slice(data);
                }
            }
        }
    }

    fn flush_stdout_buf(&mut self, sys: &mut dyn Sys) {
        if !self.stdout_buf.is_empty() {
            if write_stdout_checked(sys, &self.prog, &self.stdout_buf, 1).is_err() {
                self.exit_status = 1;
            }
            self.stdout_buf.clear();
        }
        let _ = sys.flush_stdout();
    }

    fn flush_all_out_files(&mut self, sys: &mut dyn Sys) {
        self.flush_stdout_buf(sys);
        for OutFile { path, buf, .. } in &mut self.out_files {
            if buf.is_empty() {
                continue;
            }
            match sys.open_create_mode(path, 0o666, true, false) {
                Ok(fd) => {
                    let mut off = 0usize;
                    while off < buf.len() {
                        let n = (buf.len() - off).min(65536);
                        if sys.write_fd(fd, &buf[off..off + n]).is_err() {
                            self.exit_status = 1;
                            break;
                        }
                        off += n;
                    }
                    let _ = sys.close_fd(fd);
                }
                Err(_) => {
                    let msg = format!(
                        "{}: {}: cannot open for writing\n",
                        String::from_utf8_lossy(&self.prog),
                        String::from_utf8_lossy(path)
                    );
                    emit_stderr(sys, msg.as_bytes());
                    self.exit_status = 1;
                }
            }
            buf.clear();
        }
    }

    fn err_msg(&mut self, sys: &mut dyn Sys, msg: &[u8]) {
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
            &format!("invalid not-a-number argument: `{}'", String::from_utf8_lossy(rest)),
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
        let nsec = if let Some(ns) = ns_s {
            parse_frac_ns(ns)
        } else {
            0
        };
        return Some((sec, nsec));
    }
    // Check timezone suffix at end
    let mut tz_offset_sec: i64 = 0;
    if let Some(rest) = t.strip_suffix(b"Z") {
        t = rest.trim_ascii_end();
    } else if t.len() >= 5 {
        let tail = &t[t.len() - 5..];
        if (tail[0] == b'+' || tail[0] == b'-')
            && tail[1..5].iter().all(|b| b.is_ascii_digit())
        {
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

fn validate_printf_fmt(sys: &mut dyn Sys, fmt: &[u8], opts: &FindOpts, prog: &[u8]) -> Result<(), Vec<u8>> {
    let mut i = 0usize;
    let mut warned_esc = false;
    while i < fmt.len() {
        if fmt[i] == b'\\' {
            if i + 1 >= fmt.len() {
                if opts.warn && !warned_esc {
                    emit_stderr(
                        sys,
                        &find_err(prog, "warning: `\\' at end of format string"),
                    );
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
                b'a' | b'b' | b'c' | b'd' | b'D' | b'f' | b'F' | b'g' | b'G' | b'h' | b'H'
                | b'i' | b'k' | b'l' | b'm' | b'M' | b'n' | b'p' | b'P' | b's' | b'S' | b't'
                | b'u' | b'U' | b'y' | b'Y' | b'Z' => {}
                b'A' | b'C' | b'T' | b'B' => {
                    if i >= fmt.len() {
                        return Err(find_err(prog, "error: incomplete format directive"));
                    }
                    i += 1;
                }
                _ => {
                    return Err(find_err(
                        prog,
                        &format!(
                            "error: unrecognized format directive `%{}'",
                            spec as char
                        ),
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
    sys: &mut dyn Sys,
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
    sys: &mut dyn Sys,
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

fn parse_or(
    sys: &mut dyn Sys,
    toks: &[&[u8]],
    pos: &mut usize,
    ctx: &mut FindCtx,
) -> Result<FindExpr, Vec<u8>> {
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

fn parse_and(
    sys: &mut dyn Sys,
    toks: &[&[u8]],
    pos: &mut usize,
    ctx: &mut FindCtx,
) -> Result<FindExpr, Vec<u8>> {
    let mut left = parse_unary(sys, toks, pos, ctx)?;
    while *pos < toks.len() {
        let t = toks[*pos];
        if t == b"-o" || t == b"-or" || t == b"," || t == b")" {
            break;
        }
        if t == b"-a" || t == b"-and" {
            *pos += 1;
            if *pos >= toks.len() || toks[*pos] == b")" || toks[*pos] == b"," || toks[*pos] == b"-o" || toks[*pos] == b"-or" {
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

fn stat_for_pred(sys: &dyn Sys, path: &[u8], follow_mode: FollowMode) -> Result<FileStat, i32> {
    let follow = follow_mode != FollowMode::Never;
    match sys.stat(path, follow) {
        Ok(st) => Ok(st),
        Err(_) if follow => sys.stat(path, false),
        Err(e) => Err(e),
    }
}

fn parse_unary(
    sys: &mut dyn Sys,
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
            return Err(find_err(&ctx.prog, "invalid expression; empty parentheses are not allowed."));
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
            let Some(syn) = parse_locate_regextype(arg) else {
                return Err(find_err(
                    &prog,
                    &format!("Unknown regular expression type {}; valid types are findutils-default, awk, egrep, ed, emacs, gnu-awk, grep, posix-awk, posix-basic, posix-egrep, posix-extended, posix-minimal-basic, sed.", String::from_utf8_lossy(arg)),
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
                    &format!("Expected a positive decimal integer argument to -mindepth, but got {}", String::from_utf8_lossy(arg)),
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
                    &format!("Expected a positive decimal integer argument to -maxdepth, but got {}", String::from_utf8_lossy(arg)),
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
            Ok(FindExpr::Perm { kind, file_bits, dir_bits })
        }
        b"-inum" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let (cmp, val) = parse_num_pred(t, arg, &prog)?;
            Ok(FindExpr::Num { field: NumField::Inum, cmp, val })
        }
        b"-links" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let (cmp, val) = parse_num_pred(t, arg, &prog)?;
            Ok(FindExpr::Num { field: NumField::Links, cmp, val })
        }
        b"-uid" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let (cmp, val) = parse_num_pred(t, arg, &prog)?;
            Ok(FindExpr::Num { field: NumField::Uid, cmp, val })
        }
        b"-gid" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let (cmp, val) = parse_num_pred(t, arg, &prog)?;
            Ok(FindExpr::Num { field: NumField::Gid, cmp, val })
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
            Ok(FindExpr::Num { field: NumField::Uid, cmp: CmpKind::Eq, val: uid })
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
            Ok(FindExpr::Num { field: NumField::Gid, cmp: CmpKind::Eq, val: gid })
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
            Ok(FindExpr::SameFile { dev: st.dev, ino: st.ino })
        }
        b"-amin" | b"-cmin" | b"-mmin" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let field = match t {
                b"-amin" => TimeField::Atime,
                b"-cmin" => TimeField::Ctime,
                _ => TimeField::Mtime,
            };
            let (cmp, ref_sec, ref_nsec) = parse_relative_ts(
                t,
                arg,
                ctx.now_sec - 60,
                ctx.now_nsec,
                60.0,
                false,
                &prog,
            )?;
            Ok(FindExpr::TimeCmp { field: Some(field), cmp, ref_sec, ref_nsec, window: 60 })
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
                true,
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
            let (cmp, ref_sec, ref_nsec) = parse_relative_ts(
                t,
                arg,
                0,
                0,
                DAY_SECS as f64,
                false,
                &prog,
            )?;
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
                b"-anewer" => (TimeField::Atime, st.atime_sec, st.atime_nsec),
                b"-cnewer" => (TimeField::Ctime, st.ctime_sec, st.ctime_nsec),
                _ => (TimeField::Mtime, st.mtime_sec, st.mtime_nsec),
            };
            Ok(FindExpr::Newer { field, ref_sec, ref_nsec })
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
                    b'a' => (st.atime_sec, st.atime_nsec),
                    b'c' => (st.ctime_sec, st.ctime_nsec),
                    b'm' => (st.mtime_sec, st.mtime_nsec),
                    b'B' => (st.btime_sec.unwrap_or(st.mtime_sec), st.btime_nsec),
                    _ => {
                        return Err(find_err(
                            &prog,
                            &format!("unknown predicate `{}'", String::from_utf8_lossy(t)),
                        ));
                    }
                }
            };
            Ok(FindExpr::Newer { field: x, ref_sec, ref_nsec })
        }
        b"-print" => Ok(FindExpr::Print { nul: false, file: OutTarget::Stdout }),
        b"-print0" => Ok(FindExpr::Print { nul: true, file: OutTarget::Stdout }),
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
            Ok(FindExpr::Printf { fmt: arg.to_vec(), file: OutTarget::Stdout })
        }
        b"-fprintf" => {
            let f = need_arg(toks, pos, t, &prog)?;
            let arg = need_arg(toks, pos, t, &prog)?;
            validate_printf_fmt(sys, arg, &ctx.opts, &prog)?;
            let id = ctx.open_out_file(sys, f)?;
            Ok(FindExpr::Printf { fmt: arg.to_vec(), file: id })
        }
        b"-ls" => Ok(FindExpr::Ls { file: OutTarget::Stdout }),
        b"-fls" => {
            let f = need_arg(toks, pos, t, &prog)?;
            let id = ctx.open_out_file(sys, f)?;
            Ok(FindExpr::Ls { file: id })
        }
        b"-exec" | b"-execdir" | b"-ok" | b"-okdir" => {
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
                        return Err(find_err(&prog, "Only one instance of {} is supported with -exec ... +"));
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
                    return Err(find_err(&prog, "Only one instance of {} is supported with -exec ... +"));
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

fn format_field(val: &[u8], left: bool, zero_pad: bool, width: Option<usize>, prec: Option<usize>, is_num: bool) -> Vec<u8> {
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
        b'p' => if hh < 12 { b"AM".to_vec() } else { b"PM".to_vec() },
        b'P' => if hh < 12 { b"am".to_vec() } else { b"pm".to_vec() },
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

fn resolve_type_y(sys: &dyn Sys, path: &[u8], follow_effective: bool) -> u8 {
    if !follow_effective {
        if let Ok(st) = sys.stat(path, false) {
            return mode_to_type_char(st.mode);
        }
        return b'?';
    }
    match sys.stat(path, true) {
        Ok(st) => mode_to_type_char(st.mode),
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
    sys: &dyn Sys,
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
                    format!("{}", st.ino).into_bytes()
                }
                b's' => {
                    is_num = true;
                    format!("{}", st.size).into_bytes()
                }
                b'b' => {
                    is_num = true;
                    format!("{}", st.blocks_512).into_bytes()
                }
                b'k' => {
                    is_num = true;
                    format!("{}", (st.blocks_512 + 1) / 2).into_bytes()
                }
                b'm' => {
                    is_num = true;
                    format!("{:o}", st.mode & 0o7777).into_bytes()
                }
                b'M' => format_mode_string(st.mode).to_vec(),
                b'n' => {
                    is_num = true;
                    format!("{}", st.nlink).into_bytes()
                }
                b'U' => {
                    is_num = true;
                    format!("{}", st.uid).into_bytes()
                }
                b'u' => lookup_passwd_by_uid(&ctx.passwd, st.uid)
                    .map(|r| r.name.to_vec())
                    .unwrap_or_else(|| format!("{}", st.uid).into_bytes()),
                b'G' => {
                    is_num = true;
                    format!("{}", st.gid).into_bytes()
                }
                b'g' => lookup_group_by_gid(&ctx.group_db, st.gid)
                    .map(|r| r.to_vec())
                    .unwrap_or_else(|| format!("{}", st.gid).into_bytes()),
                b'D' => {
                    is_num = true;
                    format!("{}", st.dev).into_bytes()
                }
                b'F' => b"ext2/ext3".to_vec(),
                b'l' => {
                    if (st.mode & 0o170000) == 0o120000 {
                        sys.readlink(path).unwrap_or_default()
                    } else {
                        Vec::new()
                    }
                }
                b'y' => alloc::vec![mode_to_type_char(st.mode)],
                b'Y' => {
                    let ch = if (st.mode & 0o170000) == 0o120000 {
                        resolve_type_y(sys, path, true)
                    } else {
                        mode_to_type_char(st.mode)
                    };
                    alloc::vec![ch]
                }
                b'a' => format_find_time_char(st.atime_sec, st.atime_nsec, b'c'),
                b'c' => format_find_time_char(st.ctime_sec, st.ctime_nsec, b'c'),
                b't' => format_find_time_char(st.mtime_sec, st.mtime_nsec, b'c'),
                b'A' | b'C' | b'T' | b'B' => {
                    let sub = if i < fmt.len() {
                        let c = fmt[i];
                        i += 1;
                        c
                    } else {
                        b'c'
                    };
                    let (sec, nsec) = match spec {
                        b'A' => (st.atime_sec, st.atime_nsec),
                        b'C' => (st.ctime_sec, st.ctime_nsec),
                        b'B' => (st.btime_sec.unwrap_or(st.mtime_sec), st.btime_nsec),
                        _ => (st.mtime_sec, st.mtime_nsec),
                    };
                    format_find_time_char(sec, nsec, sub)
                }
                b'Z' => Vec::new(),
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

fn format_ls_line(sys: &dyn Sys, ctx: &FindCtx, path: &[u8], st: &FileStat) -> Vec<u8> {
    let mode_str = format_mode_string(st.mode);
    let user = lookup_passwd_by_uid(&ctx.passwd, st.uid)
        .map(|r| String::from_utf8_lossy(r.name).into_owned())
        .unwrap_or_else(|| format!("{}", st.uid));
    let group = lookup_group_by_gid(&ctx.group_db, st.gid)
        .map(|r| String::from_utf8_lossy(r).into_owned())
        .unwrap_or_else(|| format!("{}", st.gid));
    let kb = (st.blocks_512 + 1) / 2;
    let (y, m, d, hh, mm, _) = unix_to_ymd_hms_utc(st.mtime_sec);
    let mon = String::from_utf8_lossy(MONTH_ABBR[(m as usize).saturating_sub(1).min(11)]);
    let _ = y;
    let mut line = format!(
        "{:>9} {:>4} {} {:>3} {:<8} {:<8} {:>8} {} {:2} {:02}:{:02} ",
        st.ino,
        kb,
        String::from_utf8_lossy(&mode_str),
        st.nlink,
        user,
        group,
        st.size,
        mon,
        d,
        hh,
        mm
    )
    .into_bytes();
    line.extend_from_slice(path);
    if (st.mode & 0o170000) == 0o120000 {
        if let Ok(tgt) = sys.readlink(path) {
            line.extend_from_slice(b" -> ");
            line.extend_from_slice(&tgt);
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

fn run_find_child(sys: &mut dyn Sys, argv: &[Vec<u8>], cwd: Option<&[u8]>) -> TimeoutOutcome {
    let refs: Vec<&[u8]> = argv.iter().map(|v| v.as_slice()).collect();
    if let Some(dir) = cwd {
        match sys.fork_exec_stdio(&argv[0], &refs, None, None, false, false, Some(dir)) {
            Ok((rc, _, _)) => return TimeoutOutcome::Exited { timed_out: false, code: rc },
            Err(38) => {
                // Fallback for MockSys which does not override fork_exec_stdio
            }
            Err(e) => return TimeoutOutcome::ExecFailed(e),
        }
    }
    sys.run_with_timeout(&argv[0], &refs, None, None, 15, true, None, None)
}

fn flush_exec_batch(sys: &mut dyn Sys, ctx: &mut FindCtx, batch_id: usize) {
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

fn flush_all_exec_batches(sys: &mut dyn Sys, ctx: &mut FindCtx) {
    for id in 0..ctx.exec_batches.len() {
        flush_exec_batch(sys, ctx, id);
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_find_expr(
    sys: &mut dyn Sys,
    ctx: &mut FindCtx,
    expr: &FindExpr,
    path: &[u8],
    root: &[u8],
    depth: usize,
    st: &FileStat,
    follow_effective: bool,
) -> bool {
    if ctx.quit {
        return false;
    }
    match expr {
        FindExpr::True => true,
        FindExpr::False => false,
        FindExpr::Not(e) => !eval_find_expr(sys, ctx, e, path, root, depth, st, follow_effective),
        FindExpr::And(a, b) => {
            eval_find_expr(sys, ctx, a, path, root, depth, st, follow_effective)
                && !ctx.quit
                && eval_find_expr(sys, ctx, b, path, root, depth, st, follow_effective)
        }
        FindExpr::Or(a, b) => {
            eval_find_expr(sys, ctx, a, path, root, depth, st, follow_effective)
                || (!ctx.quit
                    && eval_find_expr(sys, ctx, b, path, root, depth, st, follow_effective))
        }
        FindExpr::Comma(a, b) => {
            let _ = eval_find_expr(sys, ctx, a, path, root, depth, st, follow_effective);
            if ctx.quit {
                return false;
            }
            eval_find_expr(sys, ctx, b, path, root, depth, st, follow_effective)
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
            if (st.mode & 0o170000) == 0o040000 {
                sys.rmdir(path).is_ok()
            } else {
                sys.unlink(path).is_ok()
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
                let p_low: Vec<u8> = pat.iter().map(|b| b.to_ascii_lowercase()).collect();
                let b_low: Vec<u8> = base.iter().map(|b| b.to_ascii_lowercase()).collect();
                fnmatch_noflags(&p_low, &b_low)
            } else {
                fnmatch_noflags(pat, base)
            }
        }
        FindExpr::PathPat { pat, icase } => {
            if *icase {
                let p_low: Vec<u8> = pat.iter().map(|b| b.to_ascii_lowercase()).collect();
                let s_low: Vec<u8> = path.iter().map(|b| b.to_ascii_lowercase()).collect();
                fnmatch_noflags(&p_low, &s_low)
            } else {
                fnmatch_noflags(pat, path)
            }
        }
        FindExpr::LName { pat, icase } => {
            if (st.mode & 0o170000) != 0o120000 {
                return false;
            }
            let Ok(tgt) = sys.readlink(path) else {
                return false;
            };
            if *icase {
                let p_low: Vec<u8> = pat.iter().map(|b| b.to_ascii_lowercase()).collect();
                let t_low: Vec<u8> = tgt.iter().map(|b| b.to_ascii_lowercase()).collect();
                fnmatch_noflags(&p_low, &t_low)
            } else {
                fnmatch_noflags(pat, &tgt)
            }
        }
        FindExpr::Regex(re) => {
            matches!(re.match_anchored_expr(path), Some((end, _)) if end == path.len())
        }
        FindExpr::Type(mask) => {
            let tc = mode_to_type_char(st.mode);
            type_char_bit(tc).is_some_and(|b| (mask & b) != 0)
        }
        FindExpr::XType(mask) => {
            let ystat_follow = !follow_effective;
            let x_st = match sys.stat(path, ystat_follow) {
                Ok(s) => s,
                Err(_) if ystat_follow => *st,
                Err(_) => return false,
            };
            let tc = mode_to_type_char(x_st.mode);
            type_char_bit(tc).is_some_and(|b| (mask & b) != 0)
        }
        FindExpr::Empty => {
            let fmt = st.mode & 0o170000;
            if fmt == 0o100000 {
                st.size == 0
            } else if fmt == 0o040000 {
                sys.read_dir(path)
                    .map(|e| e.iter().all(|(n, _)| n == b"." || n == b".."))
                    .unwrap_or(false)
            } else {
                false
            }
        }
        FindExpr::Access(mode) => sys.euidaccess(path, *mode).is_ok(),
        FindExpr::Size { cmp, val, unit } => {
            let sz = st.size.max(0) as u64;
            let units = if *unit == 1 {
                sz
            } else {
                sz.saturating_add(*unit - 1) / *unit
            };
            cmp_u64(units, *val, *cmp)
        }
        FindExpr::Perm { kind, file_bits, dir_bits } => {
            let is_dir = (st.mode & 0o170000) == 0o040000;
            let mask = if is_dir { *dir_bits } else { *file_bits };
            let fmode = st.mode & 0o7777;
            match kind {
                PermKind::Exact => fmode == mask,
                PermKind::AtLeast => (fmode & mask) == mask,
                PermKind::Any => mask == 0 || (fmode & mask) != 0,
            }
        }
        FindExpr::Num { field, cmp, val } => {
            let actual = match field {
                NumField::Inum => st.ino,
                NumField::Links => st.nlink,
                NumField::Uid => u64::from(st.uid),
                NumField::Gid => u64::from(st.gid),
            };
            cmp_u64(actual, *val, *cmp)
        }
        FindExpr::NoUser => lookup_passwd_by_uid(&ctx.passwd, st.uid).is_none(),
        FindExpr::NoGroup => lookup_group_by_gid(&ctx.group_db, st.gid).is_none(),
        FindExpr::SameFile { dev, ino } => st.dev == *dev && st.ino == *ino,
        FindExpr::TimeCmp { field, cmp, ref_sec, ref_nsec, window } => {
            let (ts_sec, ts_nsec) = match field {
                Some(TimeField::Atime) => (st.atime_sec, st.atime_nsec),
                Some(TimeField::Ctime) => (st.ctime_sec, st.ctime_nsec),
                Some(TimeField::Mtime) => (st.mtime_sec, st.mtime_nsec),
                Some(TimeField::Btime) => (st.btime_sec.unwrap_or(st.mtime_sec), st.btime_nsec),
                None => {
                    // -used: delta = ctime - atime
                    if cmp_ts(st.atime_sec, st.atime_nsec, st.ctime_sec, st.ctime_nsec)
                        == core::cmp::Ordering::Less
                    {
                        return false;
                    }
                    let mut d_sec = st.ctime_sec - st.atime_sec;
                    let mut d_nsec = st.ctime_nsec - st.atime_nsec;
                    if d_nsec < 0 {
                        d_nsec += NSEC_PER_SEC;
                        d_sec -= 1;
                    }
                    (d_sec, d_nsec)
                }
            };
            match cmp {
                CmpKind::Gt => {
                    cmp_ts(ts_sec, ts_nsec, *ref_sec, *ref_nsec) == core::cmp::Ordering::Greater
                }
                CmpKind::Lt => {
                    cmp_ts(ts_sec, ts_nsec, *ref_sec, *ref_nsec) == core::cmp::Ordering::Less
                }
                CmpKind::Eq => {
                    let delta = (ts_sec - *ref_sec) as f64 + ((ts_nsec - *ref_nsec) as f64) / 1.0e9;
                    delta > 0.0 && delta <= (*window as f64)
                }
            }
        }
        FindExpr::Newer { field, ref_sec, ref_nsec } => {
            let (ts_sec, ts_nsec) = match field {
                TimeField::Atime => (st.atime_sec, st.atime_nsec),
                TimeField::Ctime => (st.ctime_sec, st.ctime_nsec),
                TimeField::Mtime => (st.mtime_sec, st.mtime_nsec),
                TimeField::Btime => (st.btime_sec.unwrap_or(st.mtime_sec), st.btime_nsec),
            };
            cmp_ts(ts_sec, ts_nsec, *ref_sec, *ref_nsec) == core::cmp::Ordering::Greater
        }
        FindExpr::Print { nul, file } => {
            let mut line = path.to_vec();
            line.push(if *nul { 0 } else { b'\n' });
            ctx.emit_to_target(sys, *file, &line);
            true
        }
        FindExpr::Printf { fmt, file } => {
            let (rendered, stop_c) =
                format_printf(sys, ctx, fmt, path, root, depth, st);
            ctx.emit_to_target(sys, *file, &rendered);
            if stop_c && *file == OutTarget::Stdout {
                ctx.flush_stdout_buf(sys);
            }
            true
        }
        FindExpr::Ls { file } => {
            let line = format_ls_line(sys, ctx, path, st);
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
                    let too_big = !b.pending_paths.is_empty()
                        && b.pending_bytes + arg_val.len() + 1 > 65_536;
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
    sys: &mut dyn Sys,
    ctx: &mut FindCtx,
    path: &[u8],
    root: &[u8],
    depth: usize,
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
    let st = match sys.stat(path, follow_effective) {
        Ok(s) => s,
        Err(e) => {
            if follow_effective && (e == 2 || e == 20) {
                if let Ok(lst) = sys.stat(path, false) {
                    lst
                } else {
                    if !(depth > 0 && ctx.opts.ignore_readdir_race && e == 2) {
                        let msg = format!(
                            "{}: `{}': No such file or directory\n",
                            String::from_utf8_lossy(&ctx.prog),
                            String::from_utf8_lossy(path)
                        );
                        ctx.err_msg(sys, msg.as_bytes());
                    }
                    return;
                }
            } else if follow_effective && e == 40 {
                let msg = format!(
                    "{}: `{}': Too many levels of symbolic links\n",
                    String::from_utf8_lossy(&ctx.prog),
                    String::from_utf8_lossy(path)
                );
                ctx.err_msg(sys, msg.as_bytes());
                return;
            } else {
                if !(depth > 0 && ctx.opts.ignore_readdir_race && e == 2) {
                    let msg = format!(
                        "{}: `{}': No such file or directory\n",
                        String::from_utf8_lossy(&ctx.prog),
                        String::from_utf8_lossy(path)
                    );
                    ctx.err_msg(sys, msg.as_bytes());
                }
                return;
            }
        }
    };

    let is_dir = (st.mode & 0o170000) == 0o040000;
    let effective_root_dev = root_dev.or(Some(st.dev));
    if is_dir && ctx.opts.xdev {
        if let Some(rd) = root_dev {
            if st.dev != rd {
                return;
            }
        }
    }

    let is_symlink = follow_effective && matches!(sys.lstat_kind(path), Ok(FileKind::Symlink));
    let loop_detected = is_dir
        && follow_effective
        && (is_symlink || (st.dev, st.ino) != (1, 1))
        && ancestors.contains(&(st.dev, st.ino));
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
        eval_find_expr(sys, ctx, expr, path, root, depth, &st, follow_effective);
    }
    if ctx.quit {
        return;
    }
    let can_descend = ctx.opts.maxdepth.map(|m| depth < m).unwrap_or(true) && !ctx.pruned;
    if is_dir && can_descend {
        ancestors.push((st.dev, st.ino));
        match sys.read_dir(path) {
            Ok(entries) => {
                for (name, _) in entries {
                    if ctx.quit {
                        break;
                    }
                    if name == b"." || name == b".." {
                        continue;
                    }
                    let mut child = path.to_vec();
                    if !child.ends_with(b"/") {
                        child.push(b'/');
                    }
                    child.extend_from_slice(&name);
                    walk_find(sys, ctx, &child, root, depth + 1, expr, ancestors, effective_root_dev);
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
        ancestors.pop();
    }
    if !ctx.quit && max_ok && ctx.opts.depth_first && min_ok {
        eval_find_expr(sys, ctx, expr, path, root, depth, &st, follow_effective);
    }
}

pub fn run_find(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"find");
    let mut i = 1usize;
    let mut follow_mode = FollowMode::Never;
    while i < args.len() {
        let a = args[i];
        match a {
            b"-L" => follow_mode = FollowMode::Always,
            b"-P" => follow_mode = FollowMode::Never,
            b"-H" => follow_mode = FollowMode::CommandLine,
            b"-D" => {
                if i + 1 >= args.len() {
                    let msg = format!(
                        "{}: Missing argument after the -D option.\n",
                        String::from_utf8_lossy(prog)
                    );
                    emit_stderr(sys, msg.as_bytes());
                    return 1;
                }
                if args[i + 1] == b"help" {
                    let _ = write_stdout_checked(
                        sys,
                        prog,
                        b"Valid arguments for -D:\nexec, opt, rates, search, stat, time, tree, all, help\n",
                        1,
                    );
                    return finish_stdout(sys, prog, 0, 1);
                }
                i += 1;
            }
            b"--" => {
                i += 1;
                break;
            }
            b"--help" => {
                if let Err(c) = write_stdout_checked(sys, prog, FIND_HELP, 1) {
                    return c;
                }
                return finish_stdout(sys, prog, 0, 1);
            }
            b"--version" => {
                if let Err(c) = write_stdout_checked(sys, prog, FIND_VERSION, 1) {
                    return c;
                }
                return finish_stdout(sys, prog, 0, 1);
            }
            _ if a.starts_with(b"-O") => {}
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

    let (now_sec, now_nsec) = sys
        .clock_realtime_timespec()
        .unwrap_or_else(|_| (sys.clock_realtime_sec().unwrap_or(0), 0));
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
        passwd: sys.read_file(b"/etc/passwd").unwrap_or_default(),
        group_db: sys.read_file(b"/etc/group").unwrap_or_default(),
        prog: prog.to_vec(),
    };

    let mut pos = 0usize;
    let expr = if i < args.len() {
        match parse_find_expr(sys, &args[i..], &mut pos, &mut ctx) {
            Ok(e) => {
                if !e.has_side_effect() {
                    FindExpr::And(
                        Box::new(e),
                        Box::new(FindExpr::Print { nul: false, file: OutTarget::Stdout }),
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
        FindExpr::Print { nul: false, file: OutTarget::Stdout }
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
                if st_f.dev == st_in.dev && st_f.ino == st_in.ino && st_f.ino != 0 {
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
            match read_all_stdin(sys) {
                Ok(d) => d,
                Err(_) => return 1,
            }
        } else {
            match sys.read_file(f0) {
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

    let mut ancestors = Vec::new();
    for root in &roots {
        if ctx.quit {
            break;
        }
        walk_find(sys, &mut ctx, root, root, 0, &expr, &mut ancestors, None);
    }
    flush_all_exec_batches(sys, &mut ctx);
    ctx.flush_all_out_files(sys);
    finish_stdout(sys, prog, ctx.exit_status, 1)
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

fn emit_xargs_excl_warn(sys: &mut dyn Sys, prev: XargsExcl, next: XargsExcl) {
    let msg = format!(
        "xargs: warning: options {} and {} are mutually exclusive, ignoring previous {} value\n",
        prev.long_name(),
        next.pair_name(),
        prev.long_name()
    );
    emit_stderr(sys, msg.as_bytes());
}

fn set_xargs_max_args(
    sys: &mut dyn Sys,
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
    sys: &mut dyn Sys,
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
    sys: &mut dyn Sys,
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

enum XargsReader {
    Stdin { eof: bool },
    Buf { data: Vec<u8>, pos: usize },
}

impl XargsReader {
    fn next_byte(&mut self, sys: &mut dyn Sys) -> Option<u8> {
        match self {
            XargsReader::Stdin { eof } => {
                if *eof {
                    return None;
                }
                let mut b = [0u8; 1];
                match sys.read_stdin(&mut b) {
                    Ok(1) => Some(b[0]),
                    _ => {
                        *eof = true;
                        None
                    }
                }
            }
            XargsReader::Buf { data, pos } => {
                if *pos < data.len() {
                    let b = data[*pos];
                    *pos += 1;
                    Some(b)
                } else {
                    None
                }
            }
        }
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
    reader: &mut XargsReader,
    sys: &mut dyn Sys,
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
        let Some(c) = reader.next_byte(sys) else {
            *eof_reached = true;
            if matches!(state, LineState::Quote(_)) {
                let q = if let LineState::Quote(qc) = state { qc } else { b'\'' };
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
    reader: &mut XargsReader,
    sys: &mut dyn Sys,
    delim: u8,
    eof_reached: &mut bool,
    lineno: &mut usize,
) -> Option<Vec<u8>> {
    if *eof_reached {
        return None;
    }
    let mut buf = Vec::new();
    loop {
        let Some(c) = reader.next_byte(sys) else {
            *eof_reached = true;
            if buf.is_empty() {
                return None;
            }
            *lineno += 1;
            return Some(buf);
        };
        if c == delim {
            *lineno += 1;
            return Some(buf);
        }
        buf.push(c);
    }
}

fn xargs_cmd_bytes(cmd: &[Vec<u8>]) -> usize {
    cmd.iter().map(|a| a.len() + 1).sum()
}

struct XargsRunner {
    trace: bool,
    interactive: bool,
    locale: LocaleKind,
    stdin_devnull: bool,
    max_procs: usize,
    running: Vec<(i32, Vec<u8>)>,
    status: i32,
}

impl XargsRunner {
    fn handle_outcome(
        sys: &mut dyn Sys,
        cmd0: &[u8],
        outcome: TimeoutOutcome,
        status: &mut i32,
    ) -> Option<i32> {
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
            TimeoutOutcome::Exited { code: code @ (126 | 127), .. } => {
                let msg = format!("{}: cannot execute\n", String::from_utf8_lossy(cmd0));
                emit_stderr(sys, msg.as_bytes());
                Some(code)
            }
            TimeoutOutcome::Exited { .. } => {
                *status = 123;
                None
            }
            TimeoutOutcome::Signaled { sig, .. } => {
                let msg = format!(
                    "{}: terminated by signal {sig}\n",
                    String::from_utf8_lossy(cmd0)
                );
                emit_stderr(sys, msg.as_bytes());
                Some(125)
            }
            TimeoutOutcome::ExecFailed(e) => {
                let rc = if e == 2 { 127 } else { 126 };
                let msg = format!("{}: cannot execute\n", String::from_utf8_lossy(cmd0));
                emit_stderr(sys, msg.as_bytes());
                Some(rc)
            }
            TimeoutOutcome::ForkFailed(_) | TimeoutOutcome::WaitFailed(_) => {
                *status = 123;
                None
            }
        }
    }

    fn reap_one(&mut self, sys: &mut dyn Sys, nohang: bool) -> Result<bool, i32> {
        match sys.wait_any_child(nohang) {
            Ok(Some((pid, outcome))) => {
                let cmd0 = if let Some(idx) = self.running.iter().position(|(p, _)| *p == pid) {
                    self.running.swap_remove(idx).1
                } else if !self.running.is_empty() {
                    self.running.swap_remove(0).1
                } else {
                    b"xargs".to_vec()
                };
                if let Some(fatal) = Self::handle_outcome(sys, &cmd0, outcome, &mut self.status) {
                    return Err(fatal);
                }
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(38) => Err(38),
            Err(_) => {
                self.running.clear();
                Ok(false)
            }
        }
    }

    fn drain_nonblocking(&mut self, sys: &mut dyn Sys) -> Result<(), i32> {
        while !self.running.is_empty() {
            match self.reap_one(sys, true) {
                Ok(true) => continue,
                Ok(false) | Err(38) => break,
                Err(fatal) => return Err(fatal),
            }
        }
        Ok(())
    }

    fn finish(mut self, sys: &mut dyn Sys) -> Result<i32, i32> {
        while !self.running.is_empty() {
            if !self.reap_one(sys, false)? {
                break;
            }
        }
        Ok(self.status)
    }

    fn finish_with_fatal(mut self, sys: &mut dyn Sys, fatal: i32) -> i32 {
        while !self.running.is_empty() {
            match self.reap_one(sys, false) {
                Ok(true) => continue,
                _ => break,
            }
        }
        fatal
    }

    fn submit(&mut self, sys: &mut dyn Sys, cmd: &[Vec<u8>]) -> Option<i32> {
        if self.interactive || self.max_procs == 1 {
            if let Err(fatal) = self.drain_all_before_sync(sys) {
                return Some(fatal);
            }
            return xargs_exec_one(
                sys,
                cmd,
                self.trace,
                self.interactive,
                self.locale,
                &mut self.status,
            );
        }

        if let Err(fatal) = self.drain_nonblocking(sys) {
            return Some(fatal);
        }
        while self.max_procs > 0 && self.running.len() >= self.max_procs {
            match self.reap_one(sys, false) {
                Ok(true) => {}
                Ok(false) => break,
                Err(38) => break,
                Err(fatal) => return Some(fatal),
            }
        }

        if self.trace {
            let mut line = Vec::new();
            for (idx, a) in cmd.iter().enumerate() {
                if idx > 0 {
                    line.push(b' ');
                }
                line.extend_from_slice(&quote_with_style(a, QuotingStyle::ShellEscape, self.locale));
            }
            line.push(b'\n');
            emit_stderr(sys, &line);
        }

        let refs: Vec<&[u8]> = cmd.iter().map(|v| v.as_slice()).collect();
        match sys.spawn_exec(&cmd[0], &refs, self.stdin_devnull) {
            Ok(pid) => {
                self.running.push((pid, cmd[0].clone()));
                None
            }
            Err(38) => xargs_exec_one(sys, cmd, false, false, self.locale, &mut self.status),
            Err(e) => {
                let rc = if e == 2 { 127 } else { 126 };
                let msg = format!("{}: cannot execute\n", String::from_utf8_lossy(&cmd[0]));
                emit_stderr(sys, msg.as_bytes());
                Some(rc)
            }
        }
    }

    fn drain_all_before_sync(&mut self, sys: &mut dyn Sys) -> Result<(), i32> {
        while !self.running.is_empty() {
            if !self.reap_one(sys, false)? {
                break;
            }
        }
        Ok(())
    }
}

fn xargs_exec_one(
    sys: &mut dyn Sys,
    cmd: &[Vec<u8>],
    trace: bool,
    interactive: bool,
    locale: LocaleKind,
    status: &mut i32,
) -> Option<i32> {
    if trace || interactive {
        let mut line = Vec::new();
        for (idx, a) in cmd.iter().enumerate() {
            if idx > 0 {
                line.push(b' ');
            }
            line.extend_from_slice(&quote_with_style(a, QuotingStyle::ShellEscape, locale));
        }
        if interactive {
            line.extend_from_slice(b"?...");
            emit_stderr(sys, &line);
            let run_it = if let Ok(fd) = sys.open_file_read(b"/dev/tty") {
                let mut ans = [0u8; 64];
                let n = sys.read_fd(fd, &mut ans).unwrap_or(0);
                let _ = sys.close_fd(fd);
                n > 0 && matches!(ans[0], b'y' | b'Y')
            } else {
                false
            };
            if !run_it {
                return None;
            }
        } else {
            line.push(b'\n');
            emit_stderr(sys, &line);
        }
    }
    let refs: Vec<&[u8]> = cmd.iter().map(|v| v.as_slice()).collect();
    // Prefer fork_exec_stdio so a signal-killed child does not re-raise its signal onto xargs.
    match sys.fork_exec_stdio(&cmd[0], &refs, None, None, false, false, None) {
        Ok((0, _, _)) => return None,
        Ok((255, _, _)) => {
            let msg = format!(
                "{}: exited with status 255; aborting\n",
                String::from_utf8_lossy(&cmd[0])
            );
            emit_stderr(sys, msg.as_bytes());
            return Some(124);
        }
        Ok((code, _, _)) if code > 128 => {
            let sig = code - 128;
            let msg = format!(
                "{}: terminated by signal {sig}\n",
                String::from_utf8_lossy(&cmd[0])
            );
            emit_stderr(sys, msg.as_bytes());
            return Some(125);
        }
        Ok((code @ (126 | 127), _, _)) => {
            let msg = format!(
                "{}: cannot execute\n",
                String::from_utf8_lossy(&cmd[0])
            );
            emit_stderr(sys, msg.as_bytes());
            return Some(code);
        }
        Ok((_, _, _)) => {
            *status = 123;
            return None;
        }
        Err(38) => {}
        Err(e) => {
            let rc = if e == 2 { 127 } else { 126 };
            let msg = format!(
                "{}: cannot execute\n",
                String::from_utf8_lossy(&cmd[0])
            );
            emit_stderr(sys, msg.as_bytes());
            return Some(rc);
        }
    }
    match sys.run_with_timeout(&cmd[0], &refs, None, None, 15, true, None, None) {
        TimeoutOutcome::Exited { code: 0, .. } => None,
        TimeoutOutcome::Exited { code: 255, .. } => {
            let msg = format!(
                "{}: exited with status 255; aborting\n",
                String::from_utf8_lossy(&cmd[0])
            );
            emit_stderr(sys, msg.as_bytes());
            Some(124)
        }
        TimeoutOutcome::Exited { .. } => {
            *status = 123;
            None
        }
        TimeoutOutcome::Signaled { sig, .. } => {
            let msg = format!(
                "{}: terminated by signal {sig}\n",
                String::from_utf8_lossy(&cmd[0])
            );
            emit_stderr(sys, msg.as_bytes());
            Some(125)
        }
        TimeoutOutcome::ExecFailed(e) => {
            let rc = if e == 2 { 127 } else { 126 };
            let msg = format!(
                "{}: cannot execute\n",
                String::from_utf8_lossy(&cmd[0])
            );
            emit_stderr(sys, msg.as_bytes());
            Some(rc)
        }
        _ => Some(126),
    }
}

pub fn run_xargs(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"xargs");
    let locale = current_locale(sys);
    let mut null_mode = false;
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
    let mut i = 1usize;

    fn parse_err(sys: &mut dyn Sys, opt: &[u8]) -> i32 {
        let mut msg = b"xargs: unrecognized option '".to_vec();
        msg.extend_from_slice(opt);
        msg.extend_from_slice(b"'\nTry 'xargs --help' for more information.\n");
        emit_stderr(sys, &msg);
        1
    }
    fn missing_arg(sys: &mut dyn Sys, opt: &[u8]) -> i32 {
        let mut msg = b"xargs: option '".to_vec();
        msg.extend_from_slice(opt);
        msg.extend_from_slice(b"' requires an argument\nTry 'xargs --help' for more information.\n");
        emit_stderr(sys, &msg);
        1
    }

    while i < args.len() {
        let a = args[i];
        if a == b"--" {
            i += 1;
            break;
        }
        if a == b"--help" {
            if let Err(c) = write_stdout_checked(sys, prog, XARGS_HELP, 1) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 1);
        }
        if a == b"--version" {
            if let Err(c) = write_stdout_checked(sys, prog, XARGS_VERSION, 1) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 1);
        }
        if a == b"-0" || a == b"--null" {
            null_mode = true;
        } else if a == b"-r" || a == b"--no-run-if-empty" {
            no_run_empty = true;
        } else if a == b"-t" || a == b"--verbose" {
            trace = true;
        } else if a == b"-p" || a == b"--interactive" {
            interactive = true;
            trace = true;
        } else if a == b"-x" || a == b"--exit" {
            exit_if_too_big = true;
        } else if a == b"-o" || a == b"--open-tty" {
            // accepted
        } else if a == b"--show-limits" {
            show_limits = true;
        } else if a == b"--process-slot-var" {
            if i + 1 < args.len() {
                i += 1;
            } else {
                return missing_arg(sys, a);
            }
        } else if a.starts_with(b"--process-slot-var=") {
            // accepted
        } else if a == b"-a" || a == b"--arg-file" || a.starts_with(b"--arg-file=") {
            let val = if let Some(v) = a.strip_prefix(b"--arg-file=") {
                v
            } else if i + 1 < args.len() {
                i += 1;
                args[i]
            } else {
                return missing_arg(sys, a);
            };
            arg_file = Some(val.to_vec());
        } else if a == b"-E" {
            if i + 1 < args.len() {
                i += 1;
                eof_str = Some(args[i].to_vec());
            } else {
                return missing_arg(sys, a);
            }
        } else if a.starts_with(b"-E") {
            eof_str = Some(a[2..].to_vec());
        } else if a == b"--eof" {
            eof_str = None;
        } else if let Some(v) = a.strip_prefix(b"--eof=") {
            eof_str = if v.is_empty() { None } else { Some(v.to_vec()) };
        } else if a == b"-d" || a == b"--delimiter" || a.starts_with(b"--delimiter=") {
            let val = if let Some(v) = a.strip_prefix(b"--delimiter=") {
                v
            } else if i + 1 < args.len() {
                i += 1;
                args[i]
            } else {
                return missing_arg(sys, a);
            };
            if val == b"\\n" {
                delim = Some(b'\n');
            } else if val == b"\\t" {
                delim = Some(b'\t');
            } else if val == b"\\0" {
                delim = Some(0);
            } else if !val.is_empty() {
                delim = Some(val[0]);
            }
        } else if a == b"-n" || a == b"--max-args" || a.starts_with(b"--max-args=") {
            let val = if let Some(v) = a.strip_prefix(b"--max-args=") {
                v
            } else if i + 1 < args.len() {
                i += 1;
                args[i]
            } else {
                return missing_arg(sys, a);
            };
            let Some(n) = core::str::from_utf8(val).ok().and_then(|s| s.parse::<usize>().ok()).filter(|&n| n > 0) else {
                emit_stderr(sys, b"xargs: invalid number for -n\n");
                return 1;
            };
            set_xargs_max_args(sys, n, &mut max_args, &mut max_lines, &mut replace_str);
        } else if a == b"-L" {
            if i + 1 >= args.len() {
                return missing_arg(sys, a);
            }
            i += 1;
            let Some(n) = core::str::from_utf8(args[i]).ok().and_then(|s| s.parse::<usize>().ok()).filter(|&n| n > 0) else {
                emit_stderr(sys, b"xargs: invalid number for -L\n");
                return 1;
            };
            set_xargs_max_lines(sys, n, &mut max_args, &mut max_lines, &mut replace_str);
        } else if a == b"--max-lines" {
            set_xargs_max_lines(sys, 1, &mut max_args, &mut max_lines, &mut replace_str);
        } else if let Some(val) = a.strip_prefix(b"--max-lines=") {
            let n = if val.is_empty() {
                1
            } else {
                let Some(n) = core::str::from_utf8(val).ok().and_then(|s| s.parse::<usize>().ok()).filter(|&n| n > 0) else {
                    emit_stderr(sys, b"xargs: invalid number for --max-lines\n");
                    return 1;
                };
                n
            };
            set_xargs_max_lines(sys, n, &mut max_args, &mut max_lines, &mut replace_str);
        } else if a == b"-s" || a == b"--max-chars" || a.starts_with(b"--max-chars=") {
            let val = if let Some(v) = a.strip_prefix(b"--max-chars=") {
                v
            } else if i + 1 < args.len() {
                i += 1;
                args[i]
            } else {
                return missing_arg(sys, a);
            };
            let Some(n) = core::str::from_utf8(val).ok().and_then(|s| s.parse::<usize>().ok()).filter(|&n| n > 0) else {
                emit_stderr(sys, b"xargs: value for -s option should be >= 1\n");
                return 1;
            };
            max_chars = Some(n);
        } else if a == b"-P" || a == b"--max-procs" || a.starts_with(b"--max-procs=") {
            let val = if let Some(v) = a.strip_prefix(b"--max-procs=") {
                v
            } else if i + 1 < args.len() {
                i += 1;
                args[i]
            } else {
                return missing_arg(sys, a);
            };
            let Some(p) = core::str::from_utf8(val).ok().and_then(|s| s.parse::<usize>().ok()) else {
                emit_stderr(sys, b"xargs: invalid number for -P\n");
                return 1;
            };
            max_procs = Some(p);
        } else if a == b"-I" {
            if i + 1 < args.len() {
                i += 1;
                set_xargs_replace(sys, args[i].to_vec(), &mut max_args, &mut max_lines, &mut replace_str);
            } else {
                return missing_arg(sys, a);
            }
        } else if a == b"--replace" {
            set_xargs_replace(sys, b"{}".to_vec(), &mut max_args, &mut max_lines, &mut replace_str);
        } else if let Some(v) = a.strip_prefix(b"--replace=") {
            let val = if v.is_empty() { b"{}".to_vec() } else { v.to_vec() };
            set_xargs_replace(sys, val, &mut max_args, &mut max_lines, &mut replace_str);
        } else if a.starts_with(b"--") {
            return parse_err(sys, a);
        } else if a.starts_with(b"-") && a.len() > 1 {
            let mut k = 1usize;
            while k < a.len() {
                let ch = a[k];
                match ch {
                    b'0' => null_mode = true,
                    b'r' => no_run_empty = true,
                    b't' => trace = true,
                    b'p' => {
                        interactive = true;
                        trace = true;
                    }
                    b'x' => exit_if_too_big = true,
                    b'o' => open_tty = true,
                    b'e' => {
                        eof_str = if k + 1 < a.len() { Some(a[k + 1..].to_vec()) } else { None };
                        break;
                    }
                    b'i' => {
                        let v = if k + 1 < a.len() { &a[k + 1..] } else { b"{}" };
                        let val = if v.is_empty() { b"{}".to_vec() } else { v.to_vec() };
                        set_xargs_replace(sys, val, &mut max_args, &mut max_lines, &mut replace_str);
                        break;
                    }
                    b'l' => {
                        let v = if k + 1 < a.len() { &a[k + 1..] } else { b"1" };
                        let Some(n) = core::str::from_utf8(v).ok().and_then(|s| s.parse::<usize>().ok()).filter(|&n| n > 0) else {
                            emit_stderr(sys, b"xargs: invalid number for -l\n");
                            return 1;
                        };
                        set_xargs_max_lines(sys, n, &mut max_args, &mut max_lines, &mut replace_str);
                        break;
                    }
                    b'd' | b'n' | b'L' | b'I' | b's' | b'P' | b'a' => {
                        let val = if k + 1 < a.len() {
                            &a[k + 1..]
                        } else if i + 1 < args.len() {
                            i += 1;
                            args[i]
                        } else {
                            return missing_arg(sys, a);
                        };
                        match ch {
                            b'd' => {
                                if !val.is_empty() {
                                    delim = Some(val[0]);
                                }
                            }
                            b'n' => {
                                let Some(n) = core::str::from_utf8(val).ok().and_then(|s| s.parse::<usize>().ok()).filter(|&n| n > 0) else {
                                    emit_stderr(sys, b"xargs: invalid number for -n\n");
                                    return 1;
                                };
                                set_xargs_max_args(sys, n, &mut max_args, &mut max_lines, &mut replace_str);
                            }
                            b'L' => {
                                let Some(n) = core::str::from_utf8(val).ok().and_then(|s| s.parse::<usize>().ok()).filter(|&n| n > 0) else {
                                    emit_stderr(sys, b"xargs: invalid number for -L\n");
                                    return 1;
                                };
                                set_xargs_max_lines(sys, n, &mut max_args, &mut max_lines, &mut replace_str);
                            }
                            b'I' => {
                                set_xargs_replace(sys, val.to_vec(), &mut max_args, &mut max_lines, &mut replace_str);
                            }
                            b's' => {
                                let Some(n) = core::str::from_utf8(val).ok().and_then(|s| s.parse::<usize>().ok()).filter(|&n| n > 0) else {
                                    emit_stderr(sys, b"xargs: value for -s option should be >= 1\n");
                                    return 1;
                                };
                                max_chars = Some(n);
                            }
                            b'a' => arg_file = Some(val.to_vec()),
                            b'P' => {
                                let Some(p) = core::str::from_utf8(val).ok().and_then(|s| s.parse::<usize>().ok()) else {
                                    emit_stderr(sys, b"xargs: invalid number for -P\n");
                                    return 1;
                                };
                                max_procs = Some(p);
                            }
                            _ => {}
                        }
                        break;
                    }
                    _ => return parse_err(sys, a),
                }
                k += 1;
            }
        } else {
            break;
        }
        i += 1;
    }

    if show_limits {
        let msg = format!(
            "Your environment variables take up 0 bytes\n\
             POSIX upper limit on argument length (this system): 2095104\n\
             POSIX smallest allowable upper limit on argument length (all systems): 4096\n\
             Maximum length of command we could actually use: 2091008\n\
             Size of command buffer we are actually using: {}\n",
            max_chars.unwrap_or(131072)
        );
        emit_stderr(sys, msg.as_bytes());
    }

    let cmd: Vec<Vec<u8>> = if i < args.len() {
        args[i..].iter().map(|s| s.to_vec()).collect()
    } else {
        alloc::vec![b"echo".to_vec()]
    };

    let mut reader = match arg_file {
        Some(ref pf) if pf.as_slice() != b"-" => match sys.read_file(pf) {
            Ok(d) => XargsReader::Buf { data: d, pos: 0 },
            Err(_) => return 1,
        },
        _ => XargsReader::Stdin { eof: false },
    };

    let raw_delim = if null_mode { Some(0) } else { delim };
    let mut eof_reached = false;
    let mut lineno = 0usize;
    let mut first_on_line = true;
    let mut nul_warned = false;
    let char_limit = max_chars.unwrap_or(131_072);

    if max_procs.is_some() {
        // GNU xargs catches SIGUSR1/SIGUSR2 when -P is given so they are non-fatal.
        sys.ignore_signal(10);
        sys.ignore_signal(12);
    }

    let mut runner = XargsRunner {
        trace,
        interactive,
        locale,
        stdin_devnull: !open_tty && arg_file.is_none(),
        max_procs: max_procs.unwrap_or(1),
        running: Vec::new(),
        status: 0,
    };

    let base_bytes = xargs_cmd_bytes(&cmd);

    if let Some(ref rep) = replace_str {
        loop {
            let line_opt = if let Some(d) = raw_delim {
                read_xargs_delim_token(&mut reader, sys, d, &mut eof_reached, &mut lineno)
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
        return finish_stdout(sys, prog, status, 1);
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
            read_xargs_delim_token(&mut reader, sys, d, &mut eof_reached, &mut lineno)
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

        let over_lines = batch_items > 0
            && max_lines.is_some_and(|ml| prev_lineno - batch_lines_start >= ml);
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
    finish_stdout(sys, prog, status, 1)
}

const DEFAULT_LOCATE_DB: &[u8] = b"/var/cache/locate/locatedb";

const LOCATE_SPECS: [OptSpec<'static>; 24] = [
    OptSpec { long: "database", short: Some(b'd'), arg_kind: OptArgKind::Required, val: b'd' as i32 },
    OptSpec { long: "existing", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
    OptSpec { long: "non-existing", short: Some(b'E'), arg_kind: OptArgKind::None, val: b'E' as i32 },
    OptSpec { long: "ignore-case", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
    OptSpec { long: "all", short: Some(b'A'), arg_kind: OptArgKind::None, val: b'A' as i32 },
    OptSpec { long: "null", short: Some(b'0'), arg_kind: OptArgKind::None, val: b'0' as i32 },
    OptSpec { long: "count", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "wholename", short: Some(b'w'), arg_kind: OptArgKind::None, val: b'w' as i32 },
    OptSpec { long: "wholepath", short: None, arg_kind: OptArgKind::None, val: b'w' as i32 },
    OptSpec { long: "basename", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "print", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
    OptSpec { long: "stdio", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "mmap", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
    OptSpec { long: "limit", short: Some(b'l'), arg_kind: OptArgKind::Required, val: b'l' as i32 },
    OptSpec { long: "regex", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "regexp", short: None, arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "regextype", short: None, arg_kind: OptArgKind::Required, val: 256 },
    OptSpec { long: "statistics", short: Some(b'S'), arg_kind: OptArgKind::None, val: b'S' as i32 },
    OptSpec { long: "follow", short: Some(b'L'), arg_kind: OptArgKind::None, val: b'L' as i32 },
    OptSpec { long: "nofollow", short: Some(b'P'), arg_kind: OptArgKind::None, val: b'P' as i32 },
    OptSpec { long: "", short: Some(b'H'), arg_kind: OptArgKind::None, val: b'H' as i32 },
    OptSpec { long: "max-database-age", short: None, arg_kind: OptArgKind::Required, val: 257 },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExistenceCheck {
    Either,
    Existing,
    NonExisting,
}

fn parse_locate_regextype(name: &[u8]) -> Option<RegexSyntax> {
    match name {
        b"findutils-default" | b"emacs" => Some(RegexSyntax::GnuDefault),
        b"ed" | b"grep" | b"posix-basic" | b"posix-minimal-basic" | b"sed" => {
            Some(RegexSyntax::PosixBasic)
        }
        b"gnu-awk" | b"posix-awk" | b"awk" | b"posix-egrep" | b"egrep" | b"posix-extended" => {
            Some(RegexSyntax::PosixExtended)
        }
        _ => None,
    }
}

fn decode_old_locate_db(data: &[u8]) -> Option<(&'static str, Vec<Vec<u8>>)> {
    if data.len() < 257 {
        return None;
    }
    let mut bigram1 = [0u8; 128];
    let mut bigram2 = [0u8; 128];
    for i in 0..128 {
        bigram1[i] = data[i * 2];
        bigram2[i] = data[i * 2 + 1];
    }
    let mut entries = Vec::new();
    let mut prev: Vec<u8> = Vec::new();
    let mut count: isize = 0;
    let mut pos = 256usize;
    let mut c = data[pos];
    pos += 1;
    let mut swapped: Option<bool> = None;

    while pos <= data.len() {
        if c == 30 {
            if pos + 4 > data.len() {
                break;
            }
            count -= 14;
            let raw = [data[pos], data[pos + 1], data[pos + 2], data[pos + 3]];
            pos += 4;
            let native = i32::from_ne_bytes(raw);
            let sw = i32::from_ne_bytes([raw[3], raw[2], raw[1], raw[0]]);
            let maxval = (prev.len() as isize - count) as i32;
            let word = match swapped {
                Some(true) => sw,
                Some(false) => native,
                None => {
                    if native <= maxval && native >= -(count as i32) {
                        if sw > maxval || sw < -(count as i32) {
                            swapped = Some(false);
                        }
                        native
                    } else if sw <= maxval && sw >= -(count as i32) {
                        swapped = Some(true);
                        sw
                    } else {
                        native
                    }
                }
            };
            count += word as isize;
        } else {
            count += (c as isize) - 14;
        }
        if count < 0 {
            return None;
        }
        let prefix_len = (count as usize).min(prev.len());
        let mut cur = prev[..prefix_len].to_vec();
        let mut next_c: Option<u8> = None;
        while pos < data.len() {
            let b = data[pos];
            pos += 1;
            if b <= 30 {
                next_c = Some(b);
                break;
            }
            if b < 0x80 {
                cur.push(b);
            } else {
                let idx = usize::from(b & 0x7f);
                cur.push(bigram1[idx]);
                cur.push(bigram2[idx]);
            }
        }
        prev = cur.clone();
        entries.push(cur);
        match next_c {
            Some(nc) => c = nc,
            None => break,
        }
    }
    Some(("old", entries))
}

fn decode_locate_db(data: &[u8]) -> Option<(&'static str, Vec<Vec<u8>>)> {
    let mut entries = Vec::new();
    let (fmt_name, mut pos, first_raw) = if data.starts_with(b"\0LOCATE02\0") {
        ("GNU LOCATE02", 10usize, false)
    } else if data.len() >= 2 && data[1] == 0 && data[0].is_ascii_digit() {
        if data[0] > b'1' {
            return None;
        }
        ("slocate", 2usize, true)
    } else {
        return decode_old_locate_db(data);
    };

    let mut prev: Vec<u8> = Vec::new();
    let mut count: isize = 0;
    let mut first = first_raw;
    while pos < data.len() {
        let diff: isize = if first {
            first = false;
            0
        } else {
            let c = data[pos];
            pos += 1;
            if c == 0x80 {
                if pos + 2 > data.len() {
                    break;
                }
                let d = locate02_escape_unpack(data[pos], data[pos + 1]) as isize;
                pos += 2;
                d
            } else {
                (c as i8) as isize
            }
        };
        count += diff;
        let prefix_len = count.max(0) as usize;
        let start = pos;
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        let mut cur = prev[..prefix_len.min(prev.len())].to_vec();
        cur.extend_from_slice(&data[start..pos]);
        if pos < data.len() {
            pos += 1;
        }
        prev = cur.clone();
        entries.push(cur);
    }
    Some((fmt_name, entries))
}

fn lowercase_bytes_locale(bytes: &[u8], locale: LocaleKind) -> Vec<u8> {
    if locale == LocaleKind::Utf8 {
        if let Ok(s) = core::str::from_utf8(bytes) {
            let mut out = Vec::with_capacity(bytes.len());
            for ch in s.chars() {
                for lc in ch.to_lowercase() {
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(lc.encode_utf8(&mut buf).as_bytes());
                }
            }
            return out;
        }
    }
    bytes.iter().map(|b| b.to_ascii_lowercase()).collect()
}

fn locate_match_pattern(
    pat: &[u8],
    compiled_re: Option<&CompiledRegex>,
    hay: &[u8],
    icase: bool,
    locale: LocaleKind,
) -> bool {
    if let Some(re) = compiled_re {
        return re.has_match(hay);
    }
    let has_glob = pat.iter().any(|&c| matches!(c, b'*' | b'?' | b'[' | b'\\'));
    if has_glob {
        if icase {
            let p_low = lowercase_bytes_locale(pat, locale);
            let h_low = lowercase_bytes_locale(hay, locale);
            fnmatch_noflags(&p_low, &h_low)
        } else {
            fnmatch_noflags(pat, hay)
        }
    } else if icase {
        if pat.is_empty() {
            return true;
        }
        let pat_l = lowercase_bytes_locale(pat, locale);
        let hay_l = lowercase_bytes_locale(hay, locale);
        hay_l.windows(pat_l.len()).any(|w| w == pat_l.as_slice())
    } else {
        pat.is_empty() || hay.windows(pat.len()).any(|w| w == pat)
    }
}

pub fn run_locate(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"locate");
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        prog,
        &args[1..],
        &LOCATE_SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut icase = false;
    let mut basename_only = false;
    let mut regex_mode = false;
    let mut regex_syntax = RegexSyntax::GnuDefault;
    let mut count_only = false;
    let mut force_print = false;
    let mut stats = false;
    let mut op_and = false;
    let mut follow_symlinks = true;
    let mut existence = ExistenceCheck::Either;
    let mut limit: Option<usize> = None;
    let mut nul_sep = false;
    let mut max_db_age_days: u64 = 8;
    let mut user_db_spec: Option<Vec<u8>> = None;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => {
                if let Err(c) = write_stdout_checked(sys, prog, LOCATE_HELP, 1) {
                    return c;
                }
                return finish_stdout(sys, prog, 0, 1);
            }
            OptEvent::Version => {
                if let Err(c) = write_stdout_checked(sys, prog, LOCATE_VERSION, 1) {
                    return c;
                }
                return finish_stdout(sys, prog, 0, 1);
            }
            OptEvent::Option { val, arg } => match val {
                104 => {
                    if let Err(c) = write_stdout_checked(sys, prog, LOCATE_HELP, 1) {
                        return c;
                    }
                    return finish_stdout(sys, prog, 0, 1);
                }
                118 => {
                    if let Err(c) = write_stdout_checked(sys, prog, LOCATE_VERSION, 1) {
                        return c;
                    }
                    return finish_stdout(sys, prog, 0, 1);
                }
                100 => user_db_spec = Some(arg.unwrap_or(b"").to_vec()),
                101 => existence = ExistenceCheck::Existing,
                69 => existence = ExistenceCheck::NonExisting,
                105 => icase = true,
                65 => op_and = true,
                48 => nul_sep = true,
                99 => count_only = true,
                119 => basename_only = false,
                98 => basename_only = true,
                112 => force_print = true,
                115 | 109 => {}
                108 => {
                    let s = arg.unwrap_or(b"");
                    let Some(n) = core::str::from_utf8(s).ok().and_then(|v| v.parse::<usize>().ok()) else {
                        let msg = format!(
                            "{}: invalid argument '{}' for '--limit'\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(s)
                        );
                        emit_stderr(sys, msg.as_bytes());
                        return 1;
                    };
                    limit = Some(n);
                }
                114 => regex_mode = true,
                256 => {
                    let s = arg.unwrap_or(b"");
                    let Some(syn) = parse_locate_regextype(s) else {
                        let msg = format!(
                            "{}: Unknown regular expression type '{}'.\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(s)
                        );
                        emit_stderr(sys, msg.as_bytes());
                        return 1;
                    };
                    regex_syntax = syn;
                }
                83 => stats = true,
                76 => follow_symlinks = true,
                80 | 72 => follow_symlinks = false,
                257 => {
                    let s = arg.unwrap_or(b"");
                    if s.is_empty() {
                        emit_stderr(
                            sys,
                            b"locate: The argument for option --max-database-age must not be empty\n",
                        );
                        return 1;
                    }
                    let Some(days) = core::str::from_utf8(s).ok().and_then(|v| v.parse::<u64>().ok()) else {
                        let msg = format!(
                            "{}: Invalid argument '{}' for option --max-database-age\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(s)
                        );
                        emit_stderr(sys, msg.as_bytes());
                        return 1;
                    };
                    max_db_age_days = days;
                }
                _ => {}
            },
        }
    }

    let patterns = parsed.operands;
    if stats && patterns.is_empty() {
        limit = None;
    } else if !stats && !count_only && patterns.is_empty() {
        emit_stderr(sys, b"locate: pattern argument expected\n");
        emit_stderr(sys, LOCATE_HELP);
        return 1;
    }

    let db_spec = user_db_spec.or_else(|| sys.env_var(b"LOCATE_PATH"));
    let mut db_paths: Vec<Vec<u8>> = Vec::new();
    if let Some(spec) = db_spec {
        for part in spec.split(|&b| b == b':') {
            if part.is_empty() || part == b"." {
                db_paths.push(DEFAULT_LOCATE_DB.to_vec());
            } else {
                db_paths.push(part.to_vec());
            }
        }
    } else {
        db_paths.push(DEFAULT_LOCATE_DB.to_vec());
    }

    let mut compiled_res: Vec<CompiledRegex> = Vec::new();
    if regex_mode {
        for pat in &patterns {
            match compile_regex_icase(pat, regex_syntax, icase) {
                Ok(r) => compiled_res.push(r),
                Err(e) => {
                    let mut msg = prog.to_vec();
                    msg.extend_from_slice(b": ");
                    msg.extend_from_slice(e);
                    msg.push(b'\n');
                    emit_stderr(sys, &msg);
                    return 1;
                }
            }
        }
    }

    let should_print = force_print || (!count_only && !stats);
    let filtered = !patterns.is_empty() || existence != ExistenceCheck::Either;
    let mut matched = 0usize;
    let mut out = Vec::new();
    let mut did_stdin = false;

    'outer: for db in db_paths {
        if limit.is_some_and(|lim| matched >= lim) {
            break;
        }
        let (db_label, data) = if db.as_slice() == b"-" {
            if did_stdin {
                emit_stderr(
                    sys,
                    b"locate: warning: the locate database can only be read from stdin once.\n",
                );
                break;
            }
            did_stdin = true;
            let Ok(d) = read_all_stdin(sys) else {
                break;
            };
            (b"<stdin>".to_vec(), d)
        } else {
            if let (Ok(now), Ok(st)) = (sys.clock_realtime_sec(), sys.stat(&db, true)) {
                if now > st.mtime_sec {
                    let age_secs = (now - st.mtime_sec) as f64;
                    let warn_secs = (max_db_age_days as f64) * 86400.0;
                    if age_secs > warn_secs {
                        let msg = format!(
                            "{}: warning: database `{}' is more than {} days old (actual age is {:.1} days)\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(&db),
                            max_db_age_days,
                            age_secs / 86400.0
                        );
                        emit_stderr(sys, msg.as_bytes());
                    }
                }
            }
            let Ok(d) = sys.read_file(&db) else {
                continue;
            };
            (db, d)
        };

        let Some((fmt_name, entries)) = decode_locate_db(&data) else {
            continue;
        };
        if stats {
            out.extend_from_slice(
                format!(
                    "Database {} is in the {fmt_name} format.\n",
                    String::from_utf8_lossy(&db_label)
                )
                .as_bytes(),
            );
        }

        let mut db_count = 0usize;
        let mut db_total_len = 0usize;
        let mut db_ws = 0usize;
        let mut db_nl = 0usize;
        let mut db_hb = 0usize;

        for entry in entries {
            if limit.is_some_and(|lim| matched >= lim) {
                break 'outer;
            }
            let hay = if basename_only {
                entry.rsplit(|&b| b == b'/').next().unwrap_or(entry.as_slice())
            } else {
                entry.as_slice()
            };
            let pat_ok = if patterns.is_empty() {
                true
            } else if op_and {
                patterns.iter().enumerate().all(|(idx, pat)| {
                    locate_match_pattern(pat, compiled_res.get(idx), hay, icase, locale)
                })
            } else {
                patterns.iter().enumerate().any(|(idx, pat)| {
                    locate_match_pattern(pat, compiled_res.get(idx), hay, icase, locale)
                })
            };
            if !pat_ok {
                continue;
            }
            let exist_ok = match existence {
                ExistenceCheck::Either => true,
                ExistenceCheck::Existing => sys.stat(&entry, follow_symlinks).is_ok(),
                ExistenceCheck::NonExisting => sys.stat(&entry, follow_symlinks).is_err(),
            };
            if !exist_ok {
                continue;
            }
            if stats {
                db_count += 1;
                db_total_len += entry.len();
                let mut has_ws = false;
                let mut has_nl = false;
                let mut has_hb = false;
                for &b in &entry {
                    if (b & 0x80) != 0 {
                        has_hb = true;
                    }
                    if b == b'\n' {
                        has_nl = true;
                        has_ws = true;
                    } else if b.is_ascii_whitespace() {
                        has_ws = true;
                    }
                }
                if has_ws {
                    db_ws += 1;
                }
                if has_nl {
                    db_nl += 1;
                }
                if has_hb {
                    db_hb += 1;
                }
            }
            matched += 1;
            if should_print {
                out.extend_from_slice(&entry);
                out.push(if nul_sep { 0 } else { b'\n' });
            }
        }

        if stats {
            let db_size = data.len();
            let unit = if db_size == 1 { "byte" } else { "bytes" };
            let label_kind = if filtered {
                "Matching Filenames"
            } else {
                "All Filenames"
            };
            out.extend_from_slice(
                format!(
                    "Locate database size: {db_size} {unit}\n\
                     {label_kind}: {db_count}\n\
                     File names have a cumulative length of {db_total_len} bytes.\n\
                     Of those file names,\n\
                     \n\t{db_ws} contain whitespace, \
                     \n\t{db_nl} contain newline characters, \
                     \n\tand {db_hb} contain characters with the high bit set.\n"
                )
                .as_bytes(),
            );
            if patterns.is_empty() {
                if filtered {
                    out.extend_from_slice(
                        b"Some filenames may have been filtered out, so we cannot compute the compression ratio.\n",
                    );
                } else if db_total_len > 0 {
                    let ratio = 100.0 * ((db_total_len as f64) - (db_size as f64))
                        / (db_total_len as f64);
                    out.extend_from_slice(
                        format!("Compression ratio {ratio:.2}% (higher is better)\n").as_bytes(),
                    );
                } else {
                    out.extend_from_slice(b"Compression ratio is undefined\n");
                }
            }
            out.push(b'\n');
        }
    }

    if count_only {
        out.extend_from_slice(format!("{matched}\n").as_bytes());
    }
    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }
    }
    let exit_ok = matched > 0 || limit == Some(0) || stats;
    finish_stdout(sys, prog, i32::from(!exit_ok), 1)
}

fn expand_updatedb_glob(sys: &dyn Sys, pat: &[u8]) -> Vec<Vec<u8>> {
    if sys.lstat_kind(pat).is_ok() || !pat.iter().any(|&b| matches!(b, b'*' | b'?' | b'[')) {
        return alloc::vec![pat.to_vec()];
    }
    let (dir, base_pat) = if let Some(sl) = pat.iter().rposition(|&b| b == b'/') {
        let d = if sl == 0 { b"/" } else { &pat[..sl] };
        (d, &pat[sl + 1..])
    } else {
        (b".".as_slice(), pat)
    };
    let Ok(entries) = sys.read_dir(dir) else {
        return Vec::new();
    };
    let mut matches = Vec::new();
    for (name, _) in entries {
        if name == b"." || name == b".." {
            continue;
        }
        if !base_pat.starts_with(b".") && name.starts_with(b".") {
            continue;
        }
        if fnmatch_noflags(base_pat, &name) {
            let mut full = if dir == b"." {
                Vec::new()
            } else {
                let mut v = dir.to_vec();
                if !v.ends_with(b"/") {
                    v.push(b'/');
                }
                v
            };
            full.extend_from_slice(&name);
            matches.push(full);
        }
    }
    matches.sort();
    matches
}

fn walk_updatedb(sys: &dyn Sys, path: &[u8], prune: &[Vec<u8>], list: &mut Vec<Vec<u8>>) {
    if prune.iter().any(|p| p == path) {
        return;
    }
    let Ok(kind) = sys.lstat_kind(path) else {
        return;
    };
    list.push(path.to_vec());
    if kind == FileKind::Dir {
        if let Ok(entries) = sys.read_dir(path) {
            for (name, _) in entries {
                if name == b"." || name == b".." {
                    continue;
                }
                let mut child = path.to_vec();
                if !child.ends_with(b"/") {
                    child.push(b'/');
                }
                child.extend_from_slice(&name);
                walk_updatedb(sys, &child, prune, list);
            }
        }
    }
}

pub fn run_updatedb(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"updatedb");
    let mut localpaths: Vec<Vec<u8>> = alloc::vec![b"/".to_vec()];
    let mut netpaths: Vec<Vec<u8>> = Vec::new();
    let mut prunepaths: Vec<Vec<u8>> = Vec::new();
    let mut output_path: Vec<u8> = b"/var/cache/locate/locatedb".to_vec();
    let mut slocate_fmt = false;
    let mut changecwd: Option<Vec<u8>> = None;

    let mut idx = 1usize;
    while idx < args.len() {
        let a = args[idx];
        idx += 1;
        if a == b"--help" {
            let text = String::from_utf8_lossy(UPDATEDB_HELP).replacen(
                "Usage: updatedb ",
                &format!("Usage: {} ", String::from_utf8_lossy(prog)),
                1,
            );
            if let Err(c) = write_stdout_checked(sys, prog, text.as_bytes(), 1) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 1);
        }
        if a == b"--version" {
            if let Err(c) = write_stdout_checked(sys, prog, UPDATEDB_VERSION, 1) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 1);
        }
        let split_opt = |name: &[u8]| -> Option<Vec<u8>> {
            if let Some(rest) = a.strip_prefix(name) {
                if let Some(v) = rest.strip_prefix(b"=") {
                    return Some(v.to_vec());
                }
            }
            None
        };
        let take_opt = |name: &[u8], i: &mut usize| -> Option<Result<Vec<u8>, ()>> {
            if let Some(v) = split_opt(name) {
                return Some(Ok(v));
            }
            if a == name {
                if *i < args.len() {
                    let v = args[*i].to_vec();
                    *i += 1;
                    return Some(Ok(v));
                }
                return Some(Err(()));
            }
            None
        };
        if let Some(res) = take_opt(b"--localpaths", &mut idx) {
            let Ok(v) = res else { return 1; };
            localpaths = v
                .split(|&b| b == b' ')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_vec())
                .collect();
        } else if let Some(res) = take_opt(b"--netpaths", &mut idx) {
            let Ok(v) = res else { return 1; };
            netpaths = v
                .split(|&b| b == b' ')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_vec())
                .collect();
        } else if let Some(res) = take_opt(b"--prunepaths", &mut idx) {
            let Ok(v) = res else { return 1; };
            prunepaths = v
                .split(|&b| b == b' ')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_vec())
                .collect();
        } else if let Some(res) = take_opt(b"--output", &mut idx) {
            let Ok(v) = res else { return 1; };
            output_path = v;
        } else if let Some(res) = take_opt(b"--changecwd", &mut idx) {
            let Ok(v) = res else { return 1; };
            changecwd = Some(v);
        } else if let Some(res) = take_opt(b"--dbformat", &mut idx) {
            let Ok(v) = res else { return 1; };
            if v.is_empty() || v == b"LOCATE02" {
                slocate_fmt = false;
            } else if v == b"slocate" {
                slocate_fmt = true;
            } else {
                let msg = format!(
                    "Unsupported locate database format {}: Supported formats are:\nLOCATE02, slocate\n",
                    String::from_utf8_lossy(&v)
                );
                emit_stderr(sys, msg.as_bytes());
                return 1;
            }
        } else if let Some(res) = take_opt(b"--findoptions", &mut idx)
            .or_else(|| take_opt(b"--prunefs", &mut idx))
            .or_else(|| take_opt(b"--localuser", &mut idx))
            .or_else(|| take_opt(b"--netuser", &mut idx))
        {
            if res.is_err() {
                return 1;
            }
        } else if a.starts_with(b"-") {
            let mut msg = b"updatedb: invalid option ".to_vec();
            msg.extend_from_slice(a);
            msg.extend_from_slice(b"\nTry '");
            msg.extend_from_slice(prog);
            msg.extend_from_slice(b" --help' for more information.\n");
            emit_stderr(sys, &msg);
            return 1;
        }
    }

    if let Some(ref dir) = changecwd {
        let _ = sys.chdir(dir);
    }

    let mut entries = Vec::new();
    for raw_root in localpaths.into_iter().chain(netpaths.into_iter()) {
        for root in expand_updatedb_glob(sys, &raw_root) {
            walk_updatedb(sys, &root, &prunepaths, &mut entries);
        }
    }
    entries.sort();
    entries.dedup();

    let mut db = if slocate_fmt {
        b"0\0".to_vec()
    } else {
        b"\0LOCATE02\0".to_vec()
    };
    let mut prev: Vec<u8> = Vec::new();
    let mut prev_count: isize = 0;
    let mut first = slocate_fmt;
    for path in entries {
        let prefix = prev
            .iter()
            .zip(path.iter())
            .take_while(|(x, y)| x == y)
            .count();
        if first {
            first = false;
            prev_count = 0;
        } else {
            let diff = (prefix as isize) - prev_count;
            prev_count = prefix as isize;
            let diff16 = diff as i16;
            if locate02_is_single_byte(diff16) {
                db.push((diff16 as i8) as u8);
            } else {
                db.push(0x80);
                db.push(locate02_escape_hi(diff16));
                db.push(locate02_escape_lo(diff16));
            }
        }
        db.extend_from_slice(&path[prefix..]);
        db.push(0);
        prev = path;
    }

    match sys.open_create_mode(&output_path, 0o644, true, false) {
        Ok(fd) => {
            let wr = sys.write_fd(fd, &db);
            let _ = sys.close_fd(fd);
            if wr.is_err() {
                return 1;
            }
        }
        Err(_) => return 1,
    }
    0
}

pub fn run_find_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_find(sys, &argv)
}

pub fn run_xargs_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_xargs(sys, &argv)
}

pub fn run_locate_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_locate(sys, &argv)
}

pub fn run_updatedb_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_updatedb(sys, &argv)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use rustbox_sys::mock::MockSys;

    fn make_tree() -> MockSys {
        let mut sys = MockSys::default();
        sys.dirs.push(b"root".to_vec());
        sys.dirs.push(b"root/sub".to_vec());
        sys.files.insert(b"root/a.txt".to_vec(), b"hello".to_vec());
        sys.files.insert(b"root/sub/b.log".to_vec(), vec![0u8; 513]);
        sys.files.insert(b"root/sub/empty".to_vec(), Vec::new());
        sys.stats.insert(
            b"root/a.txt".to_vec(),
            FileStat {
                dev: 1,
                ino: 101,
                nlink: 1,
                mode: 0o100644,
                uid: 1000,
                gid: 1000,
                size: 5,
                blocks_512: 2,
                atime_sec: 1_700_000_000,
                mtime_sec: 1_700_000_000,
                ctime_sec: 1_700_000_000,
                ..Default::default()
            },
        );
        sys.stats.insert(
            b"root/sub/b.log".to_vec(),
            FileStat {
                dev: 1,
                ino: 102,
                nlink: 2,
                mode: 0o100755,
                uid: 1000,
                gid: 1000,
                size: 513,
                blocks_512: 2,
                atime_sec: 1_700_864_000,
                mtime_sec: 1_700_000_000,
                ctime_sec: 1_700_000_000,
                ..Default::default()
            },
        );
        sys.now_sec = 1_700_000_100;
        sys
    }

    #[test]
    fn find_exec_plus_and_quit_and_prune() {
        let mut sys = make_tree();
        sys.timeout_outcome = Some(TimeoutOutcome::Exited { timed_out: false, code: 0 });
        let rc = run_find(&mut sys, &[b"find", b"root", b"-exec", b"true", b"{}", b"+", b"-printf", b"%p\\n", b"-quit"]);
        assert_eq!(rc, 0);
        assert_eq!(sys.stdout, b"root\n");

        let mut sys_fail = make_tree();
        sys_fail.timeout_outcome = Some(TimeoutOutcome::Exited { timed_out: false, code: 1 });
        let rc_fail = run_find(&mut sys_fail, &[b"find", b"root", b"-exec", b"false", b"{}", b"+", b"-printf", b"ok\\n", b"-quit"]);
        assert_eq!(rc_fail, 1);
        assert_eq!(sys_fail.stdout, b"ok\n");

        let mut sys_prune = make_tree();
        let rc_p = run_find(&mut sys_prune, &[b"find", b"root", b"-name", b"sub", b"-prune", b"-o", b"-print"]);
        assert_eq!(rc_p, 0);
        let out = String::from_utf8_lossy(&sys_prune.stdout);
        assert!(out.contains("root\n"));
        assert!(out.contains("root/a.txt\n"));
        assert!(!out.contains("b.log"));
    }

    #[test]
    fn find_perm_size_samefile_inum_regex_printf() {
        let mut sys = make_tree();
        let rc = run_find(
            &mut sys,
            &[
                b"find",
                b"root",
                b"-type",
                b"f",
                b"-perm",
                b"/100",
                b"-size",
                b"+1",
                b"-samefile",
                b"root/sub/b.log",
                b"-inum",
                b"102",
                b"-regex",
                b"root/sub/b\\.log",
                b"-printf",
                b"%h/%f:%i:%s\\n",
            ],
        );
        assert_eq!(rc, 0);
        assert_eq!(sys.stdout, b"root/sub/b.log:102:513\n");
    }

    #[test]
    fn find_rejects_bad_exec_plus_and_empty_parens_and_printf_reserved() {
        let mut sys = make_tree();
        assert_eq!(run_find(&mut sys, &[b"find", b"root", b"-exec", b"echo", b"FOO{}", b"+"]), 1);
        assert_eq!(run_find(&mut sys, &[b"find", b"root", b"(", b")"]), 1);
        assert_eq!(run_find(&mut sys, &[b"find", b"root", b"-printf", b"%("]), 1);
        assert_eq!(run_find(&mut sys, &[b"find", b"root", b"-printf", b"%"]), 1);
        assert_eq!(run_find(&mut sys, &[b"find", b"-D"]), 1);
    }

    #[test]
    fn find_comma_path_and_fprint_stdout() {
        let mut sys = make_tree();
        sys.dirs.push(b",".to_vec());
        let rc = run_find(&mut sys, &[b"find", b",", b"-fprint0", b"/dev/stdout"]);
        assert_eq!(rc, 0);
        assert_eq!(sys.stdout, b",\0");
    }

    #[test]
    fn xargs_null_lines_quoting_and_exit_codes() {
        let mut sys = MockSys::default();
        sys.stdin = b"1\x0c2\n".to_vec();
        sys.timeout_outcome = Some(TimeoutOutcome::Exited { timed_out: false, code: 0 });
        let rc = run_xargs(&mut sys, &[b"xargs", b"-t", b"echo"]);
        assert_eq!(rc, 0);
        assert_eq!(sys.stderr, b"echo '1'$'\\f''2'\n");

        let mut sys_q = MockSys::default();
        sys_q.stdin = b"'unmatched\n".to_vec();
        assert_eq!(run_xargs(&mut sys_q, &[b"xargs"]), 1);

        let mut sys_255 = MockSys::default();
        sys_255.stdin = b"a\n".to_vec();
        sys_255.timeout_outcome = Some(TimeoutOutcome::Exited { timed_out: false, code: 255 });
        assert_eq!(run_xargs(&mut sys_255, &[b"xargs"]), 124);

        let mut sys_enoent = MockSys::default();
        sys_enoent.stdin = b"a\n".to_vec();
        sys_enoent.timeout_outcome = Some(TimeoutOutcome::ExecFailed(2));
        assert_eq!(run_xargs(&mut sys_enoent, &[b"xargs", b"missing"]), 127);
    }

    #[test]
    fn locate_old_format_and_utf8_icase_and_updatedb_slocate() {
        let mut db = vec![b' '; 256];
        db[0] = b'/';
        db[1] = b't';
        db.push(14); // count=0
        db.push(0x80); // bigram "/t"
        db.extend_from_slice(b"mp");
        db.push(14 + 4); // count=4 ("/tmp")
        db.extend_from_slice(b"/a");
        let parsed = decode_locate_db(&db).expect("old db");
        assert_eq!(parsed.0, "old");
        assert_eq!(parsed.1, vec![b"/tmp".to_vec(), b"/tmp/a".to_vec()]);

        assert!(locate_match_pattern(
            "testé".as_bytes(),
            None,
            "testÉ".as_bytes(),
            true,
            LocaleKind::Utf8
        ));

        let mut sys = MockSys::default();
        sys.dirs.push(b"tmp".to_vec());
        sys.dirs.push(b"tmp/subdir".to_vec());
        sys.files.insert(b"tmp/subdia".to_vec(), Vec::new());
        sys.files.insert(b"tmp/subdir/fred".to_vec(), Vec::new());
        let rc = run_updatedb(
            &mut sys,
            &[
                b"updatedb",
                b"--changecwd=.",
                b"--output=tmp/locatedb",
                b"--dbformat=slocate",
                b"--localpaths=tmp/subdi*",
            ],
        );
        assert_eq!(rc, 0);
        let rc2 = run_locate(&mut sys, &[b"locate", b"--database=tmp/locatedb", b"-e", b"subdi"]);
        assert_eq!(rc2, 0);
        assert_eq!(sys.stdout, b"tmp/subdia\ntmp/subdir\ntmp/subdir/fred\n");
    }

    #[test]
    fn find_perm_symbolic_used_newer_execdir_and_xtype() {
        let mut sys = make_tree();
        sys.symlinks.insert(b"root/link_a".to_vec(), b"a.txt".to_vec());
        sys.symlinks.insert(b"root/broken".to_vec(), b"missing".to_vec());
        sys.stats.insert(
            b"root/link_a".to_vec(),
            FileStat {
                dev: 1,
                ino: 103,
                nlink: 1,
                mode: 0o120777,
                ..Default::default()
            },
        );
        sys.stats.insert(
            b"root/broken".to_vec(),
            FileStat {
                dev: 1,
                ino: 104,
                nlink: 1,
                mode: 0o120777,
                ..Default::default()
            },
        );
        let rc = run_find(
            &mut sys,
            &[
                b"find",
                b"root",
                b"-perm",
                b"-u+w,a+X",
                b"-used",
                b"+5",
                b"-printf",
                b"%p\n",
            ],
        );
        assert_eq!(rc, 0);
        assert_eq!(sys.stdout, b"root/sub/b.log\n");

        sys.stdout.clear();
        let rc_l = run_find(&mut sys, &[b"find", b"root", b"-lname", b"a.txt"]);
        assert_eq!(rc_l, 0);
        assert_eq!(sys.stdout, b"root/link_a\n");

        sys.stdout.clear();
        sys.timeout_outcome = Some(TimeoutOutcome::Exited { timed_out: false, code: 0 });
        let rc_ed = run_find(
            &mut sys,
            &[b"find", b"root", b"-name", b"a.txt", b"-execdir", b"echo", b"saw {}", b";"],
        );
        assert_eq!(rc_ed, 0);
    }

    #[test]
    fn find_printf_y_and_y_upper_symlinks() {
        let mut sys = MockSys::default();
        sys.symlinks.insert(b"tmp/LINK".to_vec(), b"/etc/passwd".to_vec());
        sys.symlinks.insert(b"tmp/BROKEN".to_vec(), b"/NOSUCHFILE".to_vec());
        sys.stats.insert(
            b"tmp/BROKEN".to_vec(),
            FileStat {
                dev: 1,
                ino: 201,
                nlink: 1,
                mode: 0o120777,
                ..Default::default()
            },
        );
        // Simulate broken symlink: stat(..., false) returns symlink, and %Y checks target.
        let st_broken = sys.stats.get(b"tmp/BROKEN".as_slice()).copied().unwrap();
        let ctx = FindCtx {
            opts: FindOpts {
                mindepth: None,
                maxdepth: None,
                depth_first: false,
                follow_mode: FollowMode::Always,
                daystart: false,
                warn: false,
                xdev: false,
                ignore_readdir_race: false,
                regex_syntax: RegexSyntax::GnuDefault,
                files0_from: None,
                has_ok_action: false,
            },
            out_files: Vec::new(),
            exec_batches: Vec::new(),
            stdout_buf: Vec::new(),
            exit_status: 0,
            quit: false,
            pruned: false,
            saw_expr: false,
            now_sec: 1_700_000_000,
            now_nsec: 0,
            cur_day_start_sec: 1_700_000_000 - DAY_SECS,
            cur_day_start_nsec: 0,
            passwd: Vec::new(),
            group_db: Vec::new(),
            prog: b"find".to_vec(),
        };
        let (out, _) = format_printf(&sys, &ctx, b"%y %d %p\\n", b"tmp/BROKEN", b"tmp/BROKEN", 0, &st_broken);
        assert_eq!(out, b"l 0 tmp/BROKEN\n");

        // Regular file (already followed via -L/-follow) prints 'f' for both %y and %Y.
        let st_file = FileStat {
            dev: 1,
            ino: 202,
            nlink: 1,
            mode: 0o100644,
            ..Default::default()
        };
        let (out_f, _) = format_printf(&sys, &ctx, b"%y %Y\\n", b"tmp/LINK", b"tmp/LINK", 0, &st_file);
        assert_eq!(out_f, b"f f\n");

        // Unfollowed symlink with missing target prints 'l' for %y and 'N' for %Y.
        let mut sys2 = MockSys::default();
        sys2.symlinks.insert(b"tmp/DANGLE".to_vec(), b"ENOENT".to_vec());
        sys2.stats.insert(
            b"tmp/DANGLE".to_vec(),
            FileStat {
                dev: 1,
                ino: 203,
                nlink: 1,
                mode: 0o120777,
                ..Default::default()
            },
        );
        // Remove stats entry so MockSys::stat returns Err(2) (ENOENT) while lstat_kind returns Symlink.
        sys2.stats.remove(b"tmp/DANGLE".as_slice());
        let (out_d, _) = format_printf(&sys2, &ctx, b"%y %Y\\n", b"tmp/DANGLE", b"tmp/DANGLE", 0, &st_broken);
        assert_eq!(out_d, b"l N\n");
    }

    #[test]
    fn find_name_slash_and_trailing_slashes() {
        let mut sys = MockSys::default();
        sys.dirs.push(b"/".to_vec());
        sys.dirs.push(b"///".to_vec());
        sys.dirs.push(b"tmp".to_vec());
        sys.dirs.push(b"tmp/foo".to_vec());
        sys.dirs.push(b"tmp/bar".to_vec());
        sys.dirs.push(b"tmp/foo///".to_vec());
        sys.dirs.push(b"tmp/bar///".to_vec());

        let rc = run_find(&mut sys, &[b"find", b"/", b"///", b"-maxdepth", b"0", b"-name", b"/"]);
        assert_eq!(rc, 0);
        assert_eq!(sys.stdout, b"/\n///\n");

        sys.stdout.clear();
        let rc2 = run_find(
            &mut sys,
            &[b"find", b"tmp/foo///", b"tmp/bar///", b"-name", b"foo", b"-o", b"-name", b"bar?*"],
        );
        assert_eq!(rc2, 0);
        assert_eq!(sys.stdout, b"tmp/foo///\n");
    }

    #[test]
    fn find_mtime0_subsecond_window_and_fprintf_samefile() {
        // Verify cur_day_start_nsec preserves subsecond origin so files created in the same
        // second with mtime_nsec == now_nsec satisfy -mtime 0 (delta == 86400.0 <= 86400.0).
        let now_sec = 1_700_000_100i64;
        let now_nsec = 500_000_000i64;
        let (cmp, ref_sec, ref_nsec) = parse_relative_ts(
            b"-mtime",
            b"0",
            now_sec - DAY_SECS,
            now_nsec,
            DAY_SECS as f64,
            true,
            b"find",
        )
        .unwrap();
        let mut sys = MockSys::default();
        let mut ctx = FindCtx {
            opts: FindOpts {
                mindepth: None,
                maxdepth: None,
                depth_first: false,
                follow_mode: FollowMode::Never,
                daystart: false,
                warn: false,
                xdev: false,
                ignore_readdir_race: false,
                regex_syntax: RegexSyntax::GnuDefault,
                files0_from: None,
                has_ok_action: false,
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
            passwd: Vec::new(),
            group_db: Vec::new(),
            prog: b"find".to_vec(),
        };
        let expr = FindExpr::TimeCmp {
            field: Some(TimeField::Mtime),
            cmp,
            ref_sec,
            ref_nsec,
            window: DAY_SECS,
        };
        let st_just_now = FileStat {
            mode: 0o100644,
            mtime_sec: now_sec,
            mtime_nsec: now_nsec,
            ..Default::default()
        };
        assert!(eval_find_expr(&mut sys, &mut ctx, &expr, b"tmp/x", b"tmp", 1, &st_just_now, false));

        // Samefile -fprintf shares one output buffer/file across aliases.
        let mut sf_sys = MockSys::default();
        sf_sys.files.insert(b"tmp/top".to_vec(), Vec::new());
        sf_sys.files.insert(b"tmp/file".to_vec(), Vec::new());
        sf_sys.files.insert(b"tmp/same".to_vec(), Vec::new());
        let shared_st = FileStat {
            dev: 7,
            ino: 999,
            nlink: 1,
            mode: 0o100644,
            ..Default::default()
        };
        sf_sys.stats.insert(b"tmp/file".to_vec(), shared_st);
        sf_sys.stats.insert(b"tmp/same".to_vec(), shared_st);
        let rc = run_find(
            &mut sf_sys,
            &[
                b"find",
                b"tmp/top",
                b"-fprintf",
                b"tmp/file",
                b"1: %p\\n",
                b"-fprintf",
                b"tmp/same",
                b"2: %p\\n",
            ],
        );
        assert_eq!(rc, 0);
        assert_eq!(
            sf_sys.files.get(b"tmp/file".as_slice()).map(|v| v.as_slice()),
            Some(b"1: tmp/top\n2: tmp/top\n".as_slice())
        );
    }

    #[test]
    fn find_files0_from_and_type_list_diagnostics() {
        // Closing paren right after -files0-from -
        let mut sys = MockSys::default();
        assert_eq!(run_find(&mut sys, &[b"find", b"-files0-from", b"-", b")", b"-print"]), 1);
        let err_s = String::from_utf8_lossy(&sys.stderr);
        assert!(err_s.contains("expected expression before closing parentheses"));

        let mut sys_np = MockSys::default();
        assert_eq!(run_find(&mut sys_np, &[b"find", b"-files0-from", b"-", b")"]), 1);
        let err_np = String::from_utf8_lossy(&sys_np.stderr);
        assert!(err_np.contains("expected expression before closing parentheses"));

        // Zero-length entry reports source name and 1-based line number
        let mut sys_z = MockSys::default();
        sys_z.stdin = b"a\0\0b\0".to_vec();
        sys_z.files.insert(b"a".to_vec(), Vec::new());
        sys_z.files.insert(b"b".to_vec(), Vec::new());
        assert_eq!(run_find(&mut sys_z, &[b"find", b"-files0-from", b"-", b"-print"]), 1);
        assert_eq!(sys_z.stdout, b"a\nb\n");
        let err_z = String::from_utf8_lossy(&sys_z.stderr);
        assert!(err_z.contains("(standard input)':2: invalid zero-length file name"));

        // File source for -files0-from
        let mut sys_zf = MockSys::default();
        sys_zf.files.insert(b"file".to_vec(), b"a\0\0b\0".to_vec());
        sys_zf.files.insert(b"a".to_vec(), Vec::new());
        sys_zf.files.insert(b"b".to_vec(), Vec::new());
        assert_eq!(run_find(&mut sys_zf, &[b"find", b"-files0-from", b"file", b"-print"]), 1);
        assert_eq!(sys_zf.stdout, b"a\nb\n");
        let err_zf = String::from_utf8_lossy(&sys_zf.stderr);
        assert!(err_zf.contains("file':2: invalid zero-length file name"));

        // /dev/stdin with -ok reports same-file diagnostic
        let mut sys_in = MockSys::default();
        let st_in = FileStat { dev: 1, ino: 42, mode: 0o100644, ..Default::default() };
        sys_in.stats.insert(b"/dev/stdin".to_vec(), st_in);
        sys_in.open_fds.insert(
            0,
            rustbox_sys::mock::MockFdState {
                path: b"/dev/stdin".to_vec(),
                offset: core::cell::Cell::new(0),
                readable: true,
                writable: false,
                append: false,
            },
        );
        assert_eq!(
            run_find(&mut sys_in, &[b"find", b"-files0-from", b"/dev/stdin", b"-ok", b"echo", b"{}", b";"]),
            1
        );
        let err_in = String::from_utf8_lossy(&sys_in.stderr);
        assert!(err_in.contains("option -files0-from: standard input must not refer to the same file"));

        // -type and -xtype list diagnostics
        for pred in [b"-type".as_slice(), b"-xtype".as_slice()] {
            let pred_s = core::str::from_utf8(pred).unwrap();
            let mut s1 = make_tree();
            assert_eq!(run_find(&mut s1, &[b"find", b"root", pred, b""]), 1);
            assert!(String::from_utf8_lossy(&s1.stderr)
                .contains(&format!("Arguments to {pred_s} should contain at least one letter")));

            let mut s2 = make_tree();
            assert_eq!(run_find(&mut s2, &[b"find", b"root", pred, b"fd"]), 1);
            assert!(String::from_utf8_lossy(&s2.stderr)
                .contains(&format!("Must separate multiple arguments to {pred_s}")));

            let mut s3 = make_tree();
            assert_eq!(run_find(&mut s3, &[b"find", b"root", pred, b"f,"]), 1);
            assert!(String::from_utf8_lossy(&s3.stderr)
                .contains(&format!("Last file type in list argument to {pred_s} is missing")));

            let mut s4 = make_tree();
            assert_eq!(run_find(&mut s4, &[b"find", b"root", pred, b"f,f"]), 1);
            assert!(String::from_utf8_lossy(&s4.stderr)
                .contains(&format!("Duplicate file type 'f' in the argument list to {pred_s}")));
        }
    }

    #[test]
    fn xargs_n2_s21_x_unmatched_x_space_i_and_conflicting_opts() {
        // n2-s21-x: flush 3 batches of 2 items (1 22, 333 4444, 55555 666666), then fail on 88888888
        let mut sys = MockSys::default();
        sys.stdin = b"1\n22\n333\n4444\n55555\n666666\n7777777\n88888888\n".to_vec();
        sys.timeout_outcome = Some(TimeoutOutcome::Exited { timed_out: false, code: 0 });
        let rc = run_xargs(&mut sys, &[b"xargs", b"-t", b"-n2", b"-s21", b"-x"]);
        assert_eq!(rc, 1);
        let err = String::from_utf8_lossy(&sys.stderr);
        assert_eq!(
            err,
            "echo 1 22\necho 333 4444\necho 55555 666666\nxargs: argument list too long\n"
        );

        // unmatched-n2-x: do NOT flush batch on unmatched quote when -x is set
        let mut sys_u = MockSys::default();
        sys_u.stdin = b"one\n\"two\nthree".to_vec();
        sys_u.timeout_outcome = Some(TimeoutOutcome::Exited { timed_out: false, code: 0 });
        let rc_u = run_xargs(&mut sys_u, &[b"xargs", b"-t", b"-n2", b"-x"]);
        assert_eq!(rc_u, 1);
        let err_u = String::from_utf8_lossy(&sys_u.stderr);
        assert!(!err_u.contains("echo one"));
        assert!(err_u.contains("unmatched double quote"));

        // space-I: whitespace-only input with -I does not execute command
        let mut sys_si = MockSys::default();
        sys_si.stdin = b"\n \x0c\r\t ".to_vec();
        sys_si.timeout_outcome = Some(TimeoutOutcome::Exited { timed_out: false, code: 0 });
        let rc_si = run_xargs(&mut sys_si, &[b"xargs", b"-t", b"-IARG", b"echo", b"from", b"ARG"]);
        assert_eq!(rc_si, 0);
        assert!(sys_si.stderr.is_empty());

        // conflicting_opts: -I_ -n1 ignores -n1 silently without warning or clearing -I_
        let mut sys_c = MockSys::default();
        sys_c.stdin = b"a b c\nd e f\n".to_vec();
        sys_c.timeout_outcome = Some(TimeoutOutcome::Exited { timed_out: false, code: 0 });
        let rc_c = run_xargs(&mut sys_c, &[b"xargs", b"-t", b"-I_", b"-n1", b"echo", b"a._.b"]);
        assert_eq!(rc_c, 0);
        let err_c = String::from_utf8_lossy(&sys_c.stderr);
        assert!(!err_c.contains("mutually exclusive"));
        assert_eq!(err_c, "echo 'a.a b c.b'\necho 'a.d e f.b'\n");
    }
}
