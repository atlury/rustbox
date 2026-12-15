// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::fnmatch_glob::fnmatch_noflags;
use rustbox_core::fxhash::FxMap;
use rustbox_core::locale::LocaleKind;
use rustbox_core::mode::{mode_adjust, mode_compile};
use rustbox_core::passwd::{lookup_group_by_name, lookup_passwd_by_name};
use rustbox_core::posixtm::days_from_civil;
use rustbox_core::quote::{QuotingStyle, quote_with_style};
use rustbox_core::tz_datetime::TzRule;
use rustbox_core::utmp::{MONTH_ABBR, unix_to_ymd_hms_utc};
use rustbox_sedes::compat::{CompiledRegex, RegexSyntax, compile_regex_icase};
use rustbox_sys::primitives::{FileKind, FileStat, Sys, TimeoutOutcome};

use crate::common::{
    current_locale, emit_stderr, emit_stdout_exit, is_posixly_correct, write_stdout_checked,
};
use crate::stat::format_mode_string;

const DAY_SECS: i64 = 86_400;
const NSEC_PER_SEC: i64 = 1_000_000_000;

fn parse_regextype(name: &[u8]) -> Option<RegexSyntax> {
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
enum GlobKind {
    Name,
    Path,
    LName,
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
    Glob {
        kind: GlobKind,
        pat: Vec<u8>,
        icase: bool,
    },
    Regex(CompiledRegex),
    Type {
        mask: u32,
        xtype: bool,
    },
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
    // Only compare neighboring tests within the same Boolean operator.
    // Actions, traversal controls, comma and compound expressions are barriers.
    fn rank(&self, level: u16, or: bool) -> Option<u8> {
        Some(match self {
            Self::Glob { kind: GlobKind::Name | GlobKind::Path, .. } => 0,
            Self::Regex(_) => 1,
            Self::Type { mask, xtype: false } if level >= 3 => {
                // Regular files are common. Try likely hits first for OR, misses for AND.
                2 + u8::from((*mask & 1 != 0) != or)
            }
            Self::Type { .. } if level >= 2 => 4,
            Self::Type { .. } | Self::Size { .. } | Self::Perm { .. } | Self::Num { .. }
            | Self::SameFile { .. } | Self::TimeCmp { .. } | Self::Newer { .. } => 5,
            Self::Empty | Self::NoUser | Self::NoGroup | Self::Access(_) => 6,
            _ => return None,
        })
    }

    fn join(self, next: Self, or: bool, level: u16) -> Self {
        let (mut a, mut b) = (Box::new(self), Box::new(next));
        let prev = match *a {
            Self::And(_, ref mut last) if !or => last,
            Self::Or(_, ref mut last) if or => last,
            _ => &mut a,
        };
        if level != 0
            && let (Some(x), Some(y)) = (prev.rank(level, or), b.rank(level, or))
            && y < x && (y < 5 || level >= 3)
        {
            core::mem::swap(prev, &mut b);
        }
        if or { Self::Or(a, b) } else { Self::And(a, b) }
    }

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
    optimize: u16,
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
    tz: Option<TzRule>,
    uid_map: Option<FxMap<u32, Vec<u8>>>,
    gid_map: Option<FxMap<u32, Vec<u8>>>,
    prog: Vec<u8>,
}

fn parse_col_u32(s: &[u8]) -> Option<u32> {
    if s.is_empty() {
        return None;
    }
    let mut v = 0u32;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(v)
}

fn parse_id_table(raw: &[u8]) -> FxMap<u32, Vec<u8>> {
    let mut map = FxMap::new();
    for line in raw.split(|&b| b == b'\n') {
        if line.is_empty() || line[0] == b'#' {
            continue;
        }
        let mut cols = line.split(|&b| b == b':');
        let (Some(name), Some(_pw), Some(id_bytes)) = (cols.next(), cols.next(), cols.next())
        else {
            continue;
        };
        if let Some(id) = parse_col_u32(id_bytes) {
            map.get_or_insert_with(id, || name.to_vec());
        }
    }
    map
}

impl FindCtx {
    fn zone(&mut self, sys: &Sys) -> &TzRule {
        self.tz.get_or_insert_with(|| crate::ports::local_zone(sys))
    }

    // Resolve only requested account tables while parsing, before start_search.
    fn names(&mut self, sys: &Sys, user: bool) {
        let (map, path) = if user {
            (&mut self.uid_map, b"/etc/passwd".as_slice())
        } else {
            (&mut self.gid_map, b"/etc/group".as_slice())
        };
        map.get_or_insert_with(|| parse_id_table(&sys.env_file(path).unwrap_or_default()));
    }

    fn user_name(&self, uid: u32) -> Option<&[u8]> {
        self.uid_map.as_ref()?.get(&uid).map(Vec::as_slice)
    }

    fn group_name(&self, gid: u32) -> Option<&[u8]> {
        self.gid_map.as_ref()?.get(&gid).map(Vec::as_slice)
    }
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
    b"fdlpcbsD"
        .iter()
        .position(|&x| x == c)
        .map(|i| 1u32 << i)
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
    parse_u64_digits(rest).map(|val| (cmp, val)).ok_or_else(|| {
        find_err(
            prog,
            &format!(
                "non-numeric argument to {}: {}",
                String::from_utf8_lossy(pred),
                String::from_utf8_lossy(arg)
            ),
        )
    })
}

fn parse_size_pred(arg: &[u8], prog: &[u8]) -> Result<(CmpKind, u64, u64), Vec<u8>> {
    let bad = || find_err(prog, &format!("Invalid argument `{}' to -size", String::from_utf8_lossy(arg)));
    let (cmp, rest) = parse_cmp_prefix(arg);
    let &last = rest.last().ok_or_else(bad)?;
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
            _ => return Err(bad()),
        };
        (&rest[..rest.len() - 1], u)
    };
    let val = parse_u64_digits(num_slice).ok_or_else(bad)?;
    Ok((cmp, val, unit))
}

fn parse_perm_pred(arg: &[u8], prog: &[u8]) -> Result<(PermKind, u32, u32), Vec<u8>> {
    let bad = || find_err(prog, &format!("invalid mode `{}'", String::from_utf8_lossy(arg)));
    if arg.is_empty() {
        return Err(bad());
    }
    let (kind, mode_str) = if let Some(rest) = arg.strip_prefix(b"-") {
        (PermKind::AtLeast, rest)
    } else if let Some(rest) = arg.strip_prefix(b"/") {
        (PermKind::Any, rest)
    } else if let Some(rest) = arg.strip_prefix(b"+") {
        if rest.first().is_some_and(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        (PermKind::Exact, arg)
    } else {
        (PermKind::Exact, arg)
    };
    if mode_str.is_empty() {
        return Err(bad());
    }
    if mode_str.iter().all(|b| matches!(b, b'0'..=b'7')) {
        let mut bits = 0u32;
        for &b in mode_str {
            bits = (bits << 3) | u32::from(b - b'0');
        }
        if bits > 0o7777 {
            return Err(bad());
        }
        return Ok((kind, bits, bits));
    }
    let changes = mode_compile(mode_str).ok_or_else(bad)?;
    Ok((
        kind,
        mode_adjust(0, false, 0, &changes) & 0o7777,
        mode_adjust(0, true, 0, &changes) & 0o7777,
    ))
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
    let Some(offset) = core::str::from_utf8(rest).ok().and_then(|t| t.parse::<f64>().ok()) else {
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
    let total_secs = offset * sec_per_unit;
    if offset.is_infinite() || total_secs.abs() > 4.0e18 {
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
    let whole_secs = if total_secs >= 0.0 {
        total_secs as i64
    } else {
        -((-total_secs) as i64)
    };
    let frac_ns = ((total_secs - (whole_secs as f64)) * 1.0e9) as i64;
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
    let mut t = s.trim_ascii();
    if let Some(rest) = t.strip_prefix(b"@") {
        let (sec_s, ns_s) = match rest.iter().position(|&b| b == b'.') {
            Some(dot) => (&rest[..dot], Some(&rest[dot + 1..])),
            None => (rest, None),
        };
        let sec = core::str::from_utf8(sec_s).ok()?.parse::<i64>().ok()?;
        return Some((sec, ns_s.map_or(0, parse_frac_ns)));
    }
    let mut tz_offset_sec: i64 = 0;
    if let Some(rest) = t.strip_suffix(b"Z") {
        t = rest.trim_ascii_end();
    } else {
        let parse_tz = |sign: u8, h: &[u8], m: &[u8]| -> Option<i64> {
            if !matches!(sign, b'+' | b'-')
                || !h.iter().all(u8::is_ascii_digit)
                || !m.iter().all(u8::is_ascii_digit)
            {
                return None;
            }
            let hh = i64::from(h[0] - b'0') * 10 + i64::from(h[1] - b'0');
            let mm = i64::from(m[0] - b'0') * 10 + i64::from(m[1] - b'0');
            let off = hh * 3600 + mm * 60;
            Some(if sign == b'+' { off } else { -off })
        };
        if t.len() >= 5
            && let Some(off) = parse_tz(t[t.len() - 5], &t[t.len() - 4..t.len() - 2], &t[t.len() - 2..])
        {
            tz_offset_sec = off;
            t = t[..t.len() - 5].trim_ascii_end();
        } else if t.len() >= 6
            && t[t.len() - 3] == b':'
            && let Some(off) = parse_tz(t[t.len() - 6], &t[t.len() - 5..t.len() - 3], &t[t.len() - 2..])
        {
            tz_offset_sec = off;
            t = t[..t.len() - 6].trim_ascii_end();
        }
    }
    let (date_part, time_part) = match t.iter().position(|&b| b == b' ' || b == b'T') {
        Some(idx) => (&t[..idx], Some(&t[idx + 1..])),
        None => (t, None),
    };
    let mut dp = date_part.split(|&b| b == b'-');
    let parse_i64 = |opt: Option<&[u8]>| core::str::from_utf8(opt?).ok()?.parse::<i64>().ok();
    let (y, m, d) = (parse_i64(dp.next())?, parse_i64(dp.next())?, parse_i64(dp.next())?);
    if dp.next().is_some() {
        return None;
    }
    let (hh, mm, ss, nsec) = if let Some(tp) = time_part {
        let (hms, frac) = match tp.iter().position(|&b| b == b'.') {
            Some(dot) => (&tp[..dot], Some(&tp[dot + 1..])),
            None => (tp, None),
        };
        let mut tps = hms.split(|&b| b == b':');
        (
            parse_i64(tps.next())?,
            parse_i64(tps.next()).unwrap_or(0),
            parse_i64(tps.next()).unwrap_or(0),
            frac.map_or(0, parse_frac_ns),
        )
    } else {
        (0, 0, 0, 0)
    };
    let epoch = days_from_civil(y, m, d) * DAY_SECS + hh * 3600 + mm * 60 + ss - tz_offset_sec;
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

fn validate_printf_fmt(
    sys: &mut Sys,
    fmt: &[u8],
    ctx: &mut FindCtx,
    prog: &[u8],
) -> Result<(), Vec<u8>> {
    let mut i = 0usize;
    let mut warned_esc = false;
    while i < fmt.len() {
        if fmt[i] == b'\\' {
            if i + 1 >= fmt.len() {
                if ctx.opts.warn && !warned_esc {
                    emit_stderr(sys, &find_err(prog, "warning: `\\' at end of format string"));
                }
                break;
            }
            let c = fmt[i + 1];
            match c {
                b'a' | b'b' | b'c' | b'f' | b'n' | b'r' | b't' | b'v' | b'\\' => i += 2,
                b'0'..=b'7' => {
                    let mut j = i + 1;
                    while j < fmt.len() && j < i + 4 && matches!(fmt[j], b'0'..=b'7') {
                        j += 1;
                    }
                    i = j;
                }
                _ => {
                    if ctx.opts.warn && !warned_esc {
                        emit_stderr(
                            sys,
                            &find_err(prog, &format!("warning: unrecognized escape `\\{}'", c as char)),
                        );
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
                b'u' | b'g' => ctx.names(sys, spec == b'u'),
                b'a' | b'b' | b'c' | b'd' | b'D' | b'f' | b'G' | b'h' | b'H' | b'i' | b'k'
                | b'l' | b'm' | b'M' | b'n' | b'p' | b'P' | b's' | b't' | b'U' | b'y'
                | b'Y' => {}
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
            return Err(find_err(
                &ctx.prog,
                if !ctx.saw_expr {
                    "invalid expression: expected expression before closing parentheses ')'."
                } else {
                    "invalid expression; you have too many ')'"
                },
            ));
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
        left = FindExpr::Comma(Box::new(left), Box::new(parse_or(sys, toks, pos, ctx)?));
    }
    Ok(left)
}

fn parse_or(
    sys: &mut Sys,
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
        left = left.join(parse_and(sys, toks, pos, ctx)?, true, ctx.opts.optimize);
    }
    Ok(left)
}

fn parse_and(
    sys: &mut Sys,
    toks: &[&[u8]],
    pos: &mut usize,
    ctx: &mut FindCtx,
) -> Result<FindExpr, Vec<u8>> {
    let mut left = parse_unary(sys, toks, pos, ctx)?;
    while *pos < toks.len() {
        let t = toks[*pos];
        if matches!(t, b"-o" | b"-or" | b"," | b")") {
            break;
        }
        if t == b"-a" || t == b"-and" {
            *pos += 1;
            if *pos >= toks.len() || matches!(toks[*pos], b")" | b"," | b"-o" | b"-or") {
                return Err(find_err(
                    &ctx.prog,
                    &format!("expected an expression after `{}'", String::from_utf8_lossy(t)),
                ));
            }
        }
        left = left.join(parse_unary(sys, toks, pos, ctx)?, false, ctx.opts.optimize);
    }
    Ok(left)
}

fn need_arg<'a>(
    toks: &[&'a [u8]],
    pos: &mut usize,
    opt: &[u8],
    prog: &[u8],
) -> Result<&'a [u8], Vec<u8>> {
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
        return Err(find_err(
            &ctx.prog,
            if !ctx.saw_expr {
                "invalid expression: expected expression before closing parentheses ')'."
            } else {
                "invalid expression; you have too many ')'"
            },
        ));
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
        b"-true" | b"-noleaf" => Ok(FindExpr::True),
        b"-false" => Ok(FindExpr::False),
        b"-follow" => {
            ctx.opts.follow_mode = FollowMode::Always;
            Ok(FindExpr::True)
        }
        b"-daystart" => {
            ctx.opts.daystart = true;
            let now = ctx.now_sec;
            let off = i64::from(ctx.zone(sys).resolve_utc(now).0);
            let local_now = now.saturating_add(off);
            ctx.cur_day_start_sec = (local_now - local_now.rem_euclid(DAY_SECS)).saturating_sub(off);
            ctx.cur_day_start_nsec = 0;
            Ok(FindExpr::True)
        }
        b"-warn" | b"-nowarn" => {
            ctx.opts.warn = t == b"-warn";
            Ok(FindExpr::True)
        }
        b"-xdev" | b"-mount" => {
            ctx.opts.xdev = true;
            Ok(FindExpr::True)
        }
        b"-ignore_readdir_race" | b"-noignore_readdir_race" => {
            ctx.opts.ignore_readdir_race = t == b"-ignore_readdir_race";
            Ok(FindExpr::True)
        }
        b"-regextype" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            ctx.opts.regex_syntax = parse_regextype(arg).ok_or_else(|| {
                find_err(
                    &prog,
                    &format!(
                        "Unknown regular expression type {}; valid types are findutils-default, awk, egrep, ed, emacs, gnu-awk, grep, posix-awk, posix-basic, posix-egrep, posix-extended, posix-minimal-basic, sed.",
                        String::from_utf8_lossy(arg)
                    ),
                )
            })?;
            Ok(FindExpr::True)
        }
        b"-files0-from" => {
            ctx.opts.files0_from = Some(need_arg(toks, pos, t, &prog)?.to_vec());
            Ok(FindExpr::True)
        }
        b"-mindepth" | b"-maxdepth" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let n = parse_u64_digits(arg).map(|v| v as usize).ok_or_else(|| {
                find_err(
                    &prog,
                    &format!(
                        "Expected a positive decimal integer argument to {}, but got {}",
                        String::from_utf8_lossy(t),
                        String::from_utf8_lossy(arg)
                    ),
                )
            })?;
            if t == b"-mindepth" {
                ctx.opts.mindepth = Some(n);
            } else {
                ctx.opts.maxdepth = Some(n);
            }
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
        b"-name" | b"-iname" | b"-path" | b"-wholename" | b"-ipath" | b"-iwholename"
        | b"-lname" | b"-ilname" => {
            let pat = need_arg(toks, pos, t, &prog)?;
            let kind = match t {
                b"-name" | b"-iname" => GlobKind::Name,
                b"-lname" | b"-ilname" => GlobKind::LName,
                _ => GlobKind::Path,
            };
            if kind == GlobKind::Name && ctx.opts.warn && pat.contains(&b'/') && pat != b"/" {
                emit_stderr(
                    sys,
                    &find_err(
                        &prog,
                        &format!(
                            "warning: `{}' matches against basenames only, but the given pattern contains a slash ('/'), so it will never evaluate to true",
                            String::from_utf8_lossy(t)
                        ),
                    ),
                );
            }
            let icase = matches!(t, b"-iname" | b"-ipath" | b"-iwholename" | b"-ilname");
            Ok(FindExpr::Glob {
                kind,
                pat: if icase {
                    pat.iter().map(u8::to_ascii_lowercase).collect()
                } else {
                    pat.to_vec()
                },
                icase,
            })
        }
        b"-regex" | b"-iregex" => {
            let pat = need_arg(toks, pos, t, &prog)?;
            compile_regex_icase(pat, ctx.opts.regex_syntax, t == b"-iregex")
                .map(FindExpr::Regex)
                .map_err(|e| find_err(&prog, &String::from_utf8_lossy(e)))
        }
        b"-type" | b"-xtype" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            Ok(FindExpr::Type {
                mask: parse_type_mask(t, arg, &prog)?,
                xtype: t == b"-xtype",
            })
        }
        b"-empty" => Ok(FindExpr::Empty),
        b"-readable" => Ok(FindExpr::Access(4)),
        b"-writable" => Ok(FindExpr::Access(2)),
        b"-executable" => Ok(FindExpr::Access(1)),
        b"-size" => {
            let (cmp, val, unit) = parse_size_pred(need_arg(toks, pos, t, &prog)?, &prog)?;
            Ok(FindExpr::Size { cmp, val, unit })
        }
        b"-perm" => {
            let (kind, file_bits, dir_bits) = parse_perm_pred(need_arg(toks, pos, t, &prog)?, &prog)?;
            Ok(FindExpr::Perm {
                kind,
                file_bits,
                dir_bits,
            })
        }
        b"-inum" | b"-links" | b"-uid" | b"-gid" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let (cmp, val) = parse_num_pred(t, arg, &prog)?;
            let field = match t {
                b"-inum" => NumField::Inum,
                b"-links" => NumField::Links,
                b"-uid" => NumField::Uid,
                _ => NumField::Gid,
            };
            Ok(FindExpr::Num { field, cmp, val })
        }
        b"-user" | b"-group" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let is_user = t == b"-user";
            let resolved = if is_user {
                let raw = sys.env_file(b"/etc/passwd").unwrap_or_default();
                lookup_passwd_by_name(&raw, arg).map(|r| u64::from(r.uid))
            } else {
                let raw = sys.env_file(b"/etc/group").unwrap_or_default();
                lookup_group_by_name(&raw, arg).map(u64::from)
            }
            .or_else(|| parse_u64_digits(arg).filter(|&v| v <= u64::from(u32::MAX)));
            let Some(val) = resolved else {
                let label = if is_user {
                    "user name or UID argument to -user"
                } else {
                    "group name or GID argument to -group"
                };
                return Err(find_err(
                    &prog,
                    &format!("invalid {label}: '{}'", String::from_utf8_lossy(arg)),
                ));
            };
            Ok(FindExpr::Num {
                field: if is_user { NumField::Uid } else { NumField::Gid },
                cmp: CmpKind::Eq,
                val,
            })
        }
        b"-nouser" | b"-nogroup" => {
            let user = t == b"-nouser";
            ctx.names(sys, user);
            Ok(if user { FindExpr::NoUser } else { FindExpr::NoGroup })
        }
        b"-samefile" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let st = stat_for_pred(sys, arg, ctx.opts.follow_mode).map_err(|_| {
                find_err(
                    &prog,
                    &format!("`{}': No such file or directory", String::from_utf8_lossy(arg)),
                )
            })?;
            Ok(FindExpr::SameFile {
                dev: st.st_dev,
                ino: st.st_ino,
            })
        }
        b"-amin" | b"-cmin" | b"-mmin" | b"-atime" | b"-ctime" | b"-mtime" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let field = match t[1] {
                b'a' => TimeField::Atime,
                b'c' => TimeField::Ctime,
                _ => TimeField::Mtime,
            };
            let is_min = t.ends_with(b"min");
            let (origin_s, origin_ns, unit, adj, window) = if is_min {
                (ctx.now_sec - 60, ctx.now_nsec, 60.0, false, 60)
            } else {
                (
                    ctx.cur_day_start_sec,
                    ctx.cur_day_start_nsec,
                    DAY_SECS as f64,
                    !ctx.opts.daystart,
                    DAY_SECS,
                )
            };
            let (cmp, ref_sec, ref_nsec) =
                parse_relative_ts(t, arg, origin_s, origin_ns, unit, adj, &prog)?;
            Ok(FindExpr::TimeCmp {
                field: Some(field),
                cmp,
                ref_sec,
                ref_nsec,
                window,
            })
        }
        b"-used" => {
            let arg = need_arg(toks, pos, t, &prog)?;
            let (cmp, ref_sec, ref_nsec) =
                parse_relative_ts(t, arg, 0, 0, DAY_SECS as f64, false, &prog)?;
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
            let st = stat_for_pred(sys, arg, ctx.opts.follow_mode).map_err(|_| {
                find_err(
                    &prog,
                    &format!("`{}': No such file or directory", String::from_utf8_lossy(arg)),
                )
            })?;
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
            let field = match t[6] {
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
                parse_iso_timestamp(arg).ok_or_else(|| {
                    find_err(
                        &prog,
                        &format!(
                            "I cannot figure out how to interpret `{}' as a date or time",
                            String::from_utf8_lossy(arg)
                        ),
                    )
                })?
            } else {
                let st = stat_for_pred(sys, arg, ctx.opts.follow_mode).map_err(|_| {
                    find_err(
                        &prog,
                        &format!("`{}': No such file or directory", String::from_utf8_lossy(arg)),
                    )
                })?;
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
                field,
                ref_sec,
                ref_nsec,
            })
        }
        b"-print" | b"-print0" | b"-fprint" | b"-fprint0" => {
            let file = if t.starts_with(b"-fp") {
                let f = need_arg(toks, pos, t, &prog)?;
                ctx.open_out_file(sys, f)?
            } else {
                OutTarget::Stdout
            };
            Ok(FindExpr::Print {
                nul: t.ends_with(b"0"),
                file,
            })
        }
        b"-printf" | b"-fprintf" => {
            let file_path = (t == b"-fprintf")
                .then(|| need_arg(toks, pos, t, &prog))
                .transpose()?;
            let arg = need_arg(toks, pos, t, &prog)?;
            validate_printf_fmt(sys, arg, ctx, &prog)?;
            let file = match file_path {
                Some(f) => ctx.open_out_file(sys, f)?,
                None => OutTarget::Stdout,
            };
            Ok(FindExpr::Printf {
                fmt: arg.to_vec(),
                file,
            })
        }
        b"-ls" | b"-fls" => {
            let file = if t == b"-fls" {
                let f = need_arg(toks, pos, t, &prog)?;
                ctx.open_out_file(sys, f)?
            } else {
                OutTarget::Stdout
            };
            ctx.names(sys, true);
            ctx.names(sys, false);
            Ok(FindExpr::Ls { file })
        }
        b"-exec" | b"-execdir" | b"-ok" | b"-okdir" => {
            ctx.opts.execute = true;
            let dir = t == b"-execdir" || t == b"-okdir";
            let confirm = t == b"-ok" || t == b"-okdir";
            if dir {
                if let Some(path_val) = sys.env_var(b"PATH") {
                    if path_val.is_empty()
                        || path_val
                            .split(|&b| b == b':')
                            .any(|comp| comp.is_empty() || !comp.starts_with(b"/"))
                    {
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
                    if argv[..argv.len() - 1]
                        .iter()
                        .any(|a| a.windows(2).any(|w| w == b"{}"))
                    {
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
            let batch_id = plus.then(|| {
                let id = ctx.exec_batches.len();
                ctx.exec_batches.push(ExecBatch {
                    argv_tmpl: argv.clone(),
                    pending_cwd: None,
                    pending_paths: Vec::new(),
                    pending_bytes: 0,
                });
                id
            });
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
    if let Some(mut rest) = path.strip_prefix(root) {
        while let Some(r) = rest.strip_prefix(b"/") {
            rest = r;
        }
        return rest;
    }
    path
}

fn find_dirname_h(path: &[u8]) -> Vec<u8> {
    if path.is_empty() {
        return b".".to_vec();
    }
    let mut s = path.len();
    while s > 0 && path[s - 1] == b'/' {
        s -= 1;
    }
    let end = if s > 1 && s < path.len() { s } else { path.len() };
    let sub = &path[..end];
    sub.iter()
        .rposition(|&b| b == b'/')
        .map_or_else(|| b".".to_vec(), |sl| sub[..sl].to_vec())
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
    let trimmed = &path[..end];
    let mut out = trimmed.rsplit(|&b| b == b'/').next().unwrap_or(trimmed).to_vec();
    if end < path.len() {
        out.push(b'/');
    }
    out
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
    } else if pad_ch == b'0' && matches!(s.first(), Some(b'-' | b'+')) {
        out.push(s[0]);
        out.resize(pad + 1, b'0');
        out.extend_from_slice(&s[1..]);
    } else {
        out.resize(pad, pad_ch);
        out.extend_from_slice(s);
    }
    out
}

fn format_find_time_char(tz: &TzRule, sec: i64, nsec: i64, ch: u8) -> Vec<u8> {
    let (gmtoff, _, abbr) = tz.resolve_utc(sec);
    let local_sec = sec.saturating_add(i64::from(gmtoff));
    let (y, m, d, hh, mm, ss) = unix_to_ymd_hms_utc(local_sec);
    let days_since_epoch = local_sec.div_euclid(DAY_SECS);
    let wday = (days_since_epoch + 4).rem_euclid(7);
    let yday = days_since_epoch - days_from_civil(y, 1, 1);
    let ns_clamped = nsec.clamp(0, 999_999_999);
    const WDAY_ABBR: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    let mon_idx = (m as usize).saturating_sub(1).min(11);
    let h12 = if hh % 12 == 0 { 12 } else { hh % 12 };
    match ch {
        b'@' => format!("{sec}.{ns_clamped:09}0").into_bytes(),
        b'+' => format!("{y:04}-{m:02}-{d:02}+{hh:02}:{mm:02}:{ss:02}.{ns_clamped:09}0").into_bytes(),
        b'H' => format!("{hh:02}").into_bytes(),
        b'I' => format!("{h12:02}").into_bytes(),
        b'k' => format!("{hh:2}").into_bytes(),
        b'l' => format!("{h12:2}").into_bytes(),
        b'M' => format!("{mm:02}").into_bytes(),
        b'S' => format!("{ss:02}.{ns_clamped:09}0").into_bytes(),
        b'T' => format!("{hh:02}:{mm:02}:{ss:02}.{ns_clamped:09}0").into_bytes(),
        b'X' => format!("{hh:02}:{mm:02}:{ss:02}").into_bytes(),
        b'p' => (if hh < 12 { b"AM" } else { b"PM" }).to_vec(),
        b'P' => (if hh < 12 { b"am" } else { b"pm" }).to_vec(),
        b'r' => format!("{h12:02}:{mm:02}:{ss:02} {}", if hh < 12 { "AM" } else { "PM" }).into_bytes(),
        b'R' => format!("{hh:02}:{mm:02}").into_bytes(),
        b'd' => format!("{d:02}").into_bytes(),
        b'e' => format!("{d:2}").into_bytes(),
        b'D' | b'x' => format!("{m:02}/{d:02}/{:02}", y.rem_euclid(100)).into_bytes(),
        b'F' => format!("{y:04}-{m:02}-{d:02}").into_bytes(),
        b'j' => format!("{:03}", yday + 1).into_bytes(),
        b'm' => format!("{m:02}").into_bytes(),
        b'y' => format!("{:02}", y.rem_euclid(100)).into_bytes(),
        b'Y' => format!("{y:04}").into_bytes(),
        b'a' | b'A' => WDAY_ABBR[wday as usize].as_bytes().to_vec(),
        b'b' | b'h' | b'B' => MONTH_ABBR[mon_idx].to_vec(),
        b'w' => format!("{wday}").into_bytes(),
        b'u' => format!("{}", if wday == 0 { 7 } else { wday }).into_bytes(),
        b'U' => format!("{:02}", (yday + 7 - wday) / 7).into_bytes(),
        b'W' => format!("{:02}", (yday + 7 - ((wday + 6) % 7)) / 7).into_bytes(),
        b's' => format!("{sec}").into_bytes(),
        b'Z' => abbr,
        b'c' => format!(
            "{} {} {d:2} {hh:02}:{mm:02}:{ss:02}.{ns_clamped:09}0 {y:04}",
            WDAY_ABBR[wday as usize],
            String::from_utf8_lossy(MONTH_ABBR[mon_idx]),
        )
        .into_bytes(),
        other => alloc::vec![b'%', other],
    }
}

fn resolve_type_y(sys: &Sys, path: &[u8], follow_effective: bool) -> u8 {
    if !follow_effective {
        return sys.stat(path, false).map_or(b'?', |st| mode_to_type_char(st.st_mode));
    }
    match sys.stat(path, true) {
        Ok(st) => mode_to_type_char(st.st_mode),
        Err(40) => b'L',
        Err(2 | 20) => {
            if matches!(sys.lstat_kind(path), Ok(FileKind::Symlink)) {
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
    ctx: &mut FindCtx,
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
                    while j < fmt.len() && j < i + 4 && matches!(fmt[j], b'0'..=b'7') {
                        val = val.wrapping_mul(8).wrapping_add(fmt[j] - b'0');
                        j += 1;
                    }
                    out.push(val);
                    i = j;
                    continue;
                }
                c => push_bytes!(out, b'\\', c),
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
            let (mut left, mut plus_sign, mut zero_pad) = (false, false, false);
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
            let scan_num = |fmt: &[u8], i: &mut usize| -> Option<usize> {
                (*i < fmt.len() && fmt[*i].is_ascii_digit()).then(|| {
                    let mut v = 0usize;
                    while *i < fmt.len() && fmt[*i].is_ascii_digit() {
                        v = v.saturating_mul(10).saturating_add(usize::from(fmt[*i] - b'0'));
                        *i += 1;
                    }
                    v
                })
            };
            let width = scan_num(fmt, &mut i);
            let prec = (i < fmt.len() && fmt[i] == b'.').then(|| {
                i += 1;
                scan_num(fmt, &mut i).unwrap_or(0)
            });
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
                b'u' => ctx
                    .user_name(st.st_uid)
                    .map(|r| r.to_vec())
                    .unwrap_or_else(|| format!("{}", st.st_uid).into_bytes()),
                b'G' => {
                    is_num = true;
                    format!("{}", st.st_gid).into_bytes()
                }
                b'g' => ctx
                    .group_name(st.st_gid)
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
                b'Y' => alloc::vec![if (st.st_mode & 0o170000) == 0o120000 {
                    resolve_type_y(sys, path, true)
                } else {
                    mode_to_type_char(st.st_mode)
                }],
                b'a' => format_find_time_char(ctx.zone(sys), st.st_atime, st.st_atime_nsec, b'c'),
                b'c' => format_find_time_char(ctx.zone(sys), st.st_ctime, st.st_ctime_nsec, b'c'),
                b't' => format_find_time_char(ctx.zone(sys), st.st_mtime, st.st_mtime_nsec, b'c'),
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
                    format_find_time_char(ctx.zone(sys), sec, nsec, sub)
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

fn format_ls_line(sys: &Sys, ctx: &mut FindCtx, path: &[u8], st: &FileStat) -> Vec<u8> {
    let mode_str = format_mode_string(st.st_mode);
    let user = ctx
        .user_name(st.st_uid)
        .map(|r| String::from_utf8_lossy(r).into_owned())
        .unwrap_or_else(|| format!("{}", st.st_uid));
    let group = ctx
        .group_name(st.st_gid)
        .map(|r| String::from_utf8_lossy(r).into_owned())
        .unwrap_or_else(|| format!("{}", st.st_gid));
    let local_mtime = st
        .st_mtime
        .saturating_add(i64::from(ctx.zone(sys).resolve_utc(st.st_mtime).0));
    let (_, m, d, hh, mm, _) = unix_to_ymd_hms_utc(local_mtime);
    let mon = String::from_utf8_lossy(MONTH_ABBR[(m as usize).saturating_sub(1).min(11)]);
    let mut line = format!(
        "{:>9} {:>4} {} {:>3} {:<8} {:<8} {:>8} {mon} {d:2} {hh:02}:{mm:02} ",
        st.st_ino,
        (st.st_blocks + 1) / 2,
        String::from_utf8_lossy(&mode_str),
        st.st_nlink,
        user,
        group,
        st.st_size,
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
    (a_sec, a_nsec).cmp(&(b_sec, b_nsec))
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
        let mut arg = b"./".to_vec();
        arg.extend_from_slice(&trimmed[sl + 1..]);
        (if sl == 0 { b"/" } else { &trimmed[..sl] }, arg)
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
        (argv, b.pending_cwd.take())
    };
    ctx.flush_stdout_buf(sys);
    if !matches!(
        run_find_child(sys, &argv_owned, cwd.as_deref()),
        TimeoutOutcome::Exited { code: 0, .. }
    ) {
        ctx.exit_status = 1;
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

fn match_glob(pat: &[u8], text: &[u8], icase: bool) -> bool {
    if !icase {
        return fnmatch_noflags(pat, text);
    }
    if text.len() <= 256 {
        let mut t_buf = [0u8; 256];
        for (d, &s) in t_buf[..text.len()].iter_mut().zip(text) {
            *d = s.to_ascii_lowercase();
        }
        fnmatch_noflags(pat, &t_buf[..text.len()])
    } else {
        let t_low: Vec<u8> = text.iter().map(u8::to_ascii_lowercase).collect();
        fnmatch_noflags(pat, &t_low)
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
            if follow_effective && matches!(e, 2 | 20) {
                if let Ok(lst) = sys.stat(path, false) {
                    return Some(lst);
                }
            }
            if follow_effective && e == 40 {
                let msg = find_err(
                    &ctx.prog,
                    &format!("`{}': Too many levels of symbolic links", String::from_utf8_lossy(path)),
                );
                ctx.err_msg(sys, &msg);
            } else if !(depth > 0 && ctx.opts.ignore_readdir_race && e == 2) {
                let msg = find_err(
                    &ctx.prog,
                    &format!("`{}': No such file or directory", String::from_utf8_lossy(path)),
                );
                ctx.err_msg(sys, &msg);
            }
            None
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

fn resolve_time_field(
    sys: &mut Sys,
    ctx: &mut FindCtx,
    path: &[u8],
    depth: usize,
    follow_effective: bool,
    st_cache: &mut Option<FileStat>,
    field: Option<TimeField>,
) -> Option<(i64, i64)> {
    if field == Some(TimeField::Btime) {
        return sys.birth(path, follow_effective);
    }
    let st = ensure_stat(sys, ctx, path, depth, follow_effective, st_cache)?;
    match field {
        Some(TimeField::Atime) => Some((st.st_atime, st.st_atime_nsec)),
        Some(TimeField::Ctime) => Some((st.st_ctime, st.st_ctime_nsec)),
        Some(TimeField::Mtime) => Some((st.st_mtime, st.st_mtime_nsec)),
        Some(TimeField::Btime) => unreachable!(),
        None => {
            if cmp_ts(st.st_atime, st.st_atime_nsec, st.st_ctime, st.st_ctime_nsec)
                == core::cmp::Ordering::Less
            {
                return None;
            }
            let mut d_sec = st.st_ctime - st.st_atime;
            let mut d_nsec = st.st_ctime_nsec - st.st_atime_nsec;
            if d_nsec < 0 {
                d_nsec += NSEC_PER_SEC;
                d_sec -= 1;
            }
            Some((d_sec, d_nsec))
        }
    }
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
            !ctx.quit
                && eval_find_expr(sys, ctx, b, path, root, depth, st_cache, known_mode, follow_effective)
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
                let msg = find_err(&ctx.prog, &format!("cannot delete {}", String::from_utf8_lossy(path)));
                ctx.err_msg(sys, &msg);
                false
            }
        }
        FindExpr::Glob { kind, pat, icase } => match kind {
            GlobKind::Name => {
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
                match_glob(pat, base, *icase)
            }
            GlobKind::Path => match_glob(pat, path, *icase),
            GlobKind::LName => {
                let mode = st_cache.as_ref().map_or(known_mode, |s| s.st_mode);
                (mode & 0o170000) == 0o120000
                    && sys
                        .readlink(path)
                        .is_ok_and(|tgt| match_glob(pat, &tgt, *icase))
            }
        },
        FindExpr::Regex(re) => {
            matches!(re.match_anchored_expr(path), Some((end, _)) if end == path.len())
        }
        FindExpr::Type { mask, xtype } => {
            let mode = if *xtype {
                let ystat_follow = !follow_effective;
                match sys.stat(path, ystat_follow) {
                    Ok(s) => s.st_mode,
                    Err(_) if ystat_follow => st_cache.as_ref().map_or(known_mode, |s| s.st_mode),
                    Err(_) => return false,
                }
            } else {
                st_cache.as_ref().map_or(known_mode, |s| s.st_mode)
            };
            type_char_bit(mode_to_type_char(mode)).is_some_and(|b| (mask & b) != 0)
        }
        FindExpr::Empty => {
            let Some(st) = ensure_stat(sys, ctx, path, depth, follow_effective, st_cache) else {
                return false;
            };
            match st.st_mode & 0o170000 {
                0o100000 => st.st_size == 0,
                0o040000 => sys
                    .search_entries(path)
                    .is_ok_and(|e| e.iter().all(|(n, _)| n == b"." || n == b"..")),
                _ => false,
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
            let mask = if (st.st_mode & 0o170000) == 0o040000 {
                *dir_bits
            } else {
                *file_bits
            };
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
            let uid = ensure_stat(sys, ctx, path, depth, follow_effective, st_cache).map(|s| s.st_uid);
            uid.is_some_and(|u| ctx.user_name(u).is_none())
        }
        FindExpr::NoGroup => {
            let gid = ensure_stat(sys, ctx, path, depth, follow_effective, st_cache).map(|s| s.st_gid);
            gid.is_some_and(|g| ctx.group_name(g).is_none())
        }
        FindExpr::SameFile { dev, ino } => {
            ensure_stat(sys, ctx, path, depth, follow_effective, st_cache)
                .is_some_and(|st| st.st_dev == *dev && st.st_ino == *ino)
        }
        FindExpr::TimeCmp {
            field,
            cmp,
            ref_sec,
            ref_nsec,
            window,
        } => {
            let Some((ts_sec, ts_nsec)) =
                resolve_time_field(sys, ctx, path, depth, follow_effective, st_cache, *field)
            else {
                return false;
            };
            match cmp {
                CmpKind::Gt => cmp_ts(ts_sec, ts_nsec, *ref_sec, *ref_nsec).is_gt(),
                CmpKind::Lt => cmp_ts(ts_sec, ts_nsec, *ref_sec, *ref_nsec).is_lt(),
                CmpKind::Eq => {
                    let delta_ns = i128::from(ts_sec - *ref_sec) * 1_000_000_000
                        + i128::from(ts_nsec - *ref_nsec);
                    delta_ns > 0 && delta_ns <= i128::from(*window) * 1_000_000_000
                }
            }
        }
        FindExpr::Newer {
            field,
            ref_sec,
            ref_nsec,
        } => resolve_time_field(
            sys,
            ctx,
            path,
            depth,
            follow_effective,
            st_cache,
            Some(*field),
        )
        .is_some_and(|(ts_sec, ts_nsec)| cmp_ts(ts_sec, ts_nsec, *ref_sec, *ref_nsec).is_gt()),
        FindExpr::Print { nul, file } => {
            let term = [if *nul { 0u8 } else { b'\n' }];
            ctx.emit_to_target(sys, *file, path);
            ctx.emit_to_target(sys, *file, &term);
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
                    (*dir && b.pending_cwd.is_some() && b.pending_cwd != cwd_opt)
                        || (!b.pending_paths.is_empty() && b.pending_bytes + arg_val.len() + 1 > 65_536)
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
                let mut first_ch: Option<u8> = None;
                let mut pos_ch = [0u8; 1];
                loop {
                    match sys.read_stdin(&mut pos_ch) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            first_ch.get_or_insert(pos_ch[0]);
                            if pos_ch[0] == b'\n' {
                                break;
                            }
                        }
                    }
                }
                if !matches!(first_ch, Some(b'y' | b'Y')) {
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
    let (mut st_cache, known_mode) = if depth > 0
        && !follow_effective
        && !ctx.opts.xdev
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

    if is_dir
        && follow_effective
        && st_cache
            .as_ref()
            .is_some_and(|s| ancestors.contains(&(s.st_dev, s.st_ino)))
    {
        let msg = find_err(
            &ctx.prog,
            &format!(
                "File system loop detected; `{}' is part of the same file system loop as an ancestor.",
                String::from_utf8_lossy(path)
            ),
        );
        ctx.err_msg(sys, &msg);
        return;
    }

    let in_depth = ctx.opts.mindepth.is_none_or(|m| depth >= m)
        && ctx.opts.maxdepth.is_none_or(|m| depth <= m);
    ctx.pruned = false;
    if in_depth && !ctx.opts.depth_first {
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
    if is_dir && ctx.opts.maxdepth.is_none_or(|m| depth < m) && !ctx.pruned && !crossed {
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
                let msg = find_err(
                    &ctx.prog,
                    &format!("`{}': Permission denied", String::from_utf8_lossy(path)),
                );
                ctx.err_msg(sys, &msg);
            }
        }
        if st_cache.is_some() {
            ancestors.pop();
        }
    }
    if !ctx.quit && in_depth && ctx.opts.depth_first {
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
    let mut optimize = 0;
    while i < args.len() {
        match args[i] {
            b"-L" => follow_mode = FollowMode::Always,
            b"-P" => follow_mode = FollowMode::Never,
            b"-H" => follow_mode = FollowMode::CommandLine,
            [b'-', b'O', digits @ ..] => {
                let Some(level) = parse_u64_digits(digits).and_then(|n| u16::try_from(n).ok()) else {
                    emit_stderr(sys, b"find: invalid optimization level\n");
                    return 1;
                };
                optimize = level.max(1); // Explicit -O0 is equivalent to -O1.
            }
            b"-D" => {
                emit_stderr(sys, b"find: unsupported diagnostic option\n");
                return 1;
            }
            b"--" => {
                i += 1;
                break;
            }
            b"--help" => {
                return emit_stdout_exit(
                    sys,
                    prog,
                    b"Usage: find [-HLP] [-Olevel] [PATH...] [EXPRESSION]\n",
                    1,
                );
            }
            b"--version" => return emit_stdout_exit(sys, prog, b"find (Rustbox) 0.1.0\n", 1),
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
            optimize,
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
        tz: None,
        uid_map: None,
        gid_map: None,
        prog: prog.to_vec(),
    };

    let default_print = FindExpr::Print {
        nul: false,
        file: OutTarget::Stdout,
    };
    let mut pos = 0usize;
    let expr = if i < args.len() {
        match parse_find_expr(sys, &args[i..], &mut pos, &mut ctx) {
            Ok(e) if e.has_side_effect() => e,
            Ok(e) => FindExpr::And(Box::new(e), Box::new(default_print)),
            Err(msg) => {
                emit_stderr(sys, &msg);
                return 1;
            }
        }
    } else {
        default_print
    };

    if let Some(ref f0) = ctx.opts.files0_from {
        if !roots.is_empty() {
            emit_stderr(
                sys,
                format!(
                    "{}: extra operand `{}'\nfile operands cannot be combined with -files0-from\n",
                    String::from_utf8_lossy(prog),
                    String::from_utf8_lossy(&roots[0])
                )
                .as_bytes(),
            );
            return 1;
        }
        let is_stdin_path = f0.as_slice() == b"-";
        if ctx.opts.has_ok_action {
            if is_stdin_path {
                emit_stderr(
                    sys,
                    &find_err(
                        prog,
                        "option -files0-from reading from standard input cannot be combined with -ok, -okdir",
                    ),
                );
                return 1;
            }
            if let (Ok(st_f), Ok(st_in)) = (sys.stat(f0, true), sys.fstat_fd(0)) {
                if st_f.st_dev == st_in.st_dev && st_f.st_ino == st_in.st_ino && st_f.st_ino != 0 {
                    emit_stderr(
                        sys,
                        &find_err(
                            prog,
                            &format!(
                                "option -files0-from: standard input must not refer to the same file when combined with -ok, -okdir: `{}'",
                                String::from_utf8_lossy(f0)
                            ),
                        ),
                    );
                    return 1;
                }
            }
        }
        let data = match sys.env_file(f0) {
            Ok(d) => d,
            Err(_) if is_stdin_path => return 1,
            Err(e) => {
                let detail = if e == 21 {
                    format!("`{}': read error: Is a directory", String::from_utf8_lossy(f0))
                } else {
                    let reason = match e {
                        13 => "Permission denied",
                        20 => "Not a directory",
                        _ => "No such file or directory",
                    };
                    format!("cannot open `{}' for reading: {reason}", String::from_utf8_lossy(f0))
                };
                emit_stderr(sys, &find_err(prog, &detail));
                return 1;
            }
        };
        if !data.is_empty() {
            let body = data.strip_suffix(b"\0").unwrap_or(&data);
            let src_name = if is_stdin_path {
                String::from("(standard input)")
            } else {
                String::from_utf8_lossy(f0).into_owned()
            };
            for (idx, part) in body.split(|&b| b == 0).enumerate() {
                if part.is_empty() {
                    let msg = find_err(
                        prog,
                        &format!("`{src_name}':{}: invalid zero-length file name", idx + 1),
                    );
                    ctx.err_msg(sys, &msg);
                } else {
                    roots.push(part.to_vec());
                }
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
    for id in 0..ctx.exec_batches.len() {
        flush_exec_batch(sys, &mut ctx, id);
    }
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
    fn names(self) -> (&'static str, &'static str) {
        match self {
            XargsExcl::MaxArgs => ("--max-args", "--max-args/-n"),
            XargsExcl::MaxLines => ("--max-lines", "--max-lines/-l"),
            XargsExcl::Replace => ("--replace", "--replace/-I/-i"),
        }
    }
}

fn emit_xargs_excl_warn(sys: &mut Sys, prev: XargsExcl, next: XargsExcl) {
    let (pl, _) = prev.names();
    let (_, np) = next.names();
    emit_stderr(
        sys,
        format!(
            "xargs: warning: options {pl} and {np} are mutually exclusive, ignoring previous {pl} value\n"
        )
        .as_bytes(),
    );
}

fn set_xargs_excl(
    sys: &mut Sys,
    mode: XargsExcl,
    n: usize,
    rep_val: Option<Vec<u8>>,
    max_args: &mut Option<usize>,
    max_lines: &mut Option<usize>,
    replace_str: &mut Option<Vec<u8>>,
) {
    match mode {
        XargsExcl::MaxArgs => {
            if max_lines.take().is_some() {
                emit_xargs_excl_warn(sys, XargsExcl::MaxLines, XargsExcl::MaxArgs);
            }
            if replace_str.is_some() {
                if n == 1 {
                    *max_args = None;
                    return;
                }
                *replace_str = None;
                emit_xargs_excl_warn(sys, XargsExcl::Replace, XargsExcl::MaxArgs);
            }
            *max_args = Some(n);
        }
        XargsExcl::MaxLines => {
            if max_args.take().is_some() {
                emit_xargs_excl_warn(sys, XargsExcl::MaxArgs, XargsExcl::MaxLines);
            }
            if replace_str.take().is_some() {
                emit_xargs_excl_warn(sys, XargsExcl::Replace, XargsExcl::MaxLines);
            }
            *max_lines = Some(n);
        }
        XargsExcl::Replace => {
            if max_args.take().is_some() {
                emit_xargs_excl_warn(sys, XargsExcl::MaxArgs, XargsExcl::Replace);
            }
            if max_lines.take().is_some() {
                emit_xargs_excl_warn(sys, XargsExcl::MaxLines, XargsExcl::Replace);
            }
            *replace_str = rep_val;
        }
    }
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
        Ok(Self::from_reader(
            rustbox_sys::stream::Operand::explicit(name).open()?,
        ))
    }
    pub(super) fn from_reader(reader: rustbox_sys::stream::Reader) -> Self {
        Self {
            reader,
            buf: [0; 8192],
            pos: 0,
            end: 0,
        }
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

fn push_xargs_byte(buf: &mut Vec<u8>, c: u8, nul_warned: &mut bool, sys: &mut Sys) {
    if c == 0 {
        if !*nul_warned {
            emit_stderr(
                sys,
                b"xargs: WARNING: a NUL character occurred in the input.  It cannot be passed through in the argument list.  Did you mean to use the --null option?\n",
            );
            *nul_warned = true;
        }
    } else {
        buf.push(c);
    }
}

fn unmatched_quote_err(qc: u8) -> Vec<u8> {
    let kind = if qc == b'"' { "double" } else { "single" };
    format!(
        "xargs: unmatched {kind} quote; by default quotes are special to xargs unless you use the -0 option\n"
    )
    .into_bytes()
}

#[allow(clippy::too_many_arguments)]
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
    let is_eof_tok = |b: &[u8]| eof_str.is_some_and(|eof| !eof.is_empty() && b == eof);

    loop {
        if buf.len() >= 131072 {
            return Err(b"xargs: argument exceeds Linux string limit\n".to_vec());
        }
        let Some(c) = reader.byte().map_err(|e| e.into_bytes())? else {
            *eof_reached = true;
            if let LineState::Quote(qc) = state {
                return Err(unmatched_quote_err(qc));
            }
            if (!seen_arg && buf.is_empty()) || is_eof_tok(&buf) {
                return Ok(None);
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
                    return Err(unmatched_quote_err(qc));
                }
                if c == qc {
                    state = LineState::Norm;
                    seen_arg = true;
                } else {
                    push_xargs_byte(&mut buf, c, nul_warned, sys);
                }
                prevc = Some(c);
                continue;
            }
            LineState::Backslash => {
                state = LineState::Norm;
                seen_arg = true;
                push_xargs_byte(&mut buf, c, nul_warned, sys);
                prevc = Some(c);
                continue;
            }
            LineState::Norm => {}
        }

        if c == b'\n' {
            if !prevc.is_some_and(is_xargs_blank) {
                *lineno += 1;
            }
            if buf.is_empty() && !seen_arg {
                state = LineState::Space;
                prevc = Some(c);
                continue;
            }
            if is_eof_tok(&buf) {
                *eof_reached = true;
                return Ok(None);
            }
            *first_on_line = true;
            return Ok(Some(buf));
        }
        seen_arg = true;
        if !replace_mode && is_xargs_blank(c) {
            if is_eof_tok(&buf) {
                *eof_reached = true;
                return Ok(None);
            }
            *first_on_line = false;
            return Ok(Some(buf));
        }
        match c {
            b'\\' => state = LineState::Backslash,
            b'\'' | b'"' => state = LineState::Quote(c),
            _ => push_xargs_byte(&mut buf, c, nul_warned, sys),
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
    fn handle_outcome(
        sys: &mut Sys,
        cmd0: &[u8],
        outcome: TimeoutOutcome,
        status: &mut i32,
    ) -> Option<i32> {
        match outcome {
            TimeoutOutcome::Exited { code: 0, .. } => None,
            TimeoutOutcome::Exited { code: 255, .. } => {
                emit_stderr(
                    sys,
                    format!("{}: exited with status 255; aborting\n", String::from_utf8_lossy(cmd0))
                        .as_bytes(),
                );
                Some(124)
            }
            TimeoutOutcome::Exited { .. }
            | TimeoutOutcome::ForkFailed(_)
            | TimeoutOutcome::WaitFailed(_) => {
                *status = 123;
                None
            }
            TimeoutOutcome::Signaled { sig, .. } => {
                emit_stderr(
                    sys,
                    format!("{}: terminated by signal {sig}\n", String::from_utf8_lossy(cmd0))
                        .as_bytes(),
                );
                Some(125)
            }
            TimeoutOutcome::ExecFailed(e) => {
                emit_stderr(
                    sys,
                    format!("{}: cannot execute\n", String::from_utf8_lossy(cmd0)).as_bytes(),
                );
                Some(if e == 2 { 127 } else { 126 })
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

    fn finish(mut self, sys: &mut Sys) -> i32 {
        let mut error = None;
        while !self.running.is_empty() {
            if let Err(e) = self.reap_one(sys, false) {
                error.get_or_insert(e);
            }
        }
        error.unwrap_or(self.status)
    }

    fn finish_with_fatal(self, sys: &mut Sys, fatal: i32) -> i32 {
        let _ = self.finish(sys);
        fatal
    }

    fn submit(&mut self, sys: &mut Sys, cmd: &[Vec<u8>]) -> Option<i32> {
        while !self.running.is_empty() {
            match self.reap_one(sys, true) {
                Ok(true) => {}
                Ok(false) => break,
                Err(fatal) => return Some(fatal),
            }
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
                    Ok(true) => {}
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
                emit_stderr(
                    sys,
                    format!("{}: cannot execute\n", String::from_utf8_lossy(&cmd[0])).as_bytes(),
                );
                Some(if e == 2 { 127 } else { 126 })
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
    let (mut no_run_empty, mut trace, mut interactive, mut exit_if_too_big) =
        (false, false, false, false);
    let (mut show_limits, mut open_tty) = (false, false);
    let mut max_procs: Option<usize> = None;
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
    let opts = match parse_getopt_long(
        prog,
        args,
        specs,
        GetoptMode::StopAtFirstNonOpt,
        false,
        locale,
    ) {
        Ok(opts) => opts,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 1;
        }
    };
    for event in opts.events {
        let (key, arg) = match event {
            OptEvent::Help => {
                return emit_stdout_exit(
                    sys,
                    prog,
                    b"Usage: xargs [-0oprtx] [-a FILE] [-d DELIM] [-E EOF] [-I TEXT] [-L LINES] [-n COUNT] [-P JOBS] [-s BYTES] [COMMAND [ARG...]]\n",
                    1,
                );
            }
            OptEvent::Version => {
                return emit_stdout_exit(sys, prog, b"xargs (Rustbox) 0.1.0\n", 1);
            }
            OptEvent::Option { val: 256, .. } => {
                show_limits = true;
                continue;
            }
            OptEvent::Option { val, arg } => (val as u8, arg),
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
            b'i' | b'I' => set_xargs_excl(
                sys,
                XargsExcl::Replace,
                0,
                Some(arg.unwrap_or(b"{}").to_vec()),
                &mut max_args,
                &mut max_lines,
                &mut replace_str,
            ),
            _ => {
                let Some(n) = core::str::from_utf8(arg.unwrap_or(b"1"))
                    .ok()
                    .and_then(|v| v.parse::<usize>().ok())
                    .filter(|&n| n != 0 || key == b'P')
                else {
                    emit_stderr(sys, b"xargs: invalid numeric option\n");
                    return 1;
                };
                match key {
                    b'n' => set_xargs_excl(
                        sys,
                        XargsExcl::MaxArgs,
                        n,
                        None,
                        &mut max_args,
                        &mut max_lines,
                        &mut replace_str,
                    ),
                    b'l' | b'L' => set_xargs_excl(
                        sys,
                        XargsExcl::MaxLines,
                        n,
                        None,
                        &mut max_args,
                        &mut max_lines,
                        &mut replace_str,
                    ),
                    b's' => max_chars = Some(n),
                    b'P' => max_procs = Some(n),
                    _ => return 1,
                }
            }
        }
    }
    if show_limits {
        let env: usize = sys.env_raw_entries().iter().map(|e| e.len() + 1).sum();
        emit_stderr(
            sys,
            format!(
                "Your environment variables take up {env} bytes\nSize of command buffer we are actually using: {}\n",
                max_chars.unwrap_or(131072)
            )
            .as_bytes(),
        );
    }

    let cmd: Vec<Vec<u8>> = if !opts.operands.is_empty() {
        opts.operands.iter().map(|s| s.to_vec()).collect()
    } else {
        alloc::vec![b"echo".to_vec()]
    };

    if replace_str.as_ref().is_some_and(Vec::is_empty) {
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
            let res = if let Some(d) = delim {
                read_xargs_delim_token(&mut reader, d, &mut eof_reached, &mut lineno)
            } else {
                read_xargs_line_token(
                    &mut reader,
                    sys,
                    true,
                    eof_str.as_deref(),
                    &mut eof_reached,
                    &mut lineno,
                    &mut first_on_line,
                    &mut nul_warned,
                )
            };
            let line = match res {
                Ok(Some(v)) => v,
                Ok(None) => break,
                Err(msg) => {
                    emit_stderr(sys, &msg);
                    return runner.finish_with_fatal(sys, 1);
                }
            };
            let mut argv_owned = Vec::with_capacity(cmd.len());
            for part in &cmd {
                let mut replaced = Vec::new();
                let mut k = 0usize;
                while k < part.len() {
                    if part[k..].starts_with(rep) {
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
        return runner.finish(sys);
    }

    let effective_exit_if_too_big = exit_if_too_big || max_lines.is_some();
    let mut batch: Vec<Vec<u8>> = cmd.clone();
    let mut batch_items = 0usize;
    let mut cur_bytes = base_bytes;
    let mut batch_lines_start = 0usize;
    let mut ran_any = false;

    loop {
        let prev_lineno = lineno;
        let res = if let Some(d) = delim {
            read_xargs_delim_token(&mut reader, d, &mut eof_reached, &mut lineno)
        } else {
            read_xargs_line_token(
                &mut reader,
                sys,
                false,
                eof_str.as_deref(),
                &mut eof_reached,
                &mut lineno,
                &mut first_on_line,
                &mut nul_warned,
            )
        };
        let item = match res {
            Ok(Some(v)) => v,
            Ok(None) => break,
            Err(msg) => {
                if delim.is_none() && batch_items > 0 && !effective_exit_if_too_big {
                    let _ = runner.submit(sys, &batch);
                }
                emit_stderr(sys, &msg);
                return runner.finish_with_fatal(sys, 1);
            }
        };

        let over_lines =
            batch_items > 0 && max_lines.is_some_and(|ml| prev_lineno - batch_lines_start >= ml);
        let add_bytes = item.len() + 1;
        let over_chars = !over_lines && batch_items > 0 && cur_bytes + add_bytes > char_limit;
        if over_chars && effective_exit_if_too_big && (max_args.is_some() || max_lines.is_some()) {
            emit_stderr(sys, b"xargs: argument list too long\n");
            return runner.finish_with_fatal(sys, 1);
        }
        if over_lines || over_chars {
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
    runner.finish(sys)
}
