// SPDX-License-Identifier: GPL-3.0-or-later

//! POSIX.1-2024 system, manual, spool, and mail utilities:
//! `fuser`, `man`, `crontab`, `at`, `batch`, `lp`, and `mailx`.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::{format_error, short_program_name};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::mode::linux_makedev;
use rustbox_core::passwd::{lookup_uid_in_passwd, parse_loginuid};
use rustbox_core::posixtm::{civil_from_days, days_from_civil, parse_posixtime, utc_year_from_epoch};
use rustbox_core::utmp::{MONTH_ABBR, unix_to_ymd_hms_utc};
use rustbox_core::zlib_cramfs::zlib_decompress;
use rustbox_sys::{FileStat, Sys};

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, read_all_stdin, write_stdout_checked,
};
use crate::gzip_cmd::gzip_decompress_bytes;

const ENOENT: i32 = 2;
const EEXIST: i32 = 17;
const ENOSYS: i32 = 38;
const EOPNOTSUPP: i32 = 95;

const WEEKDAY_ABBR: [&[u8; 3]; 7] = [
    b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat",
];

// ============================================================================
// Shared byte/path/time/file helpers
// ============================================================================

fn trim_ascii_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn trim_ascii_ws_end(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn split_ascii_ws(s: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        while i < s.len() && s[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= s.len() {
            break;
        }
        let start = i;
        while i < s.len() && !s[i].is_ascii_whitespace() {
            i += 1;
        }
        out.push(&s[start..i]);
    }
    out
}

fn join_path(dir: &[u8], name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(dir.len() + name.len() + 1);
    out.extend_from_slice(dir);
    if !dir.is_empty() && !dir.ends_with(b"/") && !name.starts_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(name);
    out
}

fn parse_u64_ascii(s: &[u8]) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let mut val = 0u64;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(val)
}

fn parse_u32_ascii(s: &[u8]) -> Option<u32> {
    u32::try_from(parse_u64_ascii(s)?).ok()
}

fn parse_hex_u32(s: &[u8]) -> Option<u32> {
    if s.is_empty() {
        return None;
    }
    let mut val = 0u32;
    for &b in s {
        let d = match b {
            b'0'..=b'9' => u32::from(b - b'0'),
            b'a'..=b'f' => u32::from(b - b'a' + 10),
            b'A'..=b'F' => u32::from(b - b'A' + 10),
            _ => return None,
        };
        val = val.checked_mul(16)?.checked_add(d)?;
    }
    Some(val)
}

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

fn is_valid_single_component(name: &[u8]) -> bool {
    !name.is_empty()
        && name != b"."
        && name != b".."
        && !name.iter().any(|&b| b == b'/' || b == 0)
}

fn is_privileged_env_scrub(sys: &dyn Sys) -> bool {
    sys.is_at_secure() || sys.getuid() != sys.geteuid() || sys.getgid() != sys.getegid()
}

fn resolve_env_nonempty(sys: &dyn Sys, key: &[u8]) -> Option<Vec<u8>> {
    sys.env_var(key).filter(|v| !v.is_empty())
}

fn resolve_spool_dir(sys: &dyn Sys, env_key: &[u8], default_dir: &[u8]) -> Vec<u8> {
    if is_privileged_env_scrub(sys) {
        return default_dir.to_vec();
    }
    resolve_env_nonempty(sys, env_key).unwrap_or_else(|| default_dir.to_vec())
}

fn resolve_current_user(sys: &dyn Sys) -> Vec<u8> {
    let uid = sys.getuid();
    if let Ok(passwd) = sys.read_file(b"/etc/passwd") {
        if let Some(name) = lookup_uid_in_passwd(&passwd, uid) {
            if is_valid_single_component(name) {
                return name.to_vec();
            }
        }
    }
    format!("{uid}").into_bytes()
}

fn ensure_dir_exists(sys: &mut dyn Sys, path: &[u8], mode: u32) -> Result<(), i32> {
    if path.is_empty() || path == b"/" {
        return Ok(());
    }
    if sys.stat(path, true).is_ok() {
        return Ok(());
    }
    let mut cur = Vec::with_capacity(path.len());
    let mut i = 0;
    if path[0] == b'/' {
        cur.push(b'/');
        i = 1;
    }
    while i < path.len() {
        while i < path.len() && path[i] == b'/' {
            i += 1;
        }
        if i >= path.len() {
            break;
        }
        let start = i;
        while i < path.len() && path[i] != b'/' {
            i += 1;
        }
        if cur.len() > 1 || (cur.len() == 1 && cur[0] != b'/') {
            cur.push(b'/');
        }
        cur.extend_from_slice(&path[start..i]);
        if sys.stat(&cur, true).is_err() {
            match sys.mkdir(&cur, mode) {
                Ok(()) | Err(EEXIST) => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

fn write_file_create(
    sys: &mut dyn Sys,
    path: &[u8],
    data: &[u8],
    mode: u32,
    excl: bool,
) -> Result<(), i32> {
    let fd = sys.open_create_mode(path, mode, !excl, excl)?;
    let wr = sys.write_fd(fd, data);
    let cl = sys.close_fd(fd);
    wr?;
    cl
}

fn append_file_bytes(sys: &mut dyn Sys, path: &[u8], data: &[u8]) -> Result<(), i32> {
    match sys.open_write_target(path, true) {
        Ok(fd) => {
            let wr = sys.write_fd(fd, data);
            let cl = sys.close_fd(fd);
            wr?;
            cl
        }
        Err(EOPNOTSUPP) | Err(ENOSYS) => {
            let mut existing = sys.read_file(path).unwrap_or_default();
            existing.extend_from_slice(data);
            write_file_create(sys, path, &existing, 0o600, false)
        }
        Err(e) => Err(e),
    }
}

fn format_ctime_date(unix_sec: i64) -> Vec<u8> {
    let days = unix_sec.div_euclid(86_400);
    let wday = (days + 4).rem_euclid(7) as usize;
    let (y, m, d, hh, mm, ss) = unix_to_ymd_hms_utc(unix_sec);
    let wname = core::str::from_utf8(WEEKDAY_ABBR[wday]).unwrap_or("Thu");
    let mname = core::str::from_utf8(MONTH_ABBR[(m as usize).saturating_sub(1).min(11)])
        .unwrap_or("Jan");
    format!("{wname} {mname} {d:2} {hh:02}:{mm:02}:{ss:02} {y:04}").into_bytes()
}

fn format_rfc5322_date(unix_sec: i64) -> Vec<u8> {
    let days = unix_sec.div_euclid(86_400);
    let wday = (days + 4).rem_euclid(7) as usize;
    let (y, m, d, hh, mm, ss) = unix_to_ymd_hms_utc(unix_sec);
    let wname = core::str::from_utf8(WEEKDAY_ABBR[wday]).unwrap_or("Thu");
    let mname = core::str::from_utf8(MONTH_ABBR[(m as usize).saturating_sub(1).min(11)])
        .unwrap_or("Jan");
    format!("{wname}, {d:02} {mname} {y:04} {hh:02}:{mm:02}:{ss:02} +0000").into_bytes()
}

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(c) => c,
    }
}

fn check_access_allow_deny(
    sys: &dyn Sys,
    allow_paths: &[&[u8]],
    deny_paths: &[&[u8]],
    user: &[u8],
) -> bool {
    if sys.getuid() == 0 {
        return true;
    }
    for &ap in allow_paths {
        match sys.read_file(ap) {
            Ok(bytes) => {
                return bytes
                    .split(|&b| b == b'\n')
                    .any(|line| trim_ascii_ws(line) == user);
            }
            Err(ENOENT) => {}
            Err(_) => return false,
        }
    }
    for &dp in deny_paths {
        match sys.read_file(dp) {
            Ok(bytes) => {
                return !bytes
                    .split(|&b| b == b'\n')
                    .any(|line| trim_ascii_ws(line) == user);
            }
            Err(ENOENT) => {}
            Err(_) => return false,
        }
    }
    false
}

// ============================================================================
// 1. fuser [-cfu] file...
// ============================================================================

const FUSER_SPECS: [OptSpec<'static>; 3] = [
    OptSpec { long: "", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
];

const FUSER_HELP: &[u8] = b"\
Usage: fuser [-cfu] file...\n\
Report process IDs using files or file systems.\n\
  -c  report processes using any file on the mounted file system\n\
  -f  report only for the named files\n\
  -u  append user name in parentheses to stderr output\n";

fn stat_proc_link(sys: &dyn Sys, link_path: &[u8]) -> Option<FileStat> {
    if let Ok(st) = sys.stat(link_path, true) {
        return Some(st);
    }
    let target = sys.readlink(link_path).ok()?;
    sys.stat(&target, true).ok()
}

fn fuser_stat_matches(target: &FileStat, cand: &FileStat, match_fs: bool) -> bool {
    if match_fs {
        cand.dev == target.dev
    } else {
        cand.dev == target.dev && cand.ino == target.ino
    }
}

fn fuser_maps_matches(sys: &dyn Sys, maps_path: &[u8], target: &FileStat, match_fs: bool) -> bool {
    let Ok(bytes) = sys.read_file(maps_path) else {
        return false;
    };
    for line in bytes.split(|&b| b == b'\n') {
        let fields = split_ascii_ws(line);
        if fields.len() < 5 {
            continue;
        }
        let Some(colon) = fields[3].iter().position(|&b| b == b':') else {
            continue;
        };
        let Some(maj) = parse_hex_u32(&fields[3][..colon]) else {
            continue;
        };
        let Some(min) = parse_hex_u32(&fields[3][colon + 1..]) else {
            continue;
        };
        let Some(ino) = parse_u64_ascii(fields[4]) else {
            continue;
        };
        if ino == 0 {
            continue;
        }
        let dev = linux_makedev(maj, min);
        if match_fs {
            if dev == target.dev {
                return true;
            }
        } else if dev == target.dev && ino == target.ino {
            return true;
        }
    }
    false
}

fn proc_uid(sys: &dyn Sys, pid_dir: &[u8]) -> u32 {
    if let Ok(st) = sys.stat(pid_dir, true) {
        if st.uid != 0 {
            return st.uid;
        }
    }
    let status_path = join_path(pid_dir, b"status");
    if let Ok(bytes) = sys.read_file(&status_path) {
        for line in bytes.split(|&b| b == b'\n') {
            if let Some(rest) = line.strip_prefix(b"Uid:") {
                let fields = split_ascii_ws(rest);
                if let Some(uid_s) = fields.first() {
                    if let Some(uid) = parse_u32_ascii(uid_s) {
                        return uid;
                    }
                }
            }
        }
    }
    let loginuid_path = join_path(pid_dir, b"loginuid");
    if let Ok(bytes) = sys.read_file(&loginuid_path) {
        if let Some(uid) = parse_loginuid(&bytes) {
            return uid;
        }
    }
    sys.stat(pid_dir, true).map(|s| s.uid).unwrap_or(0)
}

/// POSIX `fuser [-cfu] file...` implementation.
pub fn run_fuser(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &FUSER_SPECS,
        GetoptMode::StopAtFirstNonOpt,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut is_c_mount = false;
    let mut show_user = false;
    for ev in &parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, program_name, FUSER_HELP),
            OptEvent::Version => {
                let msg = format!("{} (rustbox) 1.0\n", StringLossy(short_program_name(program_name)));
                return emit_out(sys, program_name, msg.as_bytes());
            }
            OptEvent::Option { val, .. } => match *val as u8 {
                b'c' => is_c_mount = true,
                b'f' => is_c_mount = false,
                b'u' => show_user = true,
                _ => {}
            },
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_error(program_name, None, b"missing file operand"));
        return 1;
    }

    let passwd_bytes = if show_user {
        sys.read_file(b"/etc/passwd").ok()
    } else {
        None
    };

    let mut pids: Vec<u32> = Vec::new();
    if let Ok(entries) = sys.read_dir(b"/proc") {
        for (name, _) in entries {
            if let Some(pid) = parse_u32_ascii(&name) {
                pids.push(pid);
            }
        }
    }
    pids.sort_unstable();
    pids.dedup();

    let mut any_matched = false;
    let mut had_error = false;

    for &file_path in &parsed.operands {
        let target_st = match sys.stat(file_path, !is_c_mount) {
            Ok(st) => st,
            Err(errno) => {
                emit_stderr(sys, &format_error(program_name, Some(errno), file_path));
                had_error = true;
                continue;
            }
        };

        let mut matches: Vec<(u32, Vec<u8>, Option<Vec<u8>>)> = Vec::new();
        for &pid in &pids {
            let pid_dir = format!("/proc/{pid}").into_bytes();
            let mut flags = Vec::new();

            if let Some(st) = stat_proc_link(sys, &join_path(&pid_dir, b"cwd")) {
                if fuser_stat_matches(&target_st, &st, is_c_mount) {
                    flags.push(b'c');
                }
            }
            if let Some(st) = stat_proc_link(sys, &join_path(&pid_dir, b"exe")) {
                if fuser_stat_matches(&target_st, &st, is_c_mount) {
                    flags.push(b'e');
                }
            }
            let fd_dir = join_path(&pid_dir, b"fd");
            if let Ok(fds) = sys.read_dir(&fd_dir) {
                for (fd_name, _) in fds {
                    if fd_name == b"." || fd_name == b".." {
                        continue;
                    }
                    if let Some(st) = stat_proc_link(sys, &join_path(&fd_dir, &fd_name)) {
                        if fuser_stat_matches(&target_st, &st, is_c_mount) {
                            flags.push(b'f');
                            break;
                        }
                    }
                }
            }
            if let Some(st) = stat_proc_link(sys, &join_path(&pid_dir, b"root")) {
                if fuser_stat_matches(&target_st, &st, is_c_mount) {
                    flags.push(b'r');
                }
            }
            if fuser_maps_matches(sys, &join_path(&pid_dir, b"maps"), &target_st, is_c_mount) {
                flags.push(b'm');
            }

            if !flags.is_empty() {
                let uname = if show_user {
                    let uid = proc_uid(sys, &pid_dir);
                    let resolved = passwd_bytes
                        .as_deref()
                        .and_then(|pw| lookup_uid_in_passwd(pw, uid))
                        .map(|n| n.to_vec())
                        .unwrap_or_else(|| format!("{uid}").into_bytes());
                    Some(resolved)
                } else {
                    None
                };
                matches.push((pid, flags, uname));
            }
        }

        emit_stderr(sys, file_path);
        emit_stderr(sys, b":");
        if !matches.is_empty() {
            any_matched = true;
            for (pid, flags, uname) in matches {
                let pid_bytes = format!(" {pid}").into_bytes();
                if write_stdout_checked(sys, program_name, &pid_bytes, 1).is_err() {
                    return 1;
                }
                emit_stderr(sys, &flags);
                if let Some(u) = uname {
                    emit_stderr(sys, b"(");
                    emit_stderr(sys, &u);
                    emit_stderr(sys, b")");
                }
            }
            if write_stdout_checked(sys, program_name, b"\n", 1).is_err() {
                return 1;
            }
        }
        emit_stderr(sys, b"\n");
    }

    if any_matched || !had_error { 0 } else { 1 }
}

struct StringLossy<'a>(&'a [u8]);

impl core::fmt::Display for StringLossy<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for &b in self.0 {
            if (0x20..=0x7e).contains(&b) {
                f.write_str(core::str::from_utf8(&[b]).unwrap_or("?"))?;
            } else {
                write!(f, "\\x{b:02x}")?;
            }
        }
        Ok(())
    }
}

// ============================================================================
// 2. man [-k] [-M path] [-P pager] [[section] name...]
// ============================================================================

const MAN_SPECS: [OptSpec<'static>; 4] = [
    OptSpec { long: "apropos", short: Some(b'k'), arg_kind: OptArgKind::None, val: b'k' as i32 },
    OptSpec { long: "manpath", short: Some(b'M'), arg_kind: OptArgKind::Required, val: b'M' as i32 },
    OptSpec { long: "pager", short: Some(b'P'), arg_kind: OptArgKind::Required, val: b'P' as i32 },
    OptSpec { long: "whatis", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
];

const MAN_HELP: &[u8] = b"\
Usage: man [-k] [-M path] [-P pager] [[section] name...]\n\
Display online manual pages or search manual page descriptions.\n\
  -k          search short manual page descriptions for keywords\n\
  -M path     colon-separated search path for manual pages\n\
  -P pager    pager command for terminal output\n";

const DEFAULT_MANPATH: &[u8] = b"/usr/local/share/man:/usr/local/man:/usr/share/man:/usr/man";
const DEFAULT_SECTIONS: [&[u8]; 10] = [
    b"1", b"1p", b"2", b"3", b"3p", b"4", b"5", b"6", b"7", b"8",
];

fn decompress_man_bytes(raw: &[u8]) -> Vec<u8> {
    if raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
        if let Ok(dec) = gzip_decompress_bytes(raw) {
            return dec;
        }
        // Fallback: skip RFC 1952 gzip header and attempt raw zlib/deflate if wrapped.
        if let Some(off) = skip_gzip_header(raw) {
            if let Ok(dec) = zlib_decompress(&raw[off..], 16 * 1024 * 1024) {
                return dec;
            }
        }
    } else if raw.len() >= 6 && (raw[0] & 0x0f) == 8 {
        if let Ok(dec) = zlib_decompress(raw, 16 * 1024 * 1024) {
            return dec;
        }
    }
    raw.to_vec()
}

fn skip_gzip_header(src: &[u8]) -> Option<usize> {
    if src.len() < 10 || src[0] != 0x1f || src[1] != 0x8b || src[2] != 8 {
        return None;
    }
    let flg = src[3];
    let mut pos = 10usize;
    if (flg & 0x04) != 0 {
        let xlen = u16::from_le_bytes([*src.get(pos)?, *src.get(pos + 1)?]) as usize;
        pos = pos.checked_add(2 + xlen)?;
    }
    if (flg & 0x08) != 0 {
        while *src.get(pos)? != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if (flg & 0x10) != 0 {
        while *src.get(pos)? != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if (flg & 0x02) != 0 {
        pos = pos.checked_add(2)?;
    }
    if pos <= src.len() { Some(pos) } else { None }
}

fn is_section_token(tok: &[u8]) -> bool {
    if tok.is_empty() || tok.len() > 4 {
        return false;
    }
    if matches!(tok, b"n" | b"l" | b"p") {
        return true;
    }
    tok[0].is_ascii_digit() && tok[1..].iter().all(|b| b.is_ascii_alphanumeric())
}

fn parse_troff_args(mut s: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        while let Some(&b) = s.first() {
            if b == b' ' || b == b'\t' {
                s = &s[1..];
            } else {
                break;
            }
        }
        if s.is_empty() {
            break;
        }
        if s[0] == b'"' {
            s = &s[1..];
            let mut arg = Vec::new();
            while !s.is_empty() {
                if s[0] == b'"' {
                    if s.len() > 1 && s[1] == b'"' {
                        arg.push(b'"');
                        s = &s[2..];
                        continue;
                    }
                    s = &s[1..];
                    break;
                }
                arg.push(s[0]);
                s = &s[1..];
            }
            out.push(arg);
        } else {
            let mut end = 0;
            while end < s.len() && s[end] != b' ' && s[end] != b'\t' {
                end += 1;
            }
            out.push(s[..end].to_vec());
            s = &s[end..];
        }
    }
    out
}

fn unescape_troff_inline(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'\\' && i + 1 < s.len() {
            let next = s[i + 1];
            match next {
                b'"' => break, // troff inline comment \"
                b'-' => {
                    out.push(b'-');
                    i += 2;
                }
                b'.' => {
                    out.push(b'.');
                    i += 2;
                }
                b'\\' | b'e' | b'E' => {
                    out.push(b'\\');
                    i += 2;
                }
                b' ' | b'~' | b'0' => {
                    out.push(b' ');
                    i += 2;
                }
                b'|' | b'^' | b'&' | b'%' | b':' | b'c' | b'p' => {
                    i += 2;
                }
                b'f' => {
                    i += 2;
                    if i < s.len() {
                        if s[i] == b'(' && i + 2 < s.len() {
                            i += 3;
                        } else if s[i] == b'[' {
                            while i < s.len() && s[i] != b']' {
                                i += 1;
                            }
                            if i < s.len() {
                                i += 1;
                            }
                        } else {
                            i += 1;
                        }
                    }
                }
                b's' => {
                    i += 2;
                    if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
                        i += 1;
                    }
                    if i < s.len() && s[i] == b'(' && i + 2 < s.len() {
                        i += 3;
                    } else {
                        while i < s.len() && s[i].is_ascii_digit() {
                            i += 1;
                        }
                    }
                }
                b'(' if i + 3 < s.len() => {
                    let sym = &s[i + 2..i + 4];
                    match sym {
                        b"bu" => out.push(b'*'),
                        b"em" => out.extend_from_slice(b"--"),
                        b"en" | b"hy" | b"mi" => out.push(b'-'),
                        b"lq" | b"rq" => out.push(b'"'),
                        b"oq" | b"cq" => out.push(b'\''),
                        b"co" => out.extend_from_slice(b"(c)"),
                        b"rg" => out.extend_from_slice(b"(R)"),
                        b"tm" => out.extend_from_slice(b"(TM)"),
                        _ => {}
                    }
                    i += 4;
                }
                b'*' => {
                    i += 2;
                    if i < s.len() && s[i] == b'(' && i + 2 < s.len() {
                        let name = &s[i + 1..i + 3];
                        if name == b"lq" || name == b"rq" {
                            out.push(b'"');
                        }
                        i += 3;
                    } else if i < s.len() && s[i] == b'[' {
                        while i < s.len() && s[i] != b']' {
                            i += 1;
                        }
                        if i < s.len() {
                            i += 1;
                        }
                    } else if i < s.len() {
                        i += 1;
                    }
                }
                _ => {
                    out.push(next);
                    i += 2;
                }
            }
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    out
}

fn push_indented(out: &mut Vec<u8>, indent: usize, text: &[u8]) {
    if text.is_empty() {
        return;
    }
    for _ in 0..indent {
        out.push(b' ');
    }
    out.extend_from_slice(text);
    out.push(b'\n');
}

fn ensure_blank_line(out: &mut Vec<u8>) {
    if out.is_empty() {
        return;
    }
    if !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    if !out.ends_with(b"\n\n") {
        out.push(b'\n');
    }
}

fn join_args_spaced(args: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (idx, a) in args.iter().enumerate() {
        if idx > 0 {
            out.push(b' ');
        }
        out.extend_from_slice(&unescape_troff_inline(a));
    }
    out
}

fn join_args_alternating(args: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for a in args {
        out.extend_from_slice(&unescape_troff_inline(a));
    }
    out
}

fn format_mdoc_inline(tokens: &[Vec<u8>], cur_nm: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    let mut need_space = false;
    while i < tokens.len() {
        let tok = tokens[i].as_slice();
        match tok {
            b"Fl" => {
                if need_space {
                    out.push(b' ');
                }
                out.push(b'-');
                if i + 1 < tokens.len() {
                    i += 1;
                    out.extend_from_slice(&unescape_troff_inline(&tokens[i]));
                }
                need_space = true;
            }
            b"Ar" | b"Pa" | b"Ev" | b"Cm" | b"Ic" | b"Em" | b"Sy" | b"Li" | b"Dv" | b"Va" => {
                if i + 1 < tokens.len() {
                    if need_space {
                        out.push(b' ');
                    }
                    i += 1;
                    out.extend_from_slice(&unescape_troff_inline(&tokens[i]));
                    need_space = true;
                }
            }
            b"Nm" => {
                if need_space {
                    out.push(b' ');
                }
                if i + 1 < tokens.len()
                    && !matches!(
                        tokens[i + 1].as_slice(),
                        b"." | b"," | b":" | b";" | b")" | b"]"
                    )
                {
                    i += 1;
                    out.extend_from_slice(&unescape_troff_inline(&tokens[i]));
                } else {
                    out.extend_from_slice(cur_nm);
                }
                need_space = true;
            }
            b"Op" => {
                if need_space {
                    out.push(b' ');
                }
                out.push(b'[');
                let inner = format_mdoc_inline(&tokens[i + 1..], cur_nm);
                out.extend_from_slice(&inner);
                out.push(b']');
                break;
            }
            b"Xr" => {
                if i + 2 < tokens.len() {
                    if need_space {
                        out.push(b' ');
                    }
                    out.extend_from_slice(&unescape_troff_inline(&tokens[i + 1]));
                    out.push(b'(');
                    out.extend_from_slice(&unescape_troff_inline(&tokens[i + 2]));
                    out.push(b')');
                    i += 2;
                    need_space = true;
                }
            }
            b"Dq" => {
                if need_space {
                    out.push(b' ');
                }
                out.push(b'"');
                if i + 1 < tokens.len() {
                    i += 1;
                    out.extend_from_slice(&unescape_troff_inline(&tokens[i]));
                }
                out.push(b'"');
                need_space = true;
            }
            b"Sq" | b"Ql" => {
                if need_space {
                    out.push(b' ');
                }
                out.push(b'\'');
                if i + 1 < tokens.len() {
                    i += 1;
                    out.extend_from_slice(&unescape_troff_inline(&tokens[i]));
                }
                out.push(b'\'');
                need_space = true;
            }
            b"." | b"," | b":" | b";" | b")" | b"]" => {
                out.extend_from_slice(tok);
                need_space = true;
            }
            _ => {
                if need_space {
                    out.push(b' ');
                }
                out.extend_from_slice(&unescape_troff_inline(tok));
                need_space = true;
            }
        }
        i += 1;
    }
    out
}

/// Format troff/mdoc manual page source into readable plain text.
fn format_man_page(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut base_indent = 7usize;
    let mut extra_indent = 0usize;
    let mut no_fill = false;
    let mut tp_pending = false;
    let mut tp_body = false;
    let mut cur_nm = Vec::new();

    for raw_line in raw.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.starts_with(b".\\\"") || line.starts_with(b"'\\\"") {
            continue;
        }
        if line.starts_with(b".") || line.starts_with(b"'") {
            let trimmed = trim_ascii_ws(&line[1..]);
            if trimmed.is_empty() {
                continue;
            }
            let mut sp = 0;
            while sp < trimmed.len() && !trimmed[sp].is_ascii_whitespace() {
                sp += 1;
            }
            let mac = &trimmed[..sp];
            let rest = trim_ascii_ws(&trimmed[sp..]);
            let args = parse_troff_args(rest);

            match mac {
                b"TH" => {
                    let title = args.first().map(|v| unescape_troff_inline(v)).unwrap_or_default();
                    let sec = args.get(1).map(|v| unescape_troff_inline(v)).unwrap_or_default();
                    if !title.is_empty() {
                        out.extend_from_slice(&title);
                        if !sec.is_empty() {
                            out.push(b'(');
                            out.extend_from_slice(&sec);
                            out.push(b')');
                        }
                        if let Some(man) = args.get(4) {
                            let m = unescape_troff_inline(man);
                            if !m.is_empty() {
                                out.extend_from_slice(b"  ");
                                out.extend_from_slice(&m);
                            }
                        }
                        out.push(b'\n');
                    }
                    tp_pending = false;
                    tp_body = false;
                }
                b"Dt" => {
                    let title = args.first().map(|v| unescape_troff_inline(v)).unwrap_or_default();
                    let sec = args.get(1).map(|v| unescape_troff_inline(v)).unwrap_or_default();
                    if !title.is_empty() {
                        out.extend_from_slice(&title);
                        if !sec.is_empty() {
                            out.push(b'(');
                            out.extend_from_slice(&sec);
                            out.push(b')');
                        }
                        out.push(b'\n');
                    }
                }
                b"Dd" | b"Os" | b"ds" | b"nr" | b"ad" | b"na" | b"hy" | b"nh" | b"ft"
                | b"ps" | b"vs" | b"if" | b"ie" | b"el" | b"de" | b"ig" | b".." | b"so"
                | b"IX" | b"\"#" => {}
                b"SH" | b"Sh" => {
                    ensure_blank_line(&mut out);
                    let heading = join_args_spaced(&args);
                    out.extend_from_slice(&heading);
                    out.push(b'\n');
                    extra_indent = 0;
                    tp_pending = false;
                    tp_body = false;
                }
                b"SS" | b"Ss" => {
                    ensure_blank_line(&mut out);
                    let sub = join_args_spaced(&args);
                    push_indented(&mut out, 3, &sub);
                    extra_indent = 0;
                    tp_pending = false;
                    tp_body = false;
                }
                b"PP" | b"LP" | b"P" | b"Pp" => {
                    ensure_blank_line(&mut out);
                    tp_pending = false;
                    tp_body = false;
                }
                b"TP" => {
                    ensure_blank_line(&mut out);
                    tp_pending = true;
                    tp_body = false;
                }
                b"IP" => {
                    ensure_blank_line(&mut out);
                    if let Some(tag) = args.first() {
                        let t = unescape_troff_inline(tag);
                        push_indented(&mut out, base_indent + extra_indent, &t);
                    }
                    tp_pending = false;
                    tp_body = true;
                }
                b"RS" => {
                    extra_indent = extra_indent.saturating_add(4);
                }
                b"RE" => {
                    extra_indent = extra_indent.saturating_sub(4);
                }
                b"nf" => no_fill = true,
                b"fi" => no_fill = false,
                b"br" | b"sp" => {
                    if !out.is_empty() && !out.ends_with(b"\n") {
                        out.push(b'\n');
                    }
                    if mac == b"sp" {
                        out.push(b'\n');
                    }
                }
                b"B" | b"I" | b"R" | b"SB" | b"SM" => {
                    let txt = join_args_spaced(&args);
                    let indent = if tp_pending {
                        tp_pending = false;
                        tp_body = true;
                        base_indent + extra_indent
                    } else if tp_body {
                        base_indent + extra_indent + 4
                    } else {
                        base_indent + extra_indent
                    };
                    push_indented(&mut out, indent, &txt);
                }
                b"BR" | b"BI" | b"IR" | b"IB" | b"RB" | b"RI" => {
                    let txt = join_args_alternating(&args);
                    let indent = if tp_pending {
                        tp_pending = false;
                        tp_body = true;
                        base_indent + extra_indent
                    } else if tp_body {
                        base_indent + extra_indent + 4
                    } else {
                        base_indent + extra_indent
                    };
                    push_indented(&mut out, indent, &txt);
                }
                b"Nm" => {
                    if let Some(first) = args.first() {
                        cur_nm = unescape_troff_inline(first);
                    }
                    let txt = format_mdoc_inline(
                        &core::iter::once(b"Nm".to_vec())
                            .chain(args.into_iter())
                            .collect::<Vec<_>>(),
                        &cur_nm,
                    );
                    push_indented(&mut out, base_indent + extra_indent, &txt);
                }
                b"Nd" => {
                    let txt = join_args_spaced(&args);
                    let mut line_out = Vec::from(&b"- "[..]);
                    line_out.extend_from_slice(&txt);
                    push_indented(&mut out, base_indent + extra_indent, &line_out);
                }
                b"Bl" => {
                    extra_indent = extra_indent.saturating_add(4);
                }
                b"El" => {
                    extra_indent = extra_indent.saturating_sub(4);
                    tp_body = false;
                }
                b"It" => {
                    ensure_blank_line(&mut out);
                    let txt = format_mdoc_inline(&args, &cur_nm);
                    push_indented(&mut out, base_indent + extra_indent, &txt);
                    tp_body = true;
                }
                b"Fl" | b"Ar" | b"Op" | b"Pa" | b"Ev" | b"Xr" | b"Dq" | b"Sq" | b"Ql"
                | b"Em" | b"Sy" | b"Li" => {
                    let mut all = Vec::with_capacity(args.len() + 1);
                    all.push(mac.to_vec());
                    all.extend(args);
                    let txt = format_mdoc_inline(&all, &cur_nm);
                    push_indented(&mut out, base_indent + extra_indent, &txt);
                }
                _ => {
                    if !args.is_empty() {
                        let txt = join_args_spaced(&args);
                        push_indented(&mut out, base_indent + extra_indent, &txt);
                    }
                }
            }
            let _ = no_fill;
            base_indent = 7;
        } else {
            let txt = unescape_troff_inline(line);
            let cleaned = trim_ascii_ws_end(&txt);
            if cleaned.is_empty() {
                if no_fill {
                    out.push(b'\n');
                }
                continue;
            }
            let indent = if tp_pending {
                tp_pending = false;
                tp_body = true;
                base_indent + extra_indent
            } else if tp_body {
                base_indent + extra_indent + 4
            } else {
                base_indent + extra_indent
            };
            push_indented(&mut out, indent, cleaned);
        }
    }

    if !out.is_empty() && !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    out
}

fn find_man_page(
    sys: &dyn Sys,
    manpath: &[u8],
    section: Option<&[u8]>,
    name: &[u8],
) -> Option<Vec<u8>> {
    if !is_valid_single_component(name) {
        return None;
    }
    if let Some(sec) = section {
        if !is_valid_single_component(sec) {
            return None;
        }
    }
    let sections: Vec<&[u8]> = match section {
        Some(sec) => vec![sec],
        None => DEFAULT_SECTIONS.to_vec(),
    };

    for dir in manpath.split(|&b| b == b':') {
        if dir.is_empty() {
            continue;
        }
        for &sec in &sections {
            let mut sec_dir_name = Vec::from(&b"man"[..]);
            sec_dir_name.extend_from_slice(sec);
            let sec_dir = join_path(dir, &sec_dir_name);

            let candidates = [
                format!(
                    "{}.{}.gz",
                    StringLossy(name),
                    StringLossy(sec)
                )
                .into_bytes(),
                format!("{}.{}", StringLossy(name), StringLossy(sec)).into_bytes(),
                format!("{}.gz", StringLossy(name)).into_bytes(),
                name.to_vec(),
            ];

            for cand in &candidates {
                let full = join_path(&sec_dir, cand);
                if let Ok(raw) = sys.read_file(&full) {
                    return Some(decompress_man_bytes(&raw));
                }
            }

            if let Ok(entries) = sys.read_dir(&sec_dir) {
                let mut prefix = name.to_vec();
                prefix.push(b'.');
                for (fname, _) in entries {
                    if fname == name || fname.starts_with(&prefix) {
                        let full = join_path(&sec_dir, &fname);
                        if let Ok(raw) = sys.read_file(&full) {
                            return Some(decompress_man_bytes(&raw));
                        }
                    }
                }
            }
        }
    }
    None
}

fn extract_man_name_line(raw: &[u8], fallback_name: &[u8], sec: &[u8]) -> Option<Vec<u8>> {
    let mut in_name = false;
    for raw_line in raw.split(|&b| b == b'\n') {
        let line = trim_ascii_ws(raw_line);
        if line.is_empty() || line.starts_with(b".\\\"") {
            continue;
        }
        if line.starts_with(b".SH") || line.starts_with(b".Sh") {
            let rest = trim_ascii_ws(&line[3..]);
            let args = parse_troff_args(rest);
            let heading = join_args_spaced(&args);
            if heading.eq_ignore_ascii_case(b"NAME") {
                in_name = true;
                continue;
            } else if in_name {
                break;
            }
        }
        if in_name {
            let cleaned = if line.starts_with(b".Nm") || line.starts_with(b".Nd") {
                let mut parts = Vec::new();
                for sub in raw.split(|&b| b == b'\n') {
                    let s = trim_ascii_ws(sub);
                    if s.starts_with(b".Nm") {
                        let a = parse_troff_args(trim_ascii_ws(&s[3..]));
                        parts.push(join_args_spaced(&a));
                    } else if s.starts_with(b".Nd") {
                        let a = parse_troff_args(trim_ascii_ws(&s[3..]));
                        let mut nd = Vec::from(&b"- "[..]);
                        nd.extend_from_slice(&join_args_spaced(&a));
                        parts.push(nd);
                        break;
                    }
                }
                let mut out = Vec::new();
                for (idx, p) in parts.iter().enumerate() {
                    if idx > 0 {
                        out.push(b' ');
                    }
                    out.extend_from_slice(p);
                }
                out
            } else {
                unescape_troff_inline(line)
            };
            let mut out = Vec::new();
            out.extend_from_slice(fallback_name);
            out.extend_from_slice(b" (");
            out.extend_from_slice(sec);
            out.extend_from_slice(b") ");
            if let Some(dash) = cleaned.windows(2).position(|w| w == b"- " || w == b" -") {
                let desc = trim_ascii_ws(&cleaned[dash..]);
                out.extend_from_slice(desc);
            } else {
                out.extend_from_slice(b"- ");
                out.extend_from_slice(trim_ascii_ws(&cleaned));
            }
            return Some(out);
        }
    }
    None
}

fn man_apropos(
    sys: &mut dyn Sys,
    program_name: &[u8],
    manpath: &[u8],
    keywords: &[&[u8]],
) -> i32 {
    let mut matches: Vec<Vec<u8>> = Vec::new();
    let mut seen: BTreeSet<Vec<u8>> = BTreeSet::new();

    for whatis_path in [
        b"/var/cache/man/whatis".as_slice(),
        b"/usr/share/man/whatis".as_slice(),
        b"/usr/local/share/man/whatis".as_slice(),
    ] {
        if let Ok(bytes) = sys.read_file(whatis_path) {
            for line in bytes.split(|&b| b == b'\n') {
                let line = trim_ascii_ws(line);
                if line.is_empty() {
                    continue;
                }
                if keywords.iter().any(|kw| contains_ascii_ci(line, kw)) {
                    if seen.insert(line.to_vec()) {
                        matches.push(line.to_vec());
                    }
                }
            }
        }
    }

    for dir in manpath.split(|&b| b == b':') {
        if dir.is_empty() {
            continue;
        }
        let whatis_in_dir = join_path(dir, b"whatis");
        if let Ok(bytes) = sys.read_file(&whatis_in_dir) {
            for line in bytes.split(|&b| b == b'\n') {
                let line = trim_ascii_ws(line);
                if !line.is_empty() && keywords.iter().any(|kw| contains_ascii_ci(line, kw)) {
                    if seen.insert(line.to_vec()) {
                        matches.push(line.to_vec());
                    }
                }
            }
        }
        for &sec in &DEFAULT_SECTIONS {
            let mut sec_dir_name = Vec::from(&b"man"[..]);
            sec_dir_name.extend_from_slice(sec);
            let sec_dir = join_path(dir, &sec_dir_name);
            let Ok(entries) = sys.read_dir(&sec_dir) else {
                continue;
            };
            for (fname, _) in entries {
                if fname == b"." || fname == b".." {
                    continue;
                }
                let page_name = fname
                    .strip_suffix(b".gz")
                    .unwrap_or(&fname);
                let base_name = page_name
                    .rsplitn(2, |&b| b == b'.')
                    .last()
                    .unwrap_or(page_name);
                let full = join_path(&sec_dir, &fname);
                let Ok(raw) = sys.read_file(&full) else {
                    continue;
                };
                let dec = decompress_man_bytes(&raw);
                if let Some(summary) = extract_man_name_line(&dec, base_name, sec) {
                    if keywords.iter().any(|kw| contains_ascii_ci(&summary, kw)) {
                        if seen.insert(summary.clone()) {
                            matches.push(summary);
                        }
                    }
                }
            }
        }
    }

    if matches.is_empty() {
        for &kw in keywords {
            let mut msg = kw.to_vec();
            msg.extend_from_slice(b": nothing appropriate.\n");
            emit_stderr(sys, &msg);
        }
        return 1;
    }

    let mut out = Vec::new();
    for m in matches {
        out.extend_from_slice(&m);
        out.push(b'\n');
    }
    emit_out(sys, program_name, &out)
}

/// POSIX `man [-k] [-M path] [-P pager] [[section] name...]` implementation.
pub fn run_man(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &MAN_SPECS,
        GetoptMode::StopAtFirstNonOpt,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut apropos = false;
    let mut manpath_override: Option<&[u8]> = None;
    let mut pager_override: Option<&[u8]> = None;

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, program_name, MAN_HELP),
            OptEvent::Version => {
                let msg = format!("{} (rustbox) 1.0\n", StringLossy(short_program_name(program_name)));
                return emit_out(sys, program_name, msg.as_bytes());
            }
            OptEvent::Option { val, arg } => match *val as u8 {
                b'k' | b'f' => apropos = true,
                b'M' => manpath_override = *arg,
                b'P' => pager_override = *arg,
                _ => {}
            },
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, b"What manual page do you want?\n");
        return 1;
    }

    let manpath = manpath_override
        .map(|p| p.to_vec())
        .or_else(|| resolve_env_nonempty(sys, b"MANPATH"))
        .unwrap_or_else(|| DEFAULT_MANPATH.to_vec());

    if apropos {
        return man_apropos(sys, program_name, &manpath, &parsed.operands);
    }

    let (section, names): (Option<&[u8]>, &[&[u8]]) =
        if parsed.operands.len() >= 2 && is_section_token(parsed.operands[0]) {
            (Some(parsed.operands[0]), &parsed.operands[1..])
        } else {
            (None, &parsed.operands)
        };

    let mut all_out = Vec::new();
    let mut had_missing = false;

    for &name in names {
        match find_man_page(sys, &manpath, section, name) {
            Some(raw) => {
                let formatted = format_man_page(&raw);
                all_out.extend_from_slice(&formatted);
            }
            None => {
                let mut msg = Vec::from(&b"No manual entry for "[..]);
                msg.extend_from_slice(name);
                if let Some(sec) = section {
                    msg.extend_from_slice(b" in section ");
                    msg.extend_from_slice(sec);
                }
                msg.push(b'\n');
                emit_stderr(sys, &msg);
                had_missing = true;
            }
        }
    }

    if all_out.is_empty() {
        return 1;
    }

    if sys.is_tty(1) && !is_privileged_env_scrub(sys) {
        let pager = pager_override
            .map(|p| p.to_vec())
            .or_else(|| resolve_env_nonempty(sys, b"PAGER"));
        if let Some(p_cmd) = pager {
            if p_cmd != b"cat" {
                if let Ok((0, _, _)) = sys.fork_exec_stdio(
                    b"sh",
                    &[b"sh", b"-c", &p_cmd],
                    None,
                    Some(&all_out),
                    false,
                    false,
                    None,
                ) {
                    return if had_missing { 1 } else { 0 };
                }
            }
        }
    }

    if emit_out(sys, program_name, &all_out) != 0 {
        return 1;
    }
    if had_missing { 1 } else { 0 }
}

// ============================================================================
// 3. crontab [file] | crontab [-e|-l|-r]
// ============================================================================

const CRONTAB_SPECS: [OptSpec<'static>; 3] = [
    OptSpec { long: "", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
    OptSpec { long: "", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
];

const CRONTAB_HELP: &[u8] = b"\
Usage: crontab [file]\n\
       crontab [-e|-l|-r]\n\
Maintain crontab files for individual users.\n\
  -e  edit user's crontab\n\
  -l  list user's crontab\n\
  -r  remove user's crontab\n";

fn is_valid_cron_field(field: &[u8], allow_names: bool) -> bool {
    if field.is_empty() {
        return false;
    }
    for &b in field {
        let ok = b.is_ascii_digit()
            || matches!(b, b'*' | b',' | b'-' | b'/')
            || (allow_names && b.is_ascii_alphabetic());
        if !ok {
            return false;
        }
    }
    true
}

fn is_valid_cron_special(tok: &[u8]) -> bool {
    matches!(
        tok,
        b"@reboot"
            | b"@yearly"
            | b"@annually"
            | b"@monthly"
            | b"@weekly"
            | b"@daily"
            | b"@midnight"
            | b"@hourly"
    )
}

fn is_env_assignment(line: &[u8]) -> bool {
    let Some(eq) = line.iter().position(|&b| b == b'=') else {
        return false;
    };
    let lhs = trim_ascii_ws(&line[..eq]);
    !lhs.is_empty()
        && !lhs.iter().any(|b| b.is_ascii_whitespace())
        && (lhs[0].is_ascii_alphabetic() || lhs[0] == b'_')
        && lhs.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn validate_crontab_bytes(data: &[u8]) -> Result<(), usize> {
    for (idx, raw_line) in data.split(|&b| b == b'\n').enumerate() {
        let line = trim_ascii_ws(raw_line);
        if line.is_empty() || line.starts_with(b"#") || is_env_assignment(line) {
            continue;
        }
        let fields = split_ascii_ws(line);
        if let Some(&first) = fields.first() {
            if first.starts_with(b"@") {
                if !is_valid_cron_special(first) || fields.len() < 2 {
                    return Err(idx + 1);
                }
                continue;
            }
        }
        if fields.len() < 6 {
            return Err(idx + 1);
        }
        if !is_valid_cron_field(fields[0], false)
            || !is_valid_cron_field(fields[1], false)
            || !is_valid_cron_field(fields[2], false)
            || !is_valid_cron_field(fields[3], true)
            || !is_valid_cron_field(fields[4], true)
        {
            return Err(idx + 1);
        }
    }
    Ok(())
}

/// POSIX `crontab [file]` / `crontab [-e|-l|-r]` implementation.
pub fn run_crontab(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &CRONTAB_SPECS,
        GetoptMode::StopAtFirstNonOpt,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut mode: Option<u8> = None;
    for ev in &parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, program_name, CRONTAB_HELP),
            OptEvent::Version => {
                let msg = format!("{} (rustbox) 1.0\n", StringLossy(short_program_name(program_name)));
                return emit_out(sys, program_name, msg.as_bytes());
            }
            OptEvent::Option { val, .. } => {
                let ch = *val as u8;
                if mode.is_some() && mode != Some(ch) {
                    emit_stderr(
                        sys,
                        &format_error(program_name, None, b"only one of -e, -l, or -r may be specified"),
                    );
                    return 1;
                }
                mode = Some(ch);
            }
        }
    }

    let user = resolve_current_user(sys);
    if !is_valid_single_component(&user) {
        emit_stderr(sys, &format_error(program_name, None, b"invalid user name"));
        return 1;
    }
    let spool_dir = resolve_spool_dir(sys, b"RUSTBOX_CRON_SPOOL", b"/var/spool/cron/crontabs");
    let spool_file = join_path(&spool_dir, &user);

    let cron_allow = join_path(&spool_dir, b"cron.allow");
    let cron_deny = join_path(&spool_dir, b"cron.deny");
    let allowed = if is_privileged_env_scrub(sys) {
        check_access_allow_deny(sys, &[b"/etc/cron.allow"], &[b"/etc/cron.deny"], &user)
    } else {
        check_access_allow_deny(
            sys,
            &[b"/etc/cron.allow", &cron_allow],
            &[b"/etc/cron.deny", &cron_deny],
            &user,
        )
    };
    if !allowed {
        let mut msg = Vec::from(&b"you (" [..]);
        msg.extend_from_slice(&user);
        msg.extend_from_slice(b") are not allowed to use this program");
        emit_stderr(sys, &format_error(program_name, None, &msg));
        return 1;
    }

    match mode {
        Some(b'l') => {
            if !parsed.operands.is_empty() {
                emit_stderr(sys, &format_error(program_name, None, b"no arguments permitted after -l"));
                return 1;
            }
            match sys.read_file(&spool_file) {
                Ok(data) => emit_out(sys, program_name, &data),
                Err(_) => {
                    let mut msg = Vec::from(&b"no crontab for "[..]);
                    msg.extend_from_slice(&user);
                    msg.push(b'\n');
                    emit_stderr(sys, &msg);
                    1
                }
            }
        }
        Some(b'r') => {
            if !parsed.operands.is_empty() {
                emit_stderr(sys, &format_error(program_name, None, b"no arguments permitted after -r"));
                return 1;
            }
            if sys.stat(&spool_file, true).is_err() && sys.read_file(&spool_file).is_err() {
                let mut msg = Vec::from(&b"no crontab for "[..]);
                msg.extend_from_slice(&user);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
                return 1;
            }
            if let Err(errno) = sys.unlink(&spool_file) {
                emit_stderr(sys, &format_error(program_name, Some(errno), &spool_file));
                return 1;
            }
            0
        }
        Some(b'e') => {
            if !parsed.operands.is_empty() {
                emit_stderr(sys, &format_error(program_name, None, b"no arguments permitted after -e"));
                return 1;
            }
            let existing = sys.read_file(&spool_file).unwrap_or_default();
            if let Err(errno) = ensure_dir_exists(sys, &spool_dir, 0o755) {
                emit_stderr(sys, &format_error(program_name, Some(errno), &spool_dir));
                return 1;
            }
            let pid = sys.getpid();
            let tmp_name = format!(".crontab.{}.{pid}", StringLossy(&user)).into_bytes();
            let tmp_path = join_path(&spool_dir, &tmp_name);
            if let Err(errno) = write_file_create(sys, &tmp_path, &existing, 0o600, true) {
                emit_stderr(sys, &format_error(program_name, Some(errno), &tmp_path));
                return 1;
            }
            let ruid = sys.getuid();
            let rgid = sys.getgid();
            if is_privileged_env_scrub(sys) {
                if let Err(errno) = sys.chown_path(&tmp_path, Some(ruid), Some(rgid), false) {
                    let _ = sys.unlink(&tmp_path);
                    emit_stderr(sys, &format_error(program_name, Some(errno), &tmp_path));
                    return 1;
                }
            }
            let editor = resolve_env_nonempty(sys, b"VISUAL")
                .or_else(|| resolve_env_nonempty(sys, b"EDITOR"))
                .unwrap_or_else(|| b"vi".to_vec());
            let ed_res = if is_privileged_env_scrub(sys) {
                match sys.fork_process() {
                    Ok(0) => {
                        if sys.setresgid_ids(rgid, rgid, rgid).is_err()
                            || sys.setresuid_ids(ruid, ruid, ruid).is_err()
                        {
                            let _ = sys.exit_process(126);
                        }
                        let rc = sys.execvp(&editor, &[&editor, &tmp_path]);
                        let _ = sys.exit_process(rc);
                        Ok(rc)
                    }
                    Ok(cpid) => match sys.wait_pid_status(cpid, false) {
                        Ok(Some(ws)) => Ok(if (ws & 0x7f) == 0 { (ws >> 8) & 0xff } else { 1 }),
                        Ok(None) => Ok(1),
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                }
            } else {
                sys.run_editor_wait(&editor, &editor, &tmp_path)
            };
            let final_res = match ed_res {
                Ok(0) => {
                    if let Ok(st) = sys.stat(&tmp_path, false) {
                        if (st.mode & 0o170000) != 0o100000 {
                            let _ = sys.unlink(&tmp_path);
                            emit_stderr(
                                sys,
                                &format_error(program_name, None, b"edited crontab is not a regular file"),
                            );
                            return 1;
                        }
                    }
                    match sys.read_file(&tmp_path) {
                        Ok(edited) => match validate_crontab_bytes(&edited) {
                            Ok(()) => {
                                let wr = write_file_create(sys, &spool_file, &edited, 0o600, false);
                                if let Err(errno) = wr {
                                    emit_stderr(sys, &format_error(program_name, Some(errno), &spool_file));
                                    1
                                } else {
                                    0
                                }
                            }
                            Err(line_no) => {
                                let msg = format!("line {line_no}: errors in crontab file, can't install.");
                                emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                                1
                            }
                        },
                        Err(errno) => {
                            emit_stderr(sys, &format_error(program_name, Some(errno), &tmp_path));
                            1
                        }
                    }
                }
                Ok(_) => {
                    emit_stderr(sys, &format_error(program_name, None, b"editor exited abnormally; crontab not modified"));
                    1
                }
                Err(errno) => {
                    emit_stderr(sys, &format_error(program_name, Some(errno), &editor));
                    1
                }
            };
            let _ = sys.unlink(&tmp_path);
            final_res
        }
        _ => {
            if parsed.operands.len() > 1 {
                emit_stderr(sys, &format_error(program_name, None, b"too many operands"));
                return 1;
            }
            let content = if parsed.operands.is_empty() || parsed.operands[0] == b"-" {
                match read_all_stdin(sys) {
                    Ok(c) => c,
                    Err(errno) => {
                        emit_stderr(sys, &format_error(program_name, Some(errno), b"stdin"));
                        return 1;
                    }
                }
            } else {
                match sys.read_file(parsed.operands[0]) {
                    Ok(c) => c,
                    Err(errno) => {
                        emit_stderr(sys, &format_error(program_name, Some(errno), parsed.operands[0]));
                        return 1;
                    }
                }
            };
            if let Err(line_no) = validate_crontab_bytes(&content) {
                let msg = format!("line {line_no}: errors in crontab file, can't install.");
                emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                return 1;
            }
            if let Err(errno) = ensure_dir_exists(sys, &spool_dir, 0o755) {
                emit_stderr(sys, &format_error(program_name, Some(errno), &spool_dir));
                return 1;
            }
            if let Err(errno) = write_file_create(sys, &spool_file, &content, 0o600, false) {
                emit_stderr(sys, &format_error(program_name, Some(errno), &spool_file));
                return 1;
            }
            0
        }
    }
}

// ============================================================================
// 4 & 5. at / batch
// ============================================================================

const AT_SPECS: [OptSpec<'static>; 6] = [
    OptSpec { long: "", short: Some(b'f'), arg_kind: OptArgKind::Required, val: b'f' as i32 },
    OptSpec { long: "", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
    OptSpec { long: "", short: Some(b'q'), arg_kind: OptArgKind::Required, val: b'q' as i32 },
    OptSpec { long: "", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
];

const AT_HELP: &[u8] = b"\
Usage: at [-m] [-f file] [-q queuename] -t time_arg\n\
       at [-m] [-f file] [-q queuename] timespec...\n\
       at -l [-q queuename] [at_job_id...]\n\
       at -r at_job_id...\n";

fn parse_month_name(tok: &[u8]) -> Option<i64> {
    let lower: Vec<u8> = tok.iter().map(|b| b.to_ascii_lowercase()).collect();
    match lower.as_slice() {
        b"jan" | b"january" => Some(1),
        b"feb" | b"february" => Some(2),
        b"mar" | b"march" => Some(3),
        b"apr" | b"april" => Some(4),
        b"may" => Some(5),
        b"jun" | b"june" => Some(6),
        b"jul" | b"july" => Some(7),
        b"aug" | b"august" => Some(8),
        b"sep" | b"sept" | b"september" => Some(9),
        b"oct" | b"october" => Some(10),
        b"nov" | b"november" => Some(11),
        b"dec" | b"december" => Some(12),
        _ => None,
    }
}

fn parse_weekday_name(tok: &[u8]) -> Option<i64> {
    let lower: Vec<u8> = tok.iter().map(|b| b.to_ascii_lowercase()).collect();
    match lower.as_slice() {
        b"sun" | b"sunday" => Some(0),
        b"mon" | b"monday" => Some(1),
        b"tue" | b"tuesday" => Some(2),
        b"wed" | b"wednesday" => Some(3),
        b"thu" | b"thursday" => Some(4),
        b"fri" | b"friday" => Some(5),
        b"sat" | b"saturday" => Some(6),
        _ => None,
    }
}

fn tokenize_at_timespec(tokens: &[&[u8]]) -> Vec<Vec<u8>> {
    let mut joined = Vec::new();
    for (i, t) in tokens.iter().enumerate() {
        if i > 0 {
            joined.push(b' ');
        }
        joined.extend_from_slice(t);
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < joined.len() {
        if joined[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if joined[i] == b'+' || joined[i] == b',' {
            out.push(vec![joined[i]]);
            i += 1;
            continue;
        }
        let start = i;
        while i < joined.len()
            && !joined[i].is_ascii_whitespace()
            && joined[i] != b'+'
            && joined[i] != b','
        {
            i += 1;
        }
        let tok = &joined[start..i];
        // Split trailing am/pm or unit from digits if glued (e.g. "0815am", "1day").
        let digit_prefix = tok.iter().take_while(|b| b.is_ascii_digit()).count();
        if digit_prefix > 0 && digit_prefix < tok.len() && tok[digit_prefix].is_ascii_alphabetic() {
            out.push(tok[..digit_prefix].to_vec());
            out.push(tok[digit_prefix..].to_vec());
        } else {
            out.push(tok.to_vec());
        }
    }
    out
}

fn parse_at_hhmm(tok: &[u8]) -> Option<(i64, i64, bool)> {
    // Returns (hour, min, is_12h_eligible_or_am_pm_needed)
    if let Some(colon) = tok.iter().position(|&b| b == b':') {
        let hh = parse_u64_ascii(&tok[..colon])? as i64;
        let mm = parse_u64_ascii(&tok[colon + 1..])? as i64;
        if !(0..=23).contains(&hh) || !(0..=59).contains(&mm) || tok[colon + 1..].len() != 2 {
            return None;
        }
        return Some((hh, mm, true));
    }
    if tok.iter().all(|b| b.is_ascii_digit()) {
        match tok.len() {
            1 | 2 => {
                let hh = parse_u64_ascii(tok)? as i64;
                if !(0..=23).contains(&hh) {
                    return None;
                }
                return Some((hh, 0, true));
            }
            4 => {
                let hh = parse_u64_ascii(&tok[..2])? as i64;
                let mm = parse_u64_ascii(&tok[2..4])? as i64;
                if !(0..=23).contains(&hh) || !(0..=59).contains(&mm) {
                    return None;
                }
                return Some((hh, mm, true));
            }
            _ => return None,
        }
    }
    None
}

fn parse_at_timespec(tokens: &[&[u8]], now_sec: i64) -> Option<i64> {
    let toks = tokenize_at_timespec(tokens);
    if toks.is_empty() {
        return None;
    }
    let (now_y, now_m, now_d, now_hh, now_mm, now_ss) = unix_to_ymd_hms_utc(now_sec);
    let mut y = now_y;
    let mut m = now_m as i64;
    let mut d = now_d as i64;
    let mut hh = now_hh as i64;
    let mut mm = now_mm as i64;
    let mut ss = 0i64;
    let mut explicit_date = false;
    let mut is_now = false;
    let mut idx = 0usize;

    let first_lower: Vec<u8> = toks[0].iter().map(|b| b.to_ascii_lowercase()).collect();
    match first_lower.as_slice() {
        b"now" => {
            ss = now_ss as i64;
            is_now = true;
            explicit_date = true;
            idx += 1;
        }
        b"noon" => {
            hh = 12;
            mm = 0;
            idx += 1;
        }
        b"midnight" => {
            hh = 0;
            mm = 0;
            idx += 1;
        }
        b"teatime" => {
            hh = 16;
            mm = 0;
            idx += 1;
        }
        _ => {
            // Possibly HH:MM with separate ":" token like "8 :15"
            if idx + 2 < toks.len() && toks[idx + 1] == b":" {
                let h = parse_u64_ascii(&toks[idx])? as i64;
                let min = parse_u64_ascii(&toks[idx + 2])? as i64;
                if !(0..=23).contains(&h) || !(0..=59).contains(&min) {
                    return None;
                }
                hh = h;
                mm = min;
                idx += 3;
            } else if let Some((h, min, _)) = parse_at_hhmm(&toks[idx]) {
                hh = h;
                mm = min;
                idx += 1;
            } else {
                return None;
            }

            if idx < toks.len() {
                let ampm: Vec<u8> = toks[idx].iter().map(|b| b.to_ascii_lowercase()).collect();
                if ampm == b"am" {
                    if hh > 12 || hh == 0 {
                        return None;
                    }
                    if hh == 12 {
                        hh = 0;
                    }
                    idx += 1;
                } else if ampm == b"pm" {
                    if hh > 12 || hh == 0 {
                        return None;
                    }
                    if hh < 12 {
                        hh += 12;
                    }
                    idx += 1;
                }
            }
            if idx < toks.len() {
                let tz: Vec<u8> = toks[idx].iter().map(|b| b.to_ascii_lowercase()).collect();
                if tz == b"utc" || tz == b"gmt" || tz == b"z" {
                    idx += 1;
                }
            }
        }
    }

    // Optional date part
    if idx < toks.len() && toks[idx] != b"+" {
        let dl: Vec<u8> = toks[idx].iter().map(|b| b.to_ascii_lowercase()).collect();
        if dl == b"today" {
            explicit_date = true;
            idx += 1;
        } else if dl == b"tomorrow" {
            let next_days = days_from_civil(y, m, d) + 1;
            (y, m, d) = civil_from_days(next_days);
            explicit_date = true;
            idx += 1;
        } else if let Some(mon) = parse_month_name(&dl) {
            idx += 1;
            if idx >= toks.len() {
                return None;
            }
            let day = parse_u64_ascii(&toks[idx])? as i64;
            idx += 1;
            if idx < toks.len() && toks[idx] == b"," {
                idx += 1;
                if idx >= toks.len() {
                    return None;
                }
                y = parse_u64_ascii(&toks[idx])? as i64;
                idx += 1;
            } else if mon < m || (mon == m && day < d) {
                y += 1;
            }
            m = mon;
            d = day;
            explicit_date = true;
        } else if let Some(target_wday) = parse_weekday_name(&dl) {
            let today_days = days_from_civil(y, m, d);
            let cur_wday = (today_days + 4).rem_euclid(7);
            let mut delta = (target_wday - cur_wday).rem_euclid(7);
            if delta == 0 && !is_now {
                let cand_sec = today_days * 86_400 + hh * 3600 + mm * 60 + ss;
                if cand_sec <= now_sec {
                    delta = 7;
                }
            }
            (y, m, d) = civil_from_days(today_days + delta);
            explicit_date = true;
            idx += 1;
        } else if toks[idx].contains(&b'/') {
            let parts: Vec<&[u8]> = toks[idx].split(|&b| b == b'/').collect();
            if parts.len() != 3 {
                return None;
            }
            let pm = parse_u64_ascii(parts[0])? as i64;
            let pd = parse_u64_ascii(parts[1])? as i64;
            let mut py = parse_u64_ascii(parts[2])? as i64;
            if parts[2].len() == 2 {
                py += if py <= 68 { 2000 } else { 1900 };
            }
            y = py;
            m = pm;
            d = pd;
            explicit_date = true;
            idx += 1;
        } else if toks[idx].contains(&b'-') {
            let parts: Vec<&[u8]> = toks[idx].split(|&b| b == b'-').collect();
            if parts.len() != 3 {
                return None;
            }
            y = parse_u64_ascii(parts[0])? as i64;
            m = parse_u64_ascii(parts[1])? as i64;
            d = parse_u64_ascii(parts[2])? as i64;
            explicit_date = true;
            idx += 1;
        }
    }

    let base_days = days_from_civil(y, m, d);
    let mut target = base_days.checked_mul(86_400)? + hh * 3600 + mm * 60 + ss;
    if !explicit_date && target <= now_sec && idx >= toks.len() {
        target += 86_400;
    }

    // Optional increment: "+ N unit" or "next unit"
    while idx < toks.len() {
        let is_next = toks[idx].eq_ignore_ascii_case(b"next");
        let count: i64 = if toks[idx] == b"+" {
            idx += 1;
            if idx >= toks.len() {
                return None;
            }
            let n = parse_u64_ascii(&toks[idx])? as i64;
            idx += 1;
            n
        } else if is_next {
            idx += 1;
            1
        } else {
            return None;
        };
        if idx >= toks.len() {
            return None;
        }
        let unit: Vec<u8> = toks[idx].iter().map(|b| b.to_ascii_lowercase()).collect();
        idx += 1;
        match unit.as_slice() {
            b"minute" | b"minutes" => target += count * 60,
            b"hour" | b"hours" => target += count * 3600,
            b"day" | b"days" => target += count * 86_400,
            b"week" | b"weeks" => target += count * 7 * 86_400,
            b"month" | b"months" => {
                let (cy, cm, cd, ch, cmin, cs) = unix_to_ymd_hms_utc(target);
                let total_m = cy * 12 + (cm as i64 - 1) + count;
                let ny = total_m.div_euclid(12);
                let nm = total_m.rem_euclid(12) + 1;
                target = days_from_civil(ny, nm, cd as i64) * 86_400
                    + ch as i64 * 3600
                    + cmin as i64 * 60
                    + cs as i64;
            }
            b"year" | b"years" => {
                let (cy, cm, cd, ch, cmin, cs) = unix_to_ymd_hms_utc(target);
                target = days_from_civil(cy + count, cm as i64, cd as i64) * 86_400
                    + ch as i64 * 3600
                    + cmin as i64 * 60
                    + cs as i64;
            }
            _ => return None,
        }
    }

    Some(target)
}

fn is_valid_at_job_filename(name: &[u8]) -> bool {
    let Some(dot) = name.iter().position(|&b| b == b'.') else {
        return false;
    };
    dot == 1
        && name[0].is_ascii_alphabetic()
        && name.len() > 2
        && name[2..].iter().all(|b| b.is_ascii_digit())
}

fn parse_at_job_time(bytes: &[u8]) -> Option<i64> {
    for line in bytes.split(|&b| b == b'\n') {
        let trimmed = trim_ascii_ws(line);
        if let Some(rest) = trimmed.strip_prefix(b"# time ") {
            if let Some(val) = parse_u64_ascii(trim_ascii_ws(rest)) {
                return Some(val as i64);
            }
        }
    }
    None
}

fn run_at_engine(
    program_name: &[u8],
    args: &[&[u8]],
    default_queue: u8,
    force_now_mail: bool,
    sys: &mut dyn Sys,
) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &AT_SPECS,
        GetoptMode::StopAtFirstNonOpt,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut list_mode = false;
    let mut remove_mode = false;
    let mut mail_flag = force_now_mail;
    let mut queue = default_queue;
    let mut queue_explicit = false;
    let mut file_arg: Option<&[u8]> = None;
    let mut time_arg: Option<&[u8]> = None;

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, program_name, AT_HELP),
            OptEvent::Version => {
                let msg = format!("{} (rustbox) 1.0\n", StringLossy(short_program_name(program_name)));
                return emit_out(sys, program_name, msg.as_bytes());
            }
            OptEvent::Option { val, arg } => match *val as u8 {
                b'l' => list_mode = true,
                b'r' => remove_mode = true,
                b'm' => mail_flag = true,
                b'f' => file_arg = *arg,
                b't' => time_arg = *arg,
                b'q' => {
                    let q = arg.unwrap_or(b"");
                    if q.len() != 1 || !q[0].is_ascii_alphabetic() {
                        emit_stderr(sys, &format_error(program_name, None, b"invalid queue name"));
                        return 1;
                    }
                    queue = q[0];
                    queue_explicit = true;
                }
                _ => {}
            },
        }
    }

    if list_mode && remove_mode {
        emit_stderr(sys, &format_error(program_name, None, b"-l and -r are mutually exclusive"));
        return 1;
    }

    let user = resolve_current_user(sys);
    let caller_uid = sys.getuid();
    let spool_dir = resolve_spool_dir(sys, b"RUSTBOX_AT_SPOOL", b"/var/spool/cron/atjobs");
    let at_allow = join_path(&spool_dir, b"at.allow");
    let at_deny = join_path(&spool_dir, b"at.deny");
    let allowed = if is_privileged_env_scrub(sys) {
        check_access_allow_deny(sys, &[b"/etc/at.allow"], &[b"/etc/at.deny"], &user)
    } else {
        check_access_allow_deny(
            sys,
            &[b"/etc/at.allow", &at_allow],
            &[b"/etc/at.deny", &at_deny],
            &user,
        )
    };
    if !allowed {
        emit_stderr(sys, &format_error(program_name, None, b"you do not have permission to use at"));
        return 1;
    }

    if list_mode {
        let mut jobs: Vec<(Vec<u8>, i64)> = Vec::new();
        if let Ok(entries) = sys.read_dir(&spool_dir) {
            for (name, _) in entries {
                if !is_valid_at_job_filename(&name) {
                    continue;
                }
                if queue_explicit && name[0] != queue {
                    continue;
                }
                if !parsed.operands.is_empty()
                    && !parsed.operands.iter().any(|&id| id == name.as_slice())
                {
                    continue;
                }
                let path = join_path(&spool_dir, &name);
                if caller_uid != 0 {
                    match sys.stat(&path, false) {
                        Ok(st) if st.uid == caller_uid => {}
                        _ => continue,
                    }
                }
                let ts = sys
                    .read_file(&path)
                    .ok()
                    .and_then(|b| parse_at_job_time(&b))
                    .or_else(|| sys.stat(&path, true).ok().map(|s| s.mtime_sec))
                    .unwrap_or_else(|| sys.clock_realtime_sec().unwrap_or(0));
                jobs.push((name, ts));
            }
        }
        jobs.sort_by(|a, b| a.0.cmp(&b.0));

        let mut had_err = false;
        for &req_id in &parsed.operands {
            if !jobs.iter().any(|(name, _)| name.as_slice() == req_id) {
                emit_stderr(sys, &format_error(program_name, Some(ENOENT), req_id));
                had_err = true;
            }
        }

        let mut out = Vec::new();
        for (id, ts) in jobs {
            out.extend_from_slice(&id);
            out.push(b'\t');
            out.extend_from_slice(&format_ctime_date(ts));
            out.push(b'\n');
        }
        if emit_out(sys, program_name, &out) != 0 {
            return 1;
        }
        return if had_err { 1 } else { 0 };
    }

    if remove_mode {
        if parsed.operands.is_empty() {
            emit_stderr(sys, &format_error(program_name, None, b"missing job id"));
            return 1;
        }
        let mut status = 0;
        for &job_id in &parsed.operands {
            if !is_valid_at_job_filename(job_id) {
                emit_stderr(sys, &format_error(program_name, None, b"invalid job id"));
                status = 1;
                continue;
            }
            let path = join_path(&spool_dir, job_id);
            if caller_uid != 0 {
                match sys.stat(&path, false) {
                    Ok(st) if st.uid == caller_uid => {}
                    Ok(_) => {
                        emit_stderr(sys, &format_error(program_name, Some(13), job_id));
                        status = 1;
                        continue;
                    }
                    Err(errno) => {
                        emit_stderr(sys, &format_error(program_name, Some(errno), job_id));
                        status = 1;
                        continue;
                    }
                }
            } else if sys.stat(&path, false).is_err() && sys.read_file(&path).is_err() {
                emit_stderr(sys, &format_error(program_name, Some(ENOENT), job_id));
                status = 1;
                continue;
            }
            if let Err(errno) = sys.unlink(&path) {
                emit_stderr(sys, &format_error(program_name, Some(errno), job_id));
                status = 1;
            }
        }
        return status;
    }

    // Submit mode
    let now_sec = sys.clock_realtime_sec().unwrap_or(0);
    let sched_sec = if let Some(t_arg) = time_arg {
        if !parsed.operands.is_empty() {
            emit_stderr(sys, &format_error(program_name, None, b"extra operands with -t"));
            return 1;
        }
        let cur_year = utc_year_from_epoch(now_sec);
        match parse_posixtime(t_arg, cur_year, false, false, true, true) {
            Some(sec) => sec,
            None => {
                emit_stderr(sys, &format_error(program_name, None, b"invalid time specification"));
                return 1;
            }
        }
    } else if force_now_mail && parsed.operands.is_empty() {
        now_sec
    } else {
        match parse_at_timespec(&parsed.operands, now_sec) {
            Some(sec) => sec,
            None => {
                emit_stderr(sys, &format_error(program_name, None, b"garbled time"));
                return 1;
            }
        }
    };

    let commands = match file_arg {
        Some(path) if path != b"-" => match sys.read_file(path) {
            Ok(b) => b,
            Err(errno) => {
                emit_stderr(sys, &format_error(program_name, Some(errno), path));
                return 1;
            }
        },
        _ => match read_all_stdin(sys) {
            Ok(b) => b,
            Err(errno) => {
                emit_stderr(sys, &format_error(program_name, Some(errno), b"stdin"));
                return 1;
            }
        },
    };

    if let Err(errno) = ensure_dir_exists(sys, &spool_dir, 0o755) {
        emit_stderr(sys, &format_error(program_name, Some(errno), &spool_dir));
        return 1;
    }

    let mut max_seq = 0u64;
    if let Ok(entries) = sys.read_dir(&spool_dir) {
        for (name, _) in entries {
            if is_valid_at_job_filename(&name) {
                if let Some(seq) = parse_u64_ascii(&name[2..]) {
                    if seq > max_seq {
                        max_seq = seq;
                    }
                }
            }
        }
    }
    let next_seq = max_seq + 1;
    let qchar = char::from(queue);
    let job_id = format!("{qchar}.{next_seq:05}").into_bytes();
    let job_path = join_path(&spool_dir, &job_id);

    let uid = sys.getuid();
    let gid = sys.getgid();
    let mail_bit = if mail_flag { 1 } else { 0 };
    let mut payload = format!(
        "#!/bin/sh\n# atrun uid={uid} gid={gid}\n# mail {} {mail_bit}\n# time {sched_sec}\n# queue {qchar}\n",
        StringLossy(&user)
    )
    .into_bytes();
    payload.extend_from_slice(&commands);
    if !payload.ends_with(b"\n") {
        payload.push(b'\n');
    }

    if let Err(errno) = write_file_create(sys, &job_path, &payload, 0o700, false) {
        emit_stderr(sys, &format_error(program_name, Some(errno), &job_path));
        return 1;
    }

    let mut notice = Vec::from(&b"job "[..]);
    notice.extend_from_slice(&job_id);
    notice.extend_from_slice(b" at ");
    notice.extend_from_slice(&format_ctime_date(sched_sec));
    notice.push(b'\n');
    emit_stderr(sys, &notice);
    0
}

/// POSIX `at` implementation.
pub fn run_at(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_at_engine(program_name, args, b'a', false, sys)
}

/// POSIX `batch` implementation (equivalent to `at -q b -m now`).
pub fn run_batch(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if !args.is_empty() {
        if args[0] == b"--help" {
            return emit_out(sys, program_name, b"Usage: batch\nRead commands from stdin and queue them in the batch queue.\n");
        }
        if args[0] == b"--version" {
            let msg = format!("{} (rustbox) 1.0\n", StringLossy(short_program_name(program_name)));
            return emit_out(sys, program_name, msg.as_bytes());
        }
        emit_stderr(sys, &format_error(program_name, None, b"batch takes no operands"));
        return 1;
    }
    run_at_engine(program_name, &[], b'b', true, sys)
}

// ============================================================================
// 6. lp [-c] [-d dest] [-n copies] [-msw] [-o option]... [-t title] [file...]
// ============================================================================

const LP_SPECS: [OptSpec<'static>; 8] = [
    OptSpec { long: "", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "", short: Some(b'd'), arg_kind: OptArgKind::Required, val: b'd' as i32 },
    OptSpec { long: "", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
    OptSpec { long: "", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
    OptSpec { long: "", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
    OptSpec { long: "", short: Some(b'w'), arg_kind: OptArgKind::None, val: b'w' as i32 },
];

const LP_HELP: &[u8] = b"\
Usage: lp [-c] [-d dest] [-n copies] [-msw] [-o option]... [-t title] [file...]\n\
Send files to a printer.\n\
  -c          copy input files immediately\n\
  -d dest     specify printer destination\n\
  -m          send mail after printing\n\
  -n copies   number of copies to print\n\
  -o option   printer-specific option\n\
  -s          suppress request id message\n\
  -t title    banner page title\n\
  -w          write message to user's terminal\n";

/// POSIX `lp` implementation.
pub fn run_lp(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &LP_SPECS,
        GetoptMode::StopAtFirstNonOpt,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut copy_files = false;
    let mut dest_arg: Option<&[u8]> = None;
    let mut copies: u32 = 1;
    let mut mail_notify = false;
    let mut write_notify = false;
    let mut silent = false;
    let mut title: Option<&[u8]> = None;
    let mut options: Vec<&[u8]> = Vec::new();

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, program_name, LP_HELP),
            OptEvent::Version => {
                let msg = format!("{} (rustbox) 1.0\n", StringLossy(short_program_name(program_name)));
                return emit_out(sys, program_name, msg.as_bytes());
            }
            OptEvent::Option { val, arg } => match *val as u8 {
                b'c' => copy_files = true,
                b'd' => dest_arg = *arg,
                b'm' => mail_notify = true,
                b'w' => write_notify = true,
                b's' => silent = true,
                b't' => title = *arg,
                b'o' => {
                    if let Some(o) = arg {
                        options.push(*o);
                    }
                }
                b'n' => {
                    let c = arg.and_then(parse_u32_ascii).unwrap_or(0);
                    if c == 0 {
                        emit_stderr(sys, &format_error(program_name, None, b"invalid copy count"));
                        return 1;
                    }
                    copies = c;
                }
                _ => {}
            },
        }
    }

    let dest = dest_arg
        .map(|d| d.to_vec())
        .or_else(|| resolve_env_nonempty(sys, b"LPDEST"))
        .or_else(|| resolve_env_nonempty(sys, b"PRINTER"))
        .unwrap_or_else(|| b"lp".to_vec());
    if !is_valid_single_component(&dest) || dest.starts_with(b"-") {
        emit_stderr(sys, &format_error(program_name, None, b"invalid destination name"));
        return 1;
    }

    let inputs: Vec<&[u8]> = if parsed.operands.is_empty() {
        vec![b"-".as_slice()]
    } else {
        parsed.operands.clone()
    };

    let mut combined = Vec::new();
    let mut stdin_cached: Option<Vec<u8>> = None;
    for &inp in &inputs {
        if inp == b"-" {
            if stdin_cached.is_none() {
                match read_all_stdin(sys) {
                    Ok(data) => stdin_cached = Some(data),
                    Err(errno) => {
                        emit_stderr(sys, &format_error(program_name, Some(errno), b"stdin"));
                        return 1;
                    }
                }
            }
            if let Some(ref data) = stdin_cached {
                combined.extend_from_slice(data);
            }
        } else {
            match sys.read_file(inp) {
                Ok(data) => combined.extend_from_slice(&data),
                Err(errno) => {
                    emit_stderr(sys, &format_error(program_name, Some(errno), inp));
                    return 1;
                }
            }
        }
    }

    let spool_dir = resolve_spool_dir(sys, b"RUSTBOX_LP_SPOOL", b"/var/spool/lp");
    if let Err(errno) = ensure_dir_exists(sys, &spool_dir, 0o755) {
        emit_stderr(sys, &format_error(program_name, Some(errno), &spool_dir));
        return 1;
    }

    let mut dest_prefix = dest.clone();
    dest_prefix.push(b'-');
    let mut max_seq = 0u64;
    if let Ok(entries) = sys.read_dir(&spool_dir) {
        for (name, _) in entries {
            if let Some(rest) = name.strip_prefix(dest_prefix.as_slice()) {
                let num_part = rest.strip_suffix(b".meta").unwrap_or(rest);
                if let Some(seq) = parse_u64_ascii(num_part) {
                    if seq > max_seq {
                        max_seq = seq;
                    }
                }
            }
        }
    }
    let mut spooled_data = Vec::with_capacity(combined.len().saturating_mul(copies as usize));
    for _ in 0..copies {
        spooled_data.extend_from_slice(&combined);
    }

    let mut req_id = Vec::new();
    let mut data_path = Vec::new();
    let mut meta_path = Vec::new();
    let mut created_data = false;
    let mut last_errno = 17i32;
    for attempt in 0..1024u64 {
        let seq = max_seq.saturating_add(1).saturating_add(attempt);
        let cand_id = format!("{}-{seq}", StringLossy(&dest)).into_bytes();
        let cand_data = join_path(&spool_dir, &cand_id);
        let mut cand_meta_name = cand_id.clone();
        cand_meta_name.extend_from_slice(b".meta");
        let cand_meta = join_path(&spool_dir, &cand_meta_name);
        // Never overwrite an existing or symlinked spool entry: create exclusively.
        match write_file_create(sys, &cand_data, &spooled_data, 0o600, true) {
            Ok(()) => {
                req_id = cand_id;
                data_path = cand_data;
                meta_path = cand_meta;
                created_data = true;
                break;
            }
            Err(17) => {
                last_errno = 17;
                continue;
            }
            Err(errno) => {
                emit_stderr(sys, &format_error(program_name, Some(errno), &cand_data));
                return 1;
            }
        }
    }
    if !created_data {
        emit_stderr(sys, &format_error(program_name, Some(last_errno), &spool_dir));
        return 1;
    }

    let user = resolve_current_user(sys);
    let now = sys.clock_realtime_sec().unwrap_or(0);
    let mut meta = format!(
        "request={}\ndest={}\nuser={}\ncopies={copies}\ncopy={}\nmail={}\nwrite={}\ntime={now}\n",
        StringLossy(&req_id),
        StringLossy(&dest),
        StringLossy(&user),
        u8::from(copy_files),
        u8::from(mail_notify),
        u8::from(write_notify),
    )
    .into_bytes();
    if let Some(t) = title {
        meta.extend_from_slice(b"title=");
        meta.extend_from_slice(t);
        meta.push(b'\n');
    }
    for opt in &options {
        meta.extend_from_slice(b"option=");
        meta.extend_from_slice(opt);
        meta.push(b'\n');
    }
    for &inp in &inputs {
        meta.extend_from_slice(b"file=");
        meta.extend_from_slice(inp);
        meta.push(b'\n');
    }
    if let Err(errno) = write_file_create(sys, &meta_path, &meta, 0o600, true) {
        let _ = sys.unlink(&data_path);
        emit_stderr(sys, &format_error(program_name, Some(errno), &meta_path));
        return 1;
    }

    if !silent {
        let count = inputs.len();
        let mut msg = Vec::from(&b"request id is "[..]);
        msg.extend_from_slice(&req_id);
        msg.extend_from_slice(format!(" ({count} file(s))\n").as_bytes());
        if emit_out(sys, program_name, &msg) != 0 {
            return 1;
        }
    }
    0
}

// ============================================================================
// 7. mailx (Send Mode & Receive Mode)
// ============================================================================

const MAILX_SPECS: [OptSpec<'static>; 10] = [
    OptSpec { long: "", short: Some(b'E'), arg_kind: OptArgKind::None, val: b'E' as i32 },
    OptSpec { long: "", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
    OptSpec { long: "", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
    OptSpec { long: "", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "", short: Some(b'F'), arg_kind: OptArgKind::None, val: b'F' as i32 },
    OptSpec { long: "", short: Some(b'H'), arg_kind: OptArgKind::None, val: b'H' as i32 },
    OptSpec { long: "", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
    OptSpec { long: "", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "", short: Some(b'N'), arg_kind: OptArgKind::None, val: b'N' as i32 },
    OptSpec { long: "", short: Some(b'u'), arg_kind: OptArgKind::Required, val: b'u' as i32 },
];

const MAILX_HELP: &[u8] = b"\
Usage: mailx [-E] [-s subject] address...\n\
       mailx -e\n\
       mailx [-HiNn] [-F] [-u user]\n\
       mailx -f [-HiNn] [-F] [file]\n\
Send and receive mail.\n";

#[derive(Clone, Copy, PartialEq, Eq)]
enum MsgState {
    New,
    Unread,
    Read,
    Deleted,
    Saved,
    Preserved,
}

#[derive(Clone)]
struct MailMsg {
    from_line: Vec<u8>,
    headers: Vec<u8>,
    body: Vec<u8>,
    from_addr: Vec<u8>,
    date: Vec<u8>,
    subject: Vec<u8>,
    state: MsgState,
}

fn local_user_from_addr(addr: &[u8]) -> &[u8] {
    let trimmed = trim_ascii_ws(addr);
    let inner = if let (Some(lt), Some(gt)) = (
        trimmed.iter().position(|&b| b == b'<'),
        trimmed.iter().rposition(|&b| b == b'>'),
    ) {
        if lt < gt {
            &trimmed[lt + 1..gt]
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    if let Some(at) = inner.iter().position(|&b| b == b'@') {
        &inner[..at]
    } else {
        inner
    }
}

fn header_value_ci<'a>(headers: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    for line in headers.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.len() > name.len()
            && line[..name.len()].eq_ignore_ascii_case(name)
            && line[name.len()] == b':'
        {
            return Some(trim_ascii_ws(&line[name.len() + 1..]));
        }
    }
    None
}

fn parse_mbox_messages(raw: &[u8]) -> Vec<MailMsg> {
    if raw.is_empty() {
        return Vec::new();
    }
    let mut chunks: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut cur_from: Option<Vec<u8>> = None;
    let mut cur_raw = Vec::new();

    for line in raw.split_inclusive(|&b| b == b'\n') {
        if line.starts_with(b"From ") {
            if let Some(fl) = cur_from.take() {
                chunks.push((fl, core::mem::take(&mut cur_raw)));
            } else if !cur_raw.is_empty() {
                chunks.push((b"From unknown".to_vec(), core::mem::take(&mut cur_raw)));
            }
            cur_from = Some(trim_ascii_ws_end(line).to_vec());
        } else {
            cur_raw.extend_from_slice(line);
        }
    }
    if let Some(fl) = cur_from {
        chunks.push((fl, cur_raw));
    } else if !cur_raw.is_empty() && cur_raw.iter().any(|b| !b.is_ascii_whitespace()) {
        chunks.push((b"From unknown".to_vec(), cur_raw));
    }

    let mut msgs = Vec::with_capacity(chunks.len());
    for (from_line, content) in chunks {
        let split_pos = content
            .windows(2)
            .position(|w| w == b"\n\n")
            .map(|p| (p + 1, p + 2))
            .or_else(|| {
                content
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map(|p| (p + 2, p + 4))
            })
            .or_else(|| {
                if content.starts_with(b"\n") {
                    Some((0, 1))
                } else {
                    None
                }
            });

        let (hdrs, body) = match split_pos {
            Some((h_end, b_start)) => (content[..h_end].to_vec(), content[b_start..].to_vec()),
            None => (content, Vec::new()),
        };

        let env_fields = split_ascii_ws(&from_line);
        let env_from = env_fields.get(1).copied().unwrap_or(b"unknown");
        let env_date = if env_fields.len() > 2 {
            let mut d = Vec::new();
            for (i, f) in env_fields[2..].iter().enumerate() {
                if i > 0 {
                    d.push(b' ');
                }
                d.extend_from_slice(f);
            }
            d
        } else {
            Vec::new()
        };

        let from_addr = header_value_ci(&hdrs, b"From")
            .map(|v| v.to_vec())
            .unwrap_or_else(|| env_from.to_vec());
        let date = header_value_ci(&hdrs, b"Date")
            .map(|v| v.to_vec())
            .unwrap_or(env_date);
        let subject = header_value_ci(&hdrs, b"Subject")
            .map(|v| v.to_vec())
            .unwrap_or_default();

        let status_hdr = header_value_ci(&hdrs, b"Status").unwrap_or(b"");
        let state = if status_hdr.contains(&b'R') {
            MsgState::Read
        } else if status_hdr.contains(&b'O') {
            MsgState::Unread
        } else {
            MsgState::New
        };

        msgs.push(MailMsg {
            from_line,
            headers: hdrs,
            body,
            from_addr,
            date,
            subject,
            state,
        });
    }
    msgs
}

fn format_header_summary_line(idx_1: usize, is_cur: bool, msg: &MailMsg) -> Vec<u8> {
    let cur_ch = if is_cur { '>' } else { ' ' };
    let st_ch = match msg.state {
        MsgState::New => 'N',
        MsgState::Unread => 'U',
        MsgState::Read => ' ',
        MsgState::Deleted => 'D',
        MsgState::Saved => '*',
        MsgState::Preserved => 'P',
    };
    let lines = msg.headers.split(|&b| b == b'\n').count()
        + msg.body.split(|&b| b == b'\n').count();
    let bytes = msg.headers.len() + msg.body.len();
    let date_short = if msg.date.len() > 16 {
        &msg.date[..16]
    } else {
        &msg.date
    };
    format!(
        "{cur_ch}{st_ch}{idx_1:3} {}  {}  {lines}/{bytes} \"{}\"\n",
        StringLossy(&msg.from_addr),
        StringLossy(date_short),
        StringLossy(&msg.subject)
    )
    .into_bytes()
}

fn serialize_mbox_msg(msg: &MailMsg) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&msg.from_line);
    out.push(b'\n');
    out.extend_from_slice(&msg.headers);
    if !msg.headers.is_empty() && !msg.headers.ends_with(b"\n") {
        out.push(b'\n');
    }
    out.push(b'\n');
    out.extend_from_slice(&msg.body);
    if !msg.body.is_empty() && !msg.body.ends_with(b"\n") {
        out.push(b'\n');
    }
    out
}

fn has_header_ctl(s: &[u8]) -> bool {
    s.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0)
}

fn resolve_mail_spool_target(
    sys: &dyn Sys,
    addr: &[u8],
    current_user: &[u8],
) -> Result<Vec<u8>, i32> {
    let local = local_user_from_addr(addr);
    if !is_valid_single_component(local) || local.starts_with(b"-") {
        return Err(22);
    }
    if !is_privileged_env_scrub(sys) {
        if let Some(spool) = resolve_env_nonempty(sys, b"RUSTBOX_MAIL_SPOOL") {
            if let Ok(st) = sys.stat(&spool, true) {
                if (st.mode & 0o170000) == 0o100000 {
                    return Ok(spool);
                }
            }
            return Ok(join_path(&spool, local));
        }
        if local == current_user {
            if let Some(mail_env) = resolve_env_nonempty(sys, b"MAIL") {
                return Ok(mail_env);
            }
        }
    }
    Ok(join_path(b"/var/mail", local))
}

fn resolve_receive_mbox(
    sys: &dyn Sys,
    flag_f: bool,
    flag_u: Option<&[u8]>,
    operands: &[&[u8]],
    current_user: &[u8],
) -> Result<Vec<u8>, i32> {
    if flag_f {
        if let Some(&file_op) = operands.first() {
            if file_op == b"%" {
                // Fall through to system mailbox
            } else {
                return Ok(file_op.to_vec());
            }
        } else {
            if let Some(mbox_env) = resolve_env_nonempty(sys, b"MBOX") {
                return Ok(mbox_env);
            }
            if let Some(home) = resolve_env_nonempty(sys, b"HOME") {
                return Ok(join_path(&home, b"mbox"));
            }
            return Ok(b"mbox".to_vec());
        }
    }
    let user = flag_u.unwrap_or(current_user);
    if !is_valid_single_component(user) {
        return Err(22);
    }
    if !is_privileged_env_scrub(sys) {
        if flag_u.is_none() {
            if let Some(mail_env) = resolve_env_nonempty(sys, b"MAIL") {
                return Ok(mail_env);
            }
        }
        if let Some(spool) = resolve_env_nonempty(sys, b"RUSTBOX_MAIL_SPOOL") {
            if let Ok(st) = sys.stat(&spool, true) {
                if (st.mode & 0o170000) == 0o100000 {
                    return Ok(spool);
                }
            }
            return Ok(join_path(&spool, user));
        }
    }
    Ok(join_path(b"/var/mail", user))
}

fn mailx_send_mode(
    program_name: &[u8],
    sys: &mut dyn Sys,
    discard_empty: bool,
    record_first: bool,
    subject: Option<&[u8]>,
    addresses: &[&[u8]],
) -> i32 {
    for &addr in addresses {
        if addr.is_empty() || addr.starts_with(b"-") || has_header_ctl(addr) {
            emit_stderr(sys, &format_error(program_name, None, b"invalid recipient address"));
            return 1;
        }
    }
    if let Some(subj) = subject {
        if has_header_ctl(subj) {
            emit_stderr(sys, &format_error(program_name, None, b"invalid subject header"));
            return 1;
        }
    }

    let body = match read_all_stdin(sys) {
        Ok(b) => b,
        Err(errno) => {
            emit_stderr(sys, &format_error(program_name, Some(errno), b"stdin"));
            return 1;
        }
    };
    if discard_empty && body.is_empty() {
        return 0;
    }

    let sender = resolve_current_user(sys);
    if has_header_ctl(&sender) {
        emit_stderr(sys, &format_error(program_name, None, b"invalid sender address"));
        return 1;
    }
    let now = sys.clock_realtime_sec().unwrap_or(0);
    let rfc_date = format_rfc5322_date(now);
    let ctime_date = format_ctime_date(now);

    let mut rfc_msg = Vec::new();
    rfc_msg.extend_from_slice(b"From: ");
    rfc_msg.extend_from_slice(&sender);
    rfc_msg.push(b'\n');
    rfc_msg.extend_from_slice(b"To: ");
    for (idx, &addr) in addresses.iter().enumerate() {
        if idx > 0 {
            rfc_msg.extend_from_slice(b", ");
        }
        rfc_msg.extend_from_slice(addr);
    }
    rfc_msg.push(b'\n');
    if let Some(subj) = subject {
        rfc_msg.extend_from_slice(b"Subject: ");
        rfc_msg.extend_from_slice(subj);
        rfc_msg.push(b'\n');
    }
    rfc_msg.extend_from_slice(b"Date: ");
    rfc_msg.extend_from_slice(&rfc_date);
    rfc_msg.push(b'\n');
    rfc_msg.push(b'\n');
    rfc_msg.extend_from_slice(&body);
    if !rfc_msg.ends_with(b"\n") {
        rfc_msg.push(b'\n');
    }

    // Try sendmail if no RUSTBOX_MAIL_SPOOL override is set and sendmail exists.
    let mail_spool_override =
        !is_privileged_env_scrub(sys) && resolve_env_nonempty(sys, b"RUSTBOX_MAIL_SPOOL").is_some();
    if !mail_spool_override {
        for sm in [b"/usr/sbin/sendmail".as_slice(), b"/usr/lib/sendmail".as_slice()] {
            if sys.stat(sm, true).is_ok() {
                let mut argv: Vec<&[u8]> = vec![sm, b"-i", b"--"];
                argv.extend_from_slice(addresses);
                match sys.fork_exec_stdio(sm, &argv, None, Some(&rfc_msg), false, false, None) {
                    Ok((0, _, _)) => return 0,
                    Ok((rc, _, _)) => {
                        emit_stderr(sys, &format_error(program_name, None, b"sendmail failed"));
                        return if rc > 0 { rc } else { 1 };
                    }
                    Err(ENOSYS) | Err(ENOENT) => {}
                    Err(errno) => {
                        emit_stderr(sys, &format_error(program_name, Some(errno), sm));
                        return 1;
                    }
                }
            }
        }
    }

    // Build mbox entry with `From <sender> <ctime>` envelope and `>From ` escaping in body.
    let mut mbox_entry = Vec::new();
    mbox_entry.extend_from_slice(b"From ");
    mbox_entry.extend_from_slice(&sender);
    mbox_entry.push(b' ');
    mbox_entry.extend_from_slice(&ctime_date);
    mbox_entry.push(b'\n');
    mbox_entry.extend_from_slice(&rfc_msg[..rfc_msg.len() - body.len() - usize::from(!body.ends_with(b"\n"))]);
    for line in body.split_inclusive(|&b| b == b'\n') {
        if line.starts_with(b"From ") {
            mbox_entry.push(b'>');
        }
        mbox_entry.extend_from_slice(line);
    }
    if !mbox_entry.ends_with(b"\n") {
        mbox_entry.push(b'\n');
    }

    for &addr in addresses {
        let target = match resolve_mail_spool_target(sys, addr, &sender) {
            Ok(t) => t,
            Err(errno) => {
                emit_stderr(sys, &format_error(program_name, Some(errno), addr));
                return 1;
            }
        };
        if let Some(slash) = target.iter().rposition(|&b| b == b'/') {
            if slash > 0 {
                let _ = ensure_dir_exists(sys, &target[..slash], 0o755);
            }
        }
        if let Err(errno) = append_file_bytes(sys, &target, &mbox_entry) {
            emit_stderr(sys, &format_error(program_name, Some(errno), &target));
            return 1;
        }
    }

    if record_first {
        if let Some(&first) = addresses.first() {
            let rec_name = local_user_from_addr(first);
            if is_valid_single_component(rec_name) {
                let _ = append_file_bytes(sys, rec_name, &mbox_entry);
            }
        }
    }

    0
}

fn resolve_msglist(
    msgs: &[MailMsg],
    cur_idx: Option<usize>,
    spec: Option<&[u8]>,
    want_deleted: bool,
) -> Vec<usize> {
    let matches_state = |m: &MailMsg| -> bool {
        if want_deleted {
            m.state == MsgState::Deleted
        } else {
            m.state != MsgState::Deleted
        }
    };

    let Some(raw_spec) = spec else {
        if let Some(c) = cur_idx {
            if c < msgs.len() && matches_state(&msgs[c]) {
                return vec![c];
            }
        }
        return Vec::new();
    };

    match raw_spec {
        b"." => cur_idx.filter(|&c| c < msgs.len() && matches_state(&msgs[c])).into_iter().collect(),
        b"^" => msgs.iter().position(matches_state).into_iter().collect(),
        b"$" => msgs.iter().rposition(matches_state).into_iter().collect(),
        b"*" => (0..msgs.len()).filter(|&i| matches_state(&msgs[i])).collect(),
        b"+" => {
            let start = cur_idx.map(|c| c + 1).unwrap_or(0);
            (start..msgs.len()).find(|&i| matches_state(&msgs[i])).into_iter().collect()
        }
        b"-" => {
            let end = cur_idx.unwrap_or(0);
            (0..end).rev().find(|&i| matches_state(&msgs[i])).into_iter().collect()
        }
        _ => {
            if let Some(dash) = raw_spec.iter().position(|&b| b == b'-') {
                if let (Some(a), Some(b)) = (
                    parse_u64_ascii(&raw_spec[..dash]),
                    parse_u64_ascii(&raw_spec[dash + 1..]),
                ) {
                    if a >= 1 && b >= a {
                        return ((a as usize - 1)..=(b as usize - 1).min(msgs.len().saturating_sub(1)))
                            .filter(|&i| matches_state(&msgs[i]))
                            .collect();
                    }
                }
                Vec::new()
            } else if let Some(n) = parse_u64_ascii(raw_spec) {
                let idx = (n as usize).checked_sub(1);
                idx.filter(|&i| i < msgs.len() && matches_state(&msgs[i]))
                    .into_iter()
                    .collect()
            } else {
                Vec::new()
            }
        }
    }
}

fn read_stdin_line(sys: &mut dyn Sys) -> Option<Vec<u8>> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match sys.read_stdin(&mut byte) {
            Ok(0) => {
                if line.is_empty() {
                    return None;
                }
                return Some(line);
            }
            Ok(_) => {
                if byte[0] == b'\n' {
                    return Some(line);
                }
                line.push(byte[0]);
            }
            Err(_) => {
                if line.is_empty() {
                    return None;
                }
                return Some(line);
            }
        }
    }
}

fn print_mailx_message(sys: &mut dyn Sys, program_name: &[u8], idx_1: usize, msg: &MailMsg) -> bool {
    let mut out = format!("Message {idx_1}:\n").into_bytes();
    out.extend_from_slice(&msg.headers);
    if !msg.headers.is_empty() && !msg.headers.ends_with(b"\n") {
        out.push(b'\n');
    }
    out.push(b'\n');
    out.extend_from_slice(&msg.body);
    if !msg.body.is_empty() && !msg.body.ends_with(b"\n") {
        out.push(b'\n');
    }
    write_stdout_checked(sys, program_name, &out, 1).is_ok()
}

fn mailx_commit_mailbox(
    sys: &mut dyn Sys,
    mbox_path: &[u8],
    is_system_mbox: bool,
    msgs: &[MailMsg],
    initial_raw: &[u8],
    initial_id: Option<(u64, u64)>,
) -> Result<(), i32> {
    let mut retained = Vec::new();
    let mut to_mbox_save = Vec::new();

    for msg in msgs {
        match msg.state {
            MsgState::Deleted => {}
            MsgState::Saved => {
                if !is_system_mbox {
                    retained.extend_from_slice(&serialize_mbox_msg(msg));
                }
            }
            MsgState::Read if is_system_mbox => {
                to_mbox_save.extend_from_slice(&serialize_mbox_msg(msg));
            }
            MsgState::New | MsgState::Unread | MsgState::Read | MsgState::Preserved => {
                retained.extend_from_slice(&serialize_mbox_msg(msg));
            }
        }
    }

    // N19: Lock the live mailbox, verify identity, merge any newly appended mail
    // delivered during the interactive session, and commit with checked I/O.
    let fd = match sys.open_file_rdwr(mbox_path) {
        Ok(fd) => fd,
        Err(2) => {
            // Mailbox removed during session: write to_mbox_save if needed and create fresh.
            if !to_mbox_save.is_empty() {
                let mbox_save_path = resolve_env_nonempty(sys, b"MBOX")
                    .or_else(|| resolve_env_nonempty(sys, b"HOME").map(|h| join_path(&h, b"mbox")))
                    .unwrap_or_else(|| b"mbox".to_vec());
                append_file_bytes(sys, &mbox_save_path, &to_mbox_save)?;
            }
            return write_file_create(sys, mbox_path, &retained, 0o600, false);
        }
        Err(e) => return Err(e),
    };

    if let Err(e) = sys.flock_exclusive(fd) {
        let _ = sys.close_fd(fd);
        return Err(e);
    }

    if let Some((init_dev, init_ino)) = initial_id {
        if init_dev != 0 || init_ino != 0 {
            match sys.fstat_fd(fd) {
                Ok(st) if st.dev == init_dev && st.ino == init_ino => {}
                Ok(_) => {
                    let _ = sys.close_fd(fd);
                    return Err(11); // EAGAIN: mailbox replaced during session
                }
                Err(38) => {} // mock without fstat_fd
                Err(e) => {
                    let _ = sys.close_fd(fd);
                    return Err(e);
                }
            }
        }
    }

    let mut live = Vec::new();
    let mut off = 0i64;
    let mut rbuf = [0u8; 8192];
    loop {
        match sys.pread_fd(fd, &mut rbuf, off) {
            Ok(0) => break,
            Ok(n) => {
                live.extend_from_slice(&rbuf[..n]);
                off += n as i64;
            }
            Err(e) => {
                let _ = sys.close_fd(fd);
                return Err(e);
            }
        }
    }

    if live.len() >= initial_raw.len() && &live[..initial_raw.len()] == initial_raw {
        if live.len() > initial_raw.len() {
            if !retained.is_empty() && !retained.ends_with(b"\n") {
                retained.push(b'\n');
            }
            retained.extend_from_slice(&live[initial_raw.len()..]);
        }
    } else if live != initial_raw {
        // Prefix of live mailbox changed concurrently; refuse to overwrite.
        let _ = sys.close_fd(fd);
        return Err(11); // EAGAIN
    }

    if !to_mbox_save.is_empty() {
        let mbox_save_path = resolve_env_nonempty(sys, b"MBOX")
            .or_else(|| resolve_env_nonempty(sys, b"HOME").map(|h| join_path(&h, b"mbox")))
            .unwrap_or_else(|| b"mbox".to_vec());
        if let Err(e) = append_file_bytes(sys, &mbox_save_path, &to_mbox_save) {
            let _ = sys.close_fd(fd);
            return Err(e);
        }
    }

    let mut woff = 0usize;
    while woff < retained.len() {
        let chunk = (retained.len() - woff).min(65_536);
        match sys.pwrite_fd(fd, &retained[woff..woff + chunk], woff as i64) {
            Ok(0) => {
                let _ = sys.close_fd(fd);
                return Err(5); // EIO
            }
            Ok(n) => woff += n,
            Err(e) => {
                let _ = sys.close_fd(fd);
                return Err(e);
            }
        }
    }
    if let Err(e) = sys.ftruncate_fd(fd, retained.len() as i64) {
        let _ = sys.close_fd(fd);
        return Err(e);
    }
    if let Err(e) = sys.fsync_fd(fd, false) {
        if !matches!(e, 9 | 22 | 30 | 38 | 95) {
            let _ = sys.close_fd(fd);
            return Err(e);
        }
    }
    sys.close_fd(fd)
}

#[allow(clippy::too_many_arguments)]
fn mailx_receive_mode(
    program_name: &[u8],
    sys: &mut dyn Sys,
    flag_e: bool,
    flag_h: bool,
    flag_n_nohdr: bool,
    flag_f: bool,
    flag_u: Option<&[u8]>,
    operands: &[&[u8]],
) -> i32 {
    if flag_f && operands.len() > 1 {
        emit_stderr(sys, &format_error(program_name, None, b"too many file operands"));
        return 1;
    }

    let current_user = resolve_current_user(sys);
    let mbox_path = match resolve_receive_mbox(sys, flag_f, flag_u, operands, &current_user) {
        Ok(p) => p,
        Err(errno) => {
            emit_stderr(sys, &format_error(program_name, Some(errno), b"mailbox"));
            return 1;
        }
    };
    let is_system_mbox = !flag_f;

    let initial_id = sys.stat(&mbox_path, true).ok().map(|st| (st.dev, st.ino));
    let raw = match sys.read_file(&mbox_path) {
        Ok(b) => b,
        Err(errno) => {
            if flag_e {
                return 1;
            }
            if flag_f {
                emit_stderr(sys, &format_error(program_name, Some(errno), &mbox_path));
                return 1;
            }
            let msg = format!("No mail for {}\n", StringLossy(&current_user));
            let _ = emit_out(sys, program_name, msg.as_bytes());
            return 0;
        }
    };

    let mut msgs = parse_mbox_messages(&raw);
    if flag_e {
        return if msgs.is_empty() { 1 } else { 0 };
    }

    if msgs.is_empty() {
        let msg = if flag_f {
            b"No messages in file.\n".to_vec()
        } else {
            format!("No mail for {}\n", StringLossy(flag_u.unwrap_or(&current_user))).into_bytes()
        };
        let _ = emit_out(sys, program_name, &msg);
        return 0;
    }

    let mut cur_idx: Option<usize> = msgs
        .iter()
        .position(|m| m.state == MsgState::New)
        .or_else(|| msgs.iter().position(|m| m.state == MsgState::Unread))
        .or_else(|| if msgs.is_empty() { None } else { Some(0) });

    let emit_headers = |sys: &mut dyn Sys, msgs: &[MailMsg], cur: Option<usize>| -> bool {
        let mut out = Vec::new();
        for (idx, m) in msgs.iter().enumerate() {
            if m.state != MsgState::Deleted {
                out.extend_from_slice(&format_header_summary_line(idx + 1, cur == Some(idx), m));
            }
        }
        write_stdout_checked(sys, program_name, &out, 1).is_ok()
    };

    if flag_h {
        return if emit_headers(sys, &msgs, cur_idx) { 0 } else { 1 };
    }

    if !flag_n_nohdr && !emit_headers(sys, &msgs, cur_idx) {
        return 1;
    }

    loop {
        if sys.is_tty(0) {
            let _ = write_stdout_checked(sys, program_name, b"? ", 1);
        }
        let Some(line) = read_stdin_line(sys) else {
            if let Err(errno) =
                mailx_commit_mailbox(sys, &mbox_path, is_system_mbox, &msgs, &raw, initial_id)
            {
                emit_stderr(sys, &format_error(program_name, Some(errno), &mbox_path));
                return 1;
            }
            return 0;
        };
        let trimmed = trim_ascii_ws(&line);
        if trimmed.is_empty() {
            // Empty line acts like `next`
            let next_i = cur_idx.and_then(|c| {
                if msgs.get(c).map(|m| m.state == MsgState::New).unwrap_or(false) {
                    Some(c)
                } else {
                    (c + 1..msgs.len()).find(|&i| msgs[i].state != MsgState::Deleted)
                }
            });
            if let Some(i) = next_i {
                cur_idx = Some(i);
                msgs[i].state = MsgState::Read;
                if !print_mailx_message(sys, program_name, i + 1, &msgs[i]) {
                    return 1;
                }
            } else {
                let _ = write_stdout_checked(sys, program_name, b"At EOF\n", 1);
            }
            continue;
        }

        let parts = split_ascii_ws(trimmed);
        let cmd = parts[0];
        let arg1 = parts.get(1).copied();

        if cmd == b"q" || cmd == b"quit" {
            if let Err(errno) =
                mailx_commit_mailbox(sys, &mbox_path, is_system_mbox, &msgs, &raw, initial_id)
            {
                emit_stderr(sys, &format_error(program_name, Some(errno), &mbox_path));
                return 1;
            }
            return 0;
        } else if cmd == b"x" || cmd == b"ex" || cmd == b"exit" || cmd == b"xit" {
            return 0;
        } else if cmd == b"h" || cmd == b"headers" {
            if !emit_headers(sys, &msgs, cur_idx) {
                return 1;
            }
        } else if cmd == b"=" {
            let num = cur_idx.map(|i| i + 1).unwrap_or(0);
            let s = format!("{num}\n").into_bytes();
            if write_stdout_checked(sys, program_name, &s, 1).is_err() {
                return 1;
            }
        } else if cmd == b"p" || cmd == b"print" || cmd == b"t" || cmd == b"type"
            || cmd == b"P" || cmd == b"Print" || cmd == b"T" || cmd == b"Type"
        {
            let list = resolve_msglist(&msgs, cur_idx, arg1, false);
            for i in list {
                cur_idx = Some(i);
                msgs[i].state = MsgState::Read;
                if !print_mailx_message(sys, program_name, i + 1, &msgs[i]) {
                    return 1;
                }
            }
        } else if cmd == b"n" || cmd == b"next" {
            let target = if let Some(a) = arg1 {
                resolve_msglist(&msgs, cur_idx, Some(a), false).into_iter().next()
            } else {
                let start = cur_idx.map(|c| c + 1).unwrap_or(0);
                (start..msgs.len()).find(|&i| msgs[i].state != MsgState::Deleted)
            };
            if let Some(i) = target {
                cur_idx = Some(i);
                msgs[i].state = MsgState::Read;
                if !print_mailx_message(sys, program_name, i + 1, &msgs[i]) {
                    return 1;
                }
            } else {
                let _ = write_stdout_checked(sys, program_name, b"At EOF\n", 1);
            }
        } else if cmd == b"d" || cmd == b"delete" {
            let list = resolve_msglist(&msgs, cur_idx, arg1, false);
            let last = list.last().copied();
            for i in list {
                msgs[i].state = MsgState::Deleted;
            }
            if let Some(l) = last {
                cur_idx = (l + 1..msgs.len())
                    .find(|&i| msgs[i].state != MsgState::Deleted)
                    .or_else(|| (0..l).rev().find(|&i| msgs[i].state != MsgState::Deleted));
            }
        } else if cmd == b"u" || cmd == b"undelete" {
            let list = resolve_msglist(&msgs, cur_idx, arg1, true);
            for i in list {
                msgs[i].state = MsgState::Read;
                cur_idx = Some(i);
            }
        } else if cmd == b"ho" || cmd == b"hold" || cmd == b"pre" || cmd == b"preserve" {
            let list = resolve_msglist(&msgs, cur_idx, arg1, false);
            for i in list {
                msgs[i].state = MsgState::Preserved;
                cur_idx = Some(i);
            }
        } else if cmd == b"f" || cmd == b"from" {
            let list = resolve_msglist(&msgs, cur_idx, arg1, false);
            let mut out = Vec::new();
            for i in list {
                cur_idx = Some(i);
                out.extend_from_slice(&format_header_summary_line(i + 1, true, &msgs[i]));
            }
            if write_stdout_checked(sys, program_name, &out, 1).is_err() {
                return 1;
            }
        } else if cmd == b"s" || cmd == b"save" || cmd == b"S" || cmd == b"Save" {
            let (list, target_file) = if parts.len() >= 3 {
                (resolve_msglist(&msgs, cur_idx, Some(parts[1]), false), parts[2])
            } else if parts.len() == 2 {
                (resolve_msglist(&msgs, cur_idx, None, false), parts[1])
            } else {
                (Vec::new(), b"".as_slice())
            };
            if target_file.is_empty() {
                emit_stderr(sys, b"save: missing filename\n");
                continue;
            }
            let mut buf = Vec::new();
            for &i in &list {
                buf.extend_from_slice(&serialize_mbox_msg(&msgs[i]));
                msgs[i].state = MsgState::Saved;
                cur_idx = Some(i);
            }
            if let Err(errno) = append_file_bytes(sys, target_file, &buf) {
                emit_stderr(sys, &format_error(program_name, Some(errno), target_file));
            }
        } else if cmd == b"w" || cmd == b"write" {
            let (list, target_file) = if parts.len() >= 3 {
                (resolve_msglist(&msgs, cur_idx, Some(parts[1]), false), parts[2])
            } else if parts.len() == 2 {
                (resolve_msglist(&msgs, cur_idx, None, false), parts[1])
            } else {
                (Vec::new(), b"".as_slice())
            };
            if target_file.is_empty() {
                emit_stderr(sys, b"write: missing filename\n");
                continue;
            }
            let mut buf = Vec::new();
            for &i in &list {
                buf.extend_from_slice(&msgs[i].body);
                if !buf.is_empty() && !buf.ends_with(b"\n") {
                    buf.push(b'\n');
                }
                msgs[i].state = MsgState::Saved;
                cur_idx = Some(i);
            }
            if let Err(errno) = append_file_bytes(sys, target_file, &buf) {
                emit_stderr(sys, &format_error(program_name, Some(errno), target_file));
            }
        } else if cmd == b"?" || cmd == b"help" {
            let _ = write_stdout_checked(
                sys,
                program_name,
                b"Commands: h, p, n, d, u, s file, w file, f, =, q, x\n",
                1,
            );
        } else {
            let mut msg = Vec::from(&b"Unknown command: \""[..]);
            msg.extend_from_slice(cmd);
            msg.extend_from_slice(b"\"\n");
            let _ = write_stdout_checked(sys, program_name, &msg, 1);
        }
    }
}

/// POSIX `mailx` (Send Mode and Receive Mode) implementation.
pub fn run_mailx(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &MAILX_SPECS,
        GetoptMode::StopAtFirstNonOpt,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut discard_empty = false;
    let mut subject: Option<&[u8]> = None;
    let mut flag_e = false;
    let mut flag_f = false;
    let mut flag_big_f = false;
    let mut flag_h = false;
    let mut flag_n_nohdr = false;
    let mut flag_u: Option<&[u8]> = None;

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, program_name, MAILX_HELP),
            OptEvent::Version => {
                let msg = format!("{} (rustbox) 1.0\n", StringLossy(short_program_name(program_name)));
                return emit_out(sys, program_name, msg.as_bytes());
            }
            OptEvent::Option { val, arg } => match *val as u8 {
                b'E' => discard_empty = true,
                b's' => subject = *arg,
                b'e' => flag_e = true,
                b'f' => flag_f = true,
                b'F' => flag_big_f = true,
                b'H' => flag_h = true,
                b'N' => flag_n_nohdr = true,
                b'u' => flag_u = *arg,
                b'i' | b'n' => {}
                _ => {}
            },
        }
    }

    let is_receive_opt = flag_e || flag_f || flag_h || flag_n_nohdr || flag_u.is_some();
    if !is_receive_opt && !parsed.operands.is_empty() {
        return mailx_send_mode(
            program_name,
            sys,
            discard_empty,
            flag_big_f,
            subject,
            &parsed.operands,
        );
    }

    if subject.is_some() || discard_empty {
        emit_stderr(sys, &format_error(program_name, None, b"send options require recipient addresses"));
        return 1;
    }

    mailx_receive_mode(
        program_name,
        sys,
        flag_e,
        flag_h,
        flag_n_nohdr,
        flag_f,
        flag_u,
        &parsed.operands,
    )
}

// ============================================================================
// Unit tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use rustbox_core::zlib_cramfs::zlib_compress;
    use rustbox_sys::mock::MockSys;

    /// In-memory wrapper around `MockSys` supporting FD file writes, appends, and unlinks
    /// so spool/mail tests exercise the exact `Sys` calls used on Linux.
    struct MemSys {
        inner: MockSys,
        open_fds: BTreeMap<i32, (Vec<u8>, bool)>,
        next_fd: i32,
    }

    impl MemSys {
        fn new() -> Self {
            Self {
                inner: MockSys::default(),
                open_fds: BTreeMap::new(),
                next_fd: 100,
            }
        }
    }

    impl Sys for MemSys {
        fn write_stdout(&mut self, data: &[u8]) -> Result<(), i32> { self.inner.write_stdout(data) }
        fn write_stderr(&mut self, data: &[u8]) -> Result<(), i32> { self.inner.write_stderr(data) }
        fn flush_stdout(&mut self) -> Result<(), i32> { self.inner.flush_stdout() }
        fn is_tty(&self, fd: i32) -> bool { self.inner.is_tty(fd) }
        fn tty_name(&self, fd: i32) -> Result<Vec<u8>, i32> { self.inner.tty_name(fd) }
        fn link(&mut self, oldpath: &[u8], newpath: &[u8]) -> Result<(), i32> { self.inner.link(oldpath, newpath) }
        fn unlink(&mut self, path: &[u8]) -> Result<(), i32> {
            let res = self.inner.unlink(path);
            self.inner.files.remove(path);
            self.inner.stats.remove(path);
            res
        }
        fn read_file(&self, path: &[u8]) -> Result<Vec<u8>, i32> { self.inner.read_file(path) }
        fn geteuid(&self) -> u32 { self.inner.geteuid() }
        fn env_vars(&self) -> Vec<(Vec<u8>, Vec<u8>)> { self.inner.env_vars() }
        fn env_var(&self, name: &[u8]) -> Option<Vec<u8>> { self.inner.env_var(name) }
        fn uname(&self) -> Result<rustbox_sys::UtsName, i32> { self.inner.uname() }
        fn sethostname(&mut self, name: &[u8]) -> Result<(), i32> { self.inner.sethostname(name) }
        fn get_niceness(&self) -> Result<i32, i32> { self.inner.get_niceness() }
        fn set_niceness(&mut self, niceval: i32) -> Result<(), i32> { self.inner.set_niceness(niceval) }
        fn execvp(&mut self, file: &[u8], argv: &[&[u8]]) -> i32 { self.inner.execvp(file, argv) }
        fn nproc(&self, all: bool) -> usize { self.inner.nproc(all) }
        fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, i32> { self.inner.readlink(path) }
        fn lstat_kind(&self, path: &[u8]) -> Result<rustbox_sys::FileKind, i32> { self.inner.lstat_kind(path) }
        fn getcwd(&self) -> Result<Vec<u8>, i32> { self.inner.getcwd() }
        fn nanosleep(&self, secs: u64, nsecs: u32) -> Result<(), i32> { self.inner.nanosleep(secs, nsecs) }
        fn sync_all(&mut self) { self.inner.sync_all() }
        fn sync_file(&mut self, path: &[u8], mode: rustbox_sys::SyncMode) -> Result<(), (rustbox_sys::SyncStep, i32)> {
            self.inner.sync_file(path, mode)
        }
        fn clock_realtime_sec(&self) -> Result<i64, i32> { self.inner.clock_realtime_sec() }
        fn process_exists(&self, pid: i32) -> bool { self.inner.process_exists(pid) }
        fn get_umask(&mut self) -> u32 { self.inner.get_umask() }
        fn mkfifo(&mut self, path: &[u8], mode: u32) -> Result<(), i32> { self.inner.mkfifo(path, mode) }
        fn mknod(&mut self, path: &[u8], km: u32, dev: u64) -> Result<(), i32> { self.inner.mknod(path, km, dev) }
        fn lchmod(&mut self, path: &[u8], mode: u32) -> Result<(), i32> { self.inner.lchmod(path, mode) }
        fn read_stdin(&mut self, buf: &mut [u8]) -> Result<usize, i32> { self.inner.read_stdin(buf) }
        fn stat(&self, path: &[u8], follow: bool) -> Result<FileStat, i32> { self.inner.stat(path, follow) }
        fn statfs_namelen(&self, path: &[u8]) -> Result<usize, i32> { self.inner.statfs_namelen(path) }
        fn getuid(&self) -> u32 { self.inner.getuid() }
        fn getgid(&self) -> u32 { self.inner.getgid() }
        fn getegid(&self) -> u32 { self.inner.getegid() }
        fn getgroups(&self) -> Result<Vec<u32>, i32> { self.inner.getgroups() }
        fn getrandom(&mut self, buf: &mut [u8]) -> Result<(), i32> { self.inner.getrandom(buf) }
        fn create_file_excl(&mut self, path: &[u8], mode: u32) -> Result<(), i32> { self.inner.create_file_excl(path, mode) }
        fn mkdir(&mut self, path: &[u8], mode: u32) -> Result<(), i32> { self.inner.mkdir(path, mode) }
        fn rmdir(&mut self, path: &[u8]) -> Result<(), i32> { self.inner.rmdir(path) }
        fn open_truncate_target(&mut self, p: &[u8], nc: bool) -> Result<i32, i32> { self.inner.open_truncate_target(p, nc) }
        fn fstat_fd(&self, fd: i32) -> Result<FileStat, i32> { self.inner.fstat_fd(fd) }
        fn lseek_end(&self, fd: i32) -> Result<i64, i32> { self.inner.lseek_end(fd) }
        fn ftruncate_fd(&mut self, fd: i32, sz: i64) -> Result<(), i32> { self.inner.ftruncate_fd(fd, sz) }
        fn close_fd(&mut self, fd: i32) -> Result<(), i32> {
            self.open_fds.remove(&fd);
            Ok(())
        }
        fn execvp_with_env(&mut self, f: &[u8], a: &[&[u8]], e: &[(&[u8], &[u8])]) -> i32 { self.inner.execvp_with_env(f, a, e) }
        fn kill_signal(&mut self, pid: i32, sig: i32) -> Result<(), i32> { self.inner.kill_signal(pid, sig) }
        fn ignore_signal(&mut self, sig: i32) { self.inner.ignore_signal(sig) }
        fn open_file_read(&mut self, path: &[u8]) -> Result<i32, i32> { self.inner.open_file_read(path) }
        fn read_fd(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, i32> { self.inner.read_fd(fd, buf) }
        fn open_write_target(&mut self, path: &[u8], append: bool) -> Result<i32, i32> {
            if !append || !self.inner.files.contains_key(path) {
                self.inner.files.entry(path.to_vec()).or_default();
                if !append {
                    if let Some(v) = self.inner.files.get_mut(path) {
                        v.clear();
                    }
                }
            }
            let fd = self.next_fd;
            self.next_fd += 1;
            self.open_fds.insert(fd, (path.to_vec(), append));
            Ok(fd)
        }
        fn write_fd(&mut self, fd: i32, data: &[u8]) -> Result<(), i32> {
            let Some((path, _)) = self.open_fds.get(&fd).cloned() else {
                return Err(9);
            };
            let entry = self.inner.files.entry(path).or_default();
            entry.extend_from_slice(data);
            Ok(())
        }
        fn utimensat_path(&mut self, fd: Option<i32>, p: Option<&[u8]>, t: Option<[(i64, i64); 2]>, nd: bool) -> Result<(), i32> {
            self.inner.utimensat_path(fd, p, t, nd)
        }
        fn clock_realtime_timespec(&self) -> Result<(i64, i64), i32> { self.inner.clock_realtime_timespec() }
        fn clock_boottime_timespec(&self) -> Result<(i64, i64), i32> { self.inner.clock_boottime_timespec() }
        fn chroot_dir(&mut self, p: &[u8]) -> Result<(), i32> { self.inner.chroot_dir(p) }
        fn chdir(&mut self, p: &[u8]) -> Result<(), i32> { self.inner.chdir(p) }
        fn setuid(&mut self, u: u32) -> Result<(), i32> { self.inner.setuid(u) }
        fn setgid(&mut self, g: u32) -> Result<(), i32> { self.inner.setgid(g) }
        fn setgroups(&mut self, g: &[u32]) -> Result<(), i32> { self.inner.setgroups(g) }
        fn lseek_cur(&self, fd: i32) -> Result<i64, i32> { self.inner.lseek_cur(fd) }
        fn lseek_set(&self, fd: i32, off: i64) -> Result<i64, i32> { self.inner.lseek_set(fd, off) }
        fn stdout_is_append(&self) -> bool { self.inner.stdout_is_append() }
        fn run_with_timeout(&mut self, c: &[u8], a: &[&[u8]], t: Option<(u64, u32)>, k: Option<(u64, u32)>, s: i32, f: bool, vt: Option<&[u8]>, vk: Option<&[u8]>) -> rustbox_sys::TimeoutOutcome {
            self.inner.run_with_timeout(c, a, t, k, s, f, vt, vk)
        }
        fn linkat_follow(&mut self, o: &[u8], n: &[u8], f: bool) -> Result<(), i32> { self.inner.linkat_follow(o, n, f) }
        fn symlink(&mut self, t: &[u8], l: &[u8]) -> Result<(), i32> { self.inner.symlink(t, l) }
        fn rename_noreplace(&mut self, o: &[u8], n: &[u8], nr: bool) -> Result<(), i32> { self.inner.rename_noreplace(o, n, nr) }
        fn euidaccess(&self, p: &[u8], m: u32) -> Result<(), i32> { self.inner.euidaccess(p, m) }
        fn read_dir(&self, p: &[u8]) -> Result<Vec<(Vec<u8>, u8)>, i32> { self.inner.read_dir(p) }
        fn open_shred_write(&mut self, p: &[u8], f: bool) -> Result<i32, i32> { self.inner.open_shred_write(p, f) }
        fn open_dir_readonly(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_dir_readonly(p) }
        fn fsync_fd(&mut self, fd: i32, d: bool) -> Result<(), i32> { self.inner.fsync_fd(fd, d) }
        fn statfs_info(&self, p: &[u8]) -> Result<rustbox_sys::StatFsInfo, i32> { self.inner.statfs_info(p) }
        fn chmod_path(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.inner.chmod_path(p, m) }
        fn open_dd_output(&mut self, p: &[u8], c: bool, e: bool, t: bool, a: bool) -> Result<i32, i32> { self.inner.open_dd_output(p, c, e, t, a) }
        fn run_filter_pipe(&mut self, s: &[u8], f: &[u8], i: &[u8]) -> Result<i32, i32> { self.inner.run_filter_pipe(s, f, i) }
        fn chown_path(&mut self, p: &[u8], u: Option<u32>, g: Option<u32>, d: bool) -> Result<(), i32> { self.inner.chown_path(p, u, g, d) }
        fn open_nohup_out(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_nohup_out(p) }
        fn dup2_fd(&mut self, o: i32, n: i32) -> Result<(), i32> { self.inner.dup2_fd(o, n) }
        fn cpu_avx_support(&self) -> (bool, bool) { self.inner.cpu_avx_support() }
        fn rename_exchange(&mut self, o: &[u8], n: &[u8]) -> Result<(), i32> { self.inner.rename_exchange(o, n) }
        fn open_create_mode(&mut self, path: &[u8], _mode: u32, trunc: bool, excl: bool) -> Result<i32, i32> {
            if excl && self.inner.files.contains_key(path) {
                return Err(EEXIST);
            }
            if trunc || !self.inner.files.contains_key(path) {
                self.inner.files.insert(path.to_vec(), Vec::new());
            }
            let fd = self.next_fd;
            self.next_fd += 1;
            self.open_fds.insert(fd, (path.to_vec(), !trunc));
            Ok(fd)
        }
        fn execvp_env_full(&mut self, f: &[u8], a: &[&[u8]], e: &[(&[u8], &[u8])], d: &[i32], i: &[i32], b: &[i32]) -> i32 { self.inner.execvp_env_full(f, a, e, d, i, b) }
        fn tcgetattr_fd(&self, fd: i32) -> Result<rustbox_sys::TermiosState, i32> { self.inner.tcgetattr_fd(fd) }
        fn tcsetattr_fd(&mut self, fd: i32, d: bool, s: &rustbox_sys::TermiosState) -> Result<(), i32> { self.inner.tcsetattr_fd(fd, d, s) }
        fn tiocgwinsz_fd(&self, fd: i32) -> Result<(u16, u16), i32> { self.inner.tiocgwinsz_fd(fd) }
        fn tiocswinsz_fd(&mut self, fd: i32, r: u16, c: u16) -> Result<(), i32> { self.inner.tiocswinsz_fd(fd, r, c) }
        fn fadvise_fd(&mut self, fd: i32, o: i64, l: i64, a: i32) -> Result<(), i32> { self.inner.fadvise_fd(fd, o, l, a) }
        fn reboot_cad(&mut self, h: bool) -> Result<(), i32> { self.inner.reboot_cad(h) }
        fn setpgid_self(&mut self, f: bool) -> Result<(), (&'static [u8], i32)> { self.inner.setpgid_self(f) }
        fn setsid_exec(&mut self, ff: bool, w: bool, c: bool, f: &[u8], a: &[&[u8]]) -> Result<i32, (&'static [u8], i32)> { self.inner.setsid_exec(ff, w, c, f, a) }
        fn open_file_rdwr(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_file_rdwr(p) }
        fn pread_fd(&mut self, fd: i32, b: &mut [u8], o: i64) -> Result<usize, i32> { self.inner.pread_fd(fd, b, o) }
        fn fchmod_fd(&mut self, fd: i32, m: u32) -> Result<(), i32> { self.inner.fchmod_fd(fd, m) }
        fn pivot_root_paths(&mut self, nr: &[u8], po: &[u8]) -> Result<(), i32> { self.inner.pivot_root_paths(nr, po) }
        fn blkpg_part(&mut self, fd: i32, op: i32, pno: i32, sb: i64, lb: i64) -> Result<(), i32> { self.inner.blkpg_part(fd, op, pno, sb, lb) }
        fn fsfreeze_fd(&mut self, fd: i32, fr: bool) -> Result<(), i32> { self.inner.fsfreeze_fd(fd, fr) }
        fn getpriority_who(&self, w: i32, who: u32) -> Result<i32, i32> { self.inner.getpriority_who(w, who) }
        fn setpriority_who(&mut self, w: i32, who: u32, p: i32) -> Result<(), i32> { self.inner.setpriority_who(w, who, p) }
        fn ioprio_get(&self, w: i32, who: i32) -> Result<i32, i32> { self.inner.ioprio_get(w, who) }
        fn ioprio_set(&mut self, w: i32, who: i32, io: i32) -> Result<(), i32> { self.inner.ioprio_set(w, who, io) }
        fn copy_file_range_fd(&mut self, fi: i32, oi: &mut i64, fo: i32, oo: &mut i64, l: usize) -> Result<usize, i32> { self.inner.copy_file_range_fd(fi, oi, fo, oo, l) }
        fn mount_move(&mut self, s: &[u8], t: &[u8]) -> Result<(), i32> { self.inner.mount_move(s, t) }
        fn umount_flags(&mut self, t: &[u8], f: i32) -> Result<(), i32> { self.inner.umount_flags(t, f) }
        fn cleanup_old_root_if_initramfs(&mut self, c: i32) -> Result<(), i32> { self.inner.cleanup_old_root_if_initramfs(c) }
        fn execv_direct(&mut self, f: &[u8], a: &[&[u8]]) -> i32 { self.inner.execv_direct(f, a) }
        fn access_exec(&self, p: &[u8]) -> Result<(), i32> { self.inner.access_exec(p) }
        fn raw_ioctl(&mut self, fd: i32, s: bool, rm: i32, bma: u64, bmi: u64) -> Result<(u64, u64), i32> { self.inner.raw_ioctl(fd, s, rm, bma, bmi) }
        fn floppy_get_prm(&self, fd: i32) -> Result<rustbox_sys::FloppyParam, i32> { self.inner.floppy_get_prm(fd) }
        fn floppy_format_beg_end(&mut self, fd: i32, b: bool) -> Result<(), i32> { self.inner.floppy_format_beg_end(fd, b) }
        fn floppy_format_track(&mut self, fd: i32, h: u32, t: u32) -> Result<(), i32> { self.inner.floppy_format_track(fd, h, t) }
        fn getpid(&self) -> i32 { self.inner.getpid() }
        fn sched_getaffinity_bytes(&self, p: i32, m: &mut [u8]) -> Result<usize, i32> { self.inner.sched_getaffinity_bytes(p, m) }
        fn sched_setaffinity_bytes(&mut self, p: i32, m: &[u8]) -> Result<(), i32> { self.inner.sched_setaffinity_bytes(p, m) }
        fn sched_getattr_pid(&self, p: i32) -> Result<rustbox_sys::SchedUclampAttr, i32> { self.inner.sched_getattr_pid(p) }
        fn sched_setattr_pid(&mut self, p: i32, a: &rustbox_sys::SchedUclampAttr) -> Result<(), i32> { self.inner.sched_setattr_pid(p, a) }
        fn pidfd_open_pid(&self, p: i32) -> Result<i32, i32> { self.inner.pidfd_open_pid(p) }
        fn fstatfs_type(&self, fd: i32) -> Result<u64, i32> { self.inner.fstatfs_type(fd) }
        fn pidfd_ns_ioctl(&self, p: i32, c: u64) -> Result<i32, i32> { self.inner.pidfd_ns_ioctl(p, c) }
        fn timerfd_open_monotonic(&mut self, s: i64, n: i64) -> Result<i32, (&'static [u8], i32)> { self.inner.timerfd_open_monotonic(s, n) }
        fn epoll_create_cloexec(&mut self) -> Result<i32, i32> { self.inner.epoll_create_cloexec() }
        fn epoll_add_in(&mut self, e: i32, f: i32, t: u64) -> Result<(), i32> { self.inner.epoll_add_in(e, f, t) }
        fn epoll_del_fd(&mut self, e: i32, f: i32) -> Result<(), i32> { self.inner.epoll_del_fd(e, f) }
        fn epoll_wait_one(&mut self, e: i32) -> Result<u64, i32> { self.inner.epoll_wait_one(e) }
        fn sysv_shmget(&mut self, k: i32, s: usize, f: i32) -> Result<i32, i32> { self.inner.sysv_shmget(k, s, f) }
        fn sysv_msgget(&mut self, k: i32, f: i32) -> Result<i32, i32> { self.inner.sysv_msgget(k, f) }
        fn sysv_semget(&mut self, k: i32, n: i32, f: i32) -> Result<i32, i32> { self.inner.sysv_semget(k, n, f) }
        fn posix_mq_create(&mut self, n: &[u8], m: u32) -> Result<(), i32> { self.inner.posix_mq_create(n, m) }
        fn swapoff_path(&mut self, p: &[u8]) -> Result<(), i32> { self.inner.swapoff_path(p) }
        fn fcntl_pipe_getsz(&self, fd: i32) -> Result<i32, i32> { self.inner.fcntl_pipe_getsz(fd) }
        fn fcntl_pipe_setsz(&mut self, fd: i32, s: i32) -> Result<i32, i32> { self.inner.fcntl_pipe_setsz(fd, s) }
        fn ioctl_fionread(&self, fd: i32) -> Result<i32, i32> { self.inner.ioctl_fionread(fd) }
        fn open_blkdiscard_fd(&mut self, p: &[u8], f: bool) -> Result<i32, i32> { self.inner.open_blkdiscard_fd(p, f) }
        fn blkdev_geometry(&self, fd: i32) -> Result<(u64, i32), (&'static [u8], i32)> { self.inner.blkdev_geometry(fd) }
        fn blkdev_discard_range(&mut self, fd: i32, a: u8, s: u64, l: u64) -> Result<(), i32> { self.inner.blkdev_discard_range(fd, a, s, l) }
        fn open_tunelp_fd(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_tunelp_fd(p) }
        fn ioctl_int_out(&self, fd: i32, r: u64, i: i32) -> Result<(i32, i32), i32> { self.inner.ioctl_int_out(fd, r, i) }
        fn ioctl_val(&mut self, fd: i32, r: u64, v: i64) -> Result<i32, i32> { self.inner.ioctl_val(fd, r, v) }
        fn faccessat_nofollow(&self, p: &[u8]) -> Result<(), i32> { self.inner.faccessat_nofollow(p) }
        fn acquire_pwd_lock(&mut self) -> Result<i32, i32> { self.inner.acquire_pwd_lock() }
        fn run_editor_wait(&mut self, e: &[u8], a: &[u8], f: &[u8]) -> Result<i32, i32> { self.inner.run_editor_wait(e, a, f) }
        fn run_pty_replay(&mut self, s: &[u8], c: Option<&[u8]>, e: bool, st: &[(u64, u32, Vec<u8>)]) -> Result<i32, (&'static [u8], i32)> { self.inner.run_pty_replay(s, c, e, st) }
        fn prctl_sched_core(&mut self, c: i32, p: i32, s: i32) -> Result<u64, i32> { self.inner.prctl_sched_core(c, p, s) }
        fn open_wr_only_existing(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_wr_only_existing(p) }
        fn open_tty_wr_nonblock(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_tty_wr_nonblock(p) }
        fn read_zcat_file(&mut self, p: &[u8]) -> Result<Vec<u8>, i32> { self.inner.read_zcat_file(p) }
        fn set_stdin_nonblock(&mut self, e: bool, r: Option<i32>) -> Result<i32, i32> { self.inner.set_stdin_nonblock(e, r) }
        fn blkpr_ioctl(&mut self, fd: i32, c: u8, k: u64, ok: u64, pt: u32, fl: u32) -> Result<i32, i32> { self.inner.blkpr_ioctl(fd, c, k, ok, pt, fl) }
        fn ldattach_run(&mut self, d: &[u8], l: i32, sp: i32, b: u8, pa: u8, st: u8, si: u32, ci: u32, i: Option<&[u8]>, ps: u32, gm: u32, db: bool, pn: &[u8]) -> Result<(), (u8, i32)> {
            self.inner.ldattach_run(d, l, sp, b, pa, st, si, ci, i, ps, gm, db, pn)
        }
        fn open_ro_flags(&mut self, p: &[u8], nb: bool) -> Result<i32, i32> { self.inner.open_ro_flags(p, nb) }
        fn blockdev_ioctl_typed(&mut self, fd: i32, ioc: u64, k: u8, iv: i64, np: bool) -> Result<u64, i32> { self.inner.blockdev_ioctl_typed(fd, ioc, k, iv, np) }
        fn blkdev_get_size_bytes(&self, fd: i32) -> Result<u64, i32> { self.inner.blkdev_get_size_bytes(fd) }
        fn open_flock_file(&mut self, p: &[u8], mk: u8) -> Result<(i32, u8), i32> { self.inner.open_flock_file(p, mk) }
        fn acquire_file_lock(&mut self, fd: i32, ofd: bool, op: i32, nb: bool, st: i64, l: i64, t: Option<(i64, i64)>) -> Result<(), i32> { self.inner.acquire_file_lock(fd, ofd, op, nb, st, l, t) }
        fn fork_exec_wait_flock(&mut self, cf: Option<i32>, c: &[u8], a: &[&[u8]], p: &[u8]) -> Result<i32, i32> { self.inner.fork_exec_wait_flock(cf, c, a, p) }
        fn page_size(&self) -> usize { self.inner.page_size() }
        fn open_fallocate_file(&mut self, p: &[u8], c: bool) -> Result<i32, i32> { self.inner.open_fallocate_file(p, c) }
        fn fallocate_fd(&mut self, fd: i32, m: i32, o: i64, l: i64, pm: bool) -> Result<(), i32> { self.inner.fallocate_fd(fd, m, o, l, pm) }
        fn lseek_whence(&self, fd: i32, o: i64, w: i32) -> Result<i64, i32> { self.inner.lseek_whence(fd, o, w) }
        fn cachestat_fd(&self, fd: i32) -> Result<[u64; 5], i32> { self.inner.cachestat_fd(fd) }
        fn mincore_resident_pages(&self, fd: i32, fs: u64, ps: usize) -> Result<u64, (u8, i32)> { self.inner.mincore_resident_pages(fd, fs, ps) }
        fn sched_get_prio_range(&self, p: i32) -> Result<(i32, i32), i32> { self.inner.sched_get_prio_range(p) }
        fn sched_getscheduler_pid(&self, p: i32) -> Result<(i32, i32), (u8, i32)> { self.inner.sched_getscheduler_pid(p) }
        fn sched_setscheduler_pid(&mut self, p: i32, po: i32, pr: i32) -> Result<(), i32> { self.inner.sched_setscheduler_pid(p, po, pr) }
        fn open_rfkill(&mut self, r: bool, nb: bool) -> Result<i32, (u8, i32)> { self.inner.open_rfkill(r, nb) }
        fn personality_syscall(&mut self, p: u64) -> Result<i32, i32> { self.inner.personality_syscall(p) }
        fn open_blkzone_dev(&mut self, p: &[u8], w: bool, e: bool) -> Result<i32, i32> { self.inner.open_blkzone_dev(p, w, e) }
        fn blkzone_report_ioctl(&self, fd: i32, s: u64, n: u32) -> Result<Vec<rustbox_sys::BlkZoneInfo>, i32> { self.inner.blkzone_report_ioctl(fd, s, n) }
        fn blkzone_range_ioctl(&mut self, fd: i32, op: u8, s: u64, n: u64) -> Result<(), i32> { self.inner.blkzone_range_ioctl(fd, op, s, n) }
        fn sysv_ipc_rmid(&mut self, k: u8, id: i32) -> Result<(), i32> { self.inner.sysv_ipc_rmid(k, id) }
        fn sysv_ipc_maxid(&self, k: u8) -> Result<i32, i32> { self.inner.sysv_ipc_maxid(k) }
        fn sysv_ipc_stat_id(&self, k: u8, i: i32) -> Result<(i32, i32), i32> { self.inner.sysv_ipc_stat_id(k, i) }
        fn posix_ipc_unlink(&mut self, k: u8, n: &[u8]) -> Result<(), i32> { self.inner.posix_ipc_unlink(k, n) }
        fn fitrim_ioctl(&mut self, fd: i32, s: u64, l: u64, m: u64) -> Result<u64, i32> { self.inner.fitrim_ioctl(fd, s, l, m) }
        fn prlimit64_call(&mut self, p: i32, r: i32, nl: Option<(u64, u64)>) -> Result<(u64, u64), i32> { self.inner.prlimit64_call(p, r, nl) }
        fn rtc_read_time(&self, fd: i32) -> Result<rustbox_sys::RtcDateTime, i32> { self.inner.rtc_read_time(fd) }
        fn rtc_wkalm_rd(&self, fd: i32) -> Result<rustbox_sys::RtcWkalm, i32> { self.inner.rtc_wkalm_rd(fd) }
        fn rtc_wkalm_set(&mut self, fd: i32, e: bool, dt: &rustbox_sys::RtcDateTime) -> Result<(), i32> { self.inner.rtc_wkalm_set(fd, e, dt) }
        fn rtc_alarm_set(&mut self, fd: i32, dt: &rustbox_sys::RtcDateTime, a: bool) -> Result<(), i32> { self.inner.rtc_alarm_set(fd, dt, a) }
        fn wdctl_read_info(&self, fd: i32) -> Result<rustbox_sys::WatchdogDevInfo, (&'static [u8], i32)> { self.inner.wdctl_read_info(fd) }
        fn wdctl_set_timeout(&mut self, fd: i32, t: i32) -> Result<i32, i32> { self.inner.wdctl_set_timeout(fd, t) }
        fn wdctl_set_pretimeout(&mut self, fd: i32, p: i32) -> Result<i32, i32> { self.inner.wdctl_set_pretimeout(fd, p) }
        fn wdctl_set_options(&mut self, fd: i32, f: i32) -> Result<(), i32> { self.inner.wdctl_set_options(fd, f) }
        fn wdctl_keepalive(&mut self, fd: i32) -> Result<(), i32> { self.inner.wdctl_keepalive(fd) }
        fn kill_sigqueue(&mut self, p: i32, s: i32, v: i32) -> Result<(), i32> { self.inner.kill_sigqueue(p, s, v) }
        fn pidfd_send_sig(&mut self, p: i32, s: i32, v: Option<i32>) -> Result<(), i32> { self.inner.pidfd_send_sig(p, s, v) }
        fn enosys_environ_addr(&self) -> u64 { self.inner.enosys_environ_addr() }
        fn enosys_exec(&mut self, b: &[u8], f: &[u8], a: &[&[u8]]) -> (u8, i32) { self.inner.enosys_exec(b, f, a) }
        fn sysv_ipc_ctl_buf(&self, k: u8, id: i32, c: i32) -> Result<(i32, [u8; 256]), i32> { self.inner.sysv_ipc_ctl_buf(k, id, c) }
        fn clock_gettime_id(&self, c: i32) -> Result<(i64, i64), i32> { self.inner.clock_gettime_id(c) }
        fn clock_getres_id(&self, c: i32) -> Result<(i64, i64), i32> { self.inner.clock_getres_id(c) }
        fn unix_stream_call_uuidd(&mut self, sp: &[u8], r: &[u8], mr: usize) -> Result<Vec<u8>, (&'static [u8], i32)> { self.inner.unix_stream_call_uuidd(sp, r, mr) }
        fn tioclinux_ioctl(&mut self, fd: i32, a: &mut [u8]) -> Result<i32, i32> { self.inner.tioclinux_ioctl(fd, a) }
        fn klogctl_call(&mut self, st: i32, l: i32) -> Result<i32, i32> { self.inner.klogctl_call(st, l) }
        fn unix_socket_connect(&mut self, sp: &[u8], sm: u8) -> Result<i32, i32> { self.inner.unix_socket_connect(sp, sm) }
        fn setns_fd(&mut self, fd: i32, n: i32) -> Result<(), i32> { self.inner.setns_fd(fd, n) }
        fn fchdir_fd(&mut self, fd: i32) -> Result<(), i32> { self.inner.fchdir_fd(fd) }
        fn fork_exec_wait_ns(&mut self, f: &[u8], a: &[&[u8]], e: Option<&[(&[u8], &[u8])]>) -> Result<i32, (u8, i32)> { self.inner.fork_exec_wait_ns(f, a, e) }
        fn prctl_op(&mut self, o: i32, a2: u64, a3: u64, a4: u64, a5: u64) -> Result<i32, i32> { self.inner.prctl_op(o, a2, a3, a4, a5) }
        fn prctl_get_pdeathsig(&self) -> Result<i32, i32> { self.inner.prctl_get_pdeathsig() }
        fn getresuid_ids(&self) -> Result<(u32, u32, u32), i32> { self.inner.getresuid_ids() }
        fn getresgid_ids(&self) -> Result<(u32, u32, u32), i32> { self.inner.getresgid_ids() }
        fn setresuid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> { self.inner.setresuid_ids(r, e, s) }
        fn setresgid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> { self.inner.setresgid_ids(r, e, s) }
        fn capget_v3(&self, p: i32) -> Result<[(u32, u32, u32); 2], i32> { self.inner.capget_v3(p) }
        fn capset_v3(&mut self, d: [(u32, u32, u32); 2]) -> Result<(), i32> { self.inner.capset_v3(d) }
        fn mount_fs(&mut self, s: Option<&[u8]>, t: &[u8], ft: Option<&[u8]>, fl: u64, d: Option<&[u8]>) -> Result<(), i32> { self.inner.mount_fs(s, t, ft, fl, d) }
        fn klogctl_read_buf(&mut self, st: i32, b: &mut [u8]) -> Result<usize, i32> { self.inner.klogctl_read_buf(st, b) }
        fn swapon_path(&mut self, p: &[u8], sf: i32) -> Result<(), i32> { self.inner.swapon_path(p, sf) }
        fn unshare_flags(&mut self, f: i32) -> Result<(), i32> { self.inner.unshare_flags(f) }
        fn run_pty_script(&mut self, sh: &[u8], cmd: Option<&[u8]>, ea: Option<&[&[u8]]>, ec: bool, ofd: Option<i32>, mb: Option<u64>, fl: bool) -> Result<(i32, bool), (&'static [u8], i32)> {
            self.inner.run_pty_script(sh, cmd, ea, ec, ofd, mb, fl)
        }
        fn xattr_list(&self, p: &[u8], f: bool) -> Result<Vec<Vec<u8>>, i32> { self.inner.xattr_list(p, f) }
        fn xattr_get(&self, p: &[u8], n: &[u8], f: bool) -> Result<Vec<u8>, i32> { self.inner.xattr_get(p, n, f) }
        fn xattr_set(&mut self, p: &[u8], n: &[u8], v: &[u8], fl: i32, f: bool) -> Result<(), i32> { self.inner.xattr_set(p, n, v, fl, f) }
        fn xattr_remove(&mut self, p: &[u8], n: &[u8], f: bool) -> Result<(), i32> { self.inner.xattr_remove(p, n, f) }
        fn netlink_dump_routes(&self, f: u8) -> Result<Vec<rustbox_sys::NetlinkRoute>, i32> { self.inner.netlink_dump_routes(f) }
        fn fork_exec_capture(&mut self, f: &[u8], a: &[&[u8]], e: &[(&[u8], &[u8])], cs: bool, ss: bool) -> Result<(i32, Vec<u8>), i32> {
            self.inner.fork_exec_capture(f, a, e, cs, ss)
        }
    }

    #[test]
    fn test_fuser_matches_cwd_fd_maps_and_user() {
        let mut sys = MockSys::default();
        sys.files.insert(
            b"/etc/passwd".to_vec(),
            b"root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000:Alice:/home/alice:/bin/sh\n".to_vec(),
        );
        let target_stat = FileStat {
            dev: linux_makedev(8, 1),
            ino: 4242,
            mode: 0o100644,
            ..Default::default()
        };
        sys.files.insert(b"/var/data.txt".to_vec(), b"hello".to_vec());
        sys.stats.insert(b"/var/data.txt".to_vec(), target_stat);

        sys.dirs.push(b"/proc".to_vec());
        sys.dirs.push(b"/proc/101".to_vec());
        sys.dirs.push(b"/proc/101/fd".to_vec());
        sys.symlinks.insert(b"/proc/101/fd/3".to_vec(), b"/var/data.txt".to_vec());
        sys.stats.insert(
            b"/proc/101".to_vec(),
            FileStat { uid: 1000, mode: 0o040555, ..Default::default() },
        );
        sys.stats.insert(b"/proc/101/fd/3".to_vec(), target_stat);

        sys.dirs.push(b"/proc/202".to_vec());
        sys.stats.insert(
            b"/proc/202".to_vec(),
            FileStat { uid: 0, mode: 0o040555, ..Default::default() },
        );
        sys.files.insert(
            b"/proc/202/maps".to_vec(),
            b"00400000-00401000 r-xp 00000000 08:01 4242 /var/data.txt\n".to_vec(),
        );

        let rc = run_fuser(b"fuser", &[b"-u", b"/var/data.txt"], &mut sys);
        assert_eq!(rc, 0);
        assert_eq!(sys.stdout, b" 101 202\n");
        assert_eq!(sys.stderr, b"/var/data.txt:f(alice)m(root)\n");

        // Non-existent operand returns >0 when no match
        let mut sys2 = MockSys::default();
        assert_eq!(run_fuser(b"fuser", &[b"/no/such/file"], &mut sys2), 1);
    }

    fn make_gzip_from_zlib(raw: &[u8]) -> Vec<u8> {
        let z = zlib_compress(raw);
        let deflate = &z[2..z.len() - 4];
        let mut crc: u32 = 0xffff_ffff;
        for &b in raw {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xedb8_8320 & mask);
            }
        }
        crc = !crc;
        let mut gz = Vec::from([0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0x03].as_slice());
        gz.extend_from_slice(deflate);
        gz.extend_from_slice(&crc.to_le_bytes());
        gz.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        gz
    }

    #[test]
    fn test_man_renders_gzip_troff_and_apropos() {
        let mut sys = MockSys::default();
        sys.dirs.push(b"/usr/share/man".to_vec());
        sys.dirs.push(b"/usr/share/man/man1".to_vec());
        let raw_page = b".TH HELLO 1 \"2026\" \"rustbox\"\n.SH NAME\nhello \\- greet world\n.SH SYNOPSIS\n.B hello\n.BR [ -n ]\n.SH DESCRIPTION\nPrints \\fBhello\\fR\\. Uses \\-v.\n";
        let gz_page = make_gzip_from_zlib(raw_page);
        sys.files.insert(b"/usr/share/man/man1/hello.1.gz".to_vec(), gz_page);

        let rc = run_man(b"man", &[b"hello"], &mut sys);
        assert_eq!(rc, 0);
        let out = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out.contains("HELLO(1)"));
        assert!(out.contains("hello - greet world"));
        assert!(out.contains("[-n]"));
        assert!(out.contains("Prints hello. Uses -v."));

        sys.stdout.clear();
        let rc_k = run_man(b"man", &[b"-k", b"greet"], &mut sys);
        assert_eq!(rc_k, 0);
        let k_out = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(k_out.contains("hello (1) - greet world"));

        sys.stdout.clear();
        assert_eq!(run_man(b"man", &[b"missingpage"], &mut sys), 1);
    }

    #[test]
    fn test_crontab_install_list_and_remove() {
        let mut sys = MemSys::new();
        sys.inner.env.push((b"RUSTBOX_CRON_SPOOL".to_vec(), b"/spool/cron".to_vec()));
        sys.inner.env.push((b"USER".to_vec(), b"alice".to_vec()));
        sys.inner.files.insert(
            b"/tmp/my.cron".to_vec(),
            b"# comment\n0 5 * * 1 /usr/bin/backup\n@daily /usr/bin/clean\n".to_vec(),
        );

        assert_eq!(run_crontab(b"crontab", &[b"/tmp/my.cron"], &mut sys), 0);
        assert_eq!(run_crontab(b"crontab", &[b"-l"], &mut sys), 0);
        assert!(sys.inner.stdout.starts_with(b"# comment\n0 5 * * 1 /usr/bin/backup\n"));

        assert_eq!(run_crontab(b"crontab", &[b"-r"], &mut sys), 0);
        sys.inner.stderr.clear();
        assert_eq!(run_crontab(b"crontab", &[b"-l"], &mut sys), 1);
    }

    #[test]
    fn test_at_and_batch_submit_list_remove() {
        let mut sys = MemSys::new();
        sys.inner.now_sec = 1_764_672_000; // 2025-12-02 10:40:00 UTC
        sys.inner.env.push((b"RUSTBOX_AT_SPOOL".to_vec(), b"/spool/at".to_vec()));
        sys.inner.env.push((b"USER".to_vec(), b"bob".to_vec()));
        sys.inner.stdin = b"echo hi\n".to_vec();

        assert_eq!(run_at(b"at", &[b"-t", b"202512021530"], &mut sys), 0);
        let err_s = core::str::from_utf8(&sys.inner.stderr).unwrap();
        assert!(err_s.contains("job a.00001 at "));

        sys.inner.stdin = b"echo batch\n".to_vec();
        sys.inner.stdin_pos = 0;
        sys.inner.stderr.clear();
        assert_eq!(run_batch(b"batch", &[], &mut sys), 0);
        let batch_err = core::str::from_utf8(&sys.inner.stderr).unwrap();
        assert!(batch_err.contains("job b.00002 at "));

        sys.inner.stdout.clear();
        assert_eq!(run_at(b"at", &[b"-l"], &mut sys), 0);
        let list_out = core::str::from_utf8(&sys.inner.stdout).unwrap();
        assert!(list_out.contains("a.00001\t"));
        assert!(list_out.contains("b.00002\t"));

        assert_eq!(run_at(b"at", &[b"-r", b"a.00001"], &mut sys), 0);
        sys.inner.stdout.clear();
        assert_eq!(run_at(b"at", &[b"-l"], &mut sys), 0);
        let list_after = core::str::from_utf8(&sys.inner.stdout).unwrap();
        assert!(!list_after.contains("a.00001"));
        assert!(list_after.contains("b.00002"));
    }

    #[test]
    fn test_lp_spools_job_and_honors_silent() {
        let mut sys = MemSys::new();
        sys.inner.env.push((b"RUSTBOX_LP_SPOOL".to_vec(), b"/spool/lp".to_vec()));
        sys.inner.files.insert(b"/tmp/doc.txt".to_vec(), b"Page 1\n".to_vec());

        assert_eq!(
            run_lp(b"lp", &[b"-d", b"laser", b"-n", b"2", b"/tmp/doc.txt"], &mut sys),
            0
        );
        assert_eq!(sys.inner.stdout, b"request id is laser-1 (1 file(s))\n");
        assert_eq!(sys.inner.files.get(b"/spool/lp/laser-1".as_slice()).unwrap(), b"Page 1\nPage 1\n");

        sys.inner.stdout.clear();
        assert_eq!(
            run_lp(b"lp", &[b"-s", b"-d", b"laser", b"/tmp/doc.txt"], &mut sys),
            0
        );
        assert!(sys.inner.stdout.is_empty());
        assert!(sys.inner.files.contains_key(b"/spool/lp/laser-2".as_slice()));
    }

    #[test]
    fn test_mailx_send_header_summary_and_exists() {
        let mut sys = MemSys::new();
        sys.inner.now_sec = 1_764_672_000;
        sys.inner.env.push((b"RUSTBOX_MAIL_SPOOL".to_vec(), b"/var/mail".to_vec()));
        sys.inner.files.insert(
            b"/etc/passwd".to_vec(),
            b"alice:x:0:0:Alice:/home/alice:/bin/sh\n".to_vec(),
        );

        // Empty mailbox -> mailx -e exits 1
        assert_eq!(run_mailx(b"mailx", &[b"-e", b"-u", b"bob"], &mut sys), 1);

        // Send message to bob
        sys.inner.stdin = b"Hello Bob!\n".to_vec();
        assert_eq!(run_mailx(b"mailx", &[b"-s", b"Greetings", b"bob"], &mut sys), 0);

        // Check mailx -e -> exits 0
        assert_eq!(run_mailx(b"mailx", &[b"-e", b"-u", b"bob"], &mut sys), 0);

        // Check mailx -H
        sys.inner.stdout.clear();
        assert_eq!(run_mailx(b"mailx", &[b"-H", b"-u", b"bob"], &mut sys), 0);
        let hdr = core::str::from_utf8(&sys.inner.stdout).unwrap();
        assert!(hdr.contains("Greetings"));
        assert!(hdr.contains("alice"));

        // Interactive print + delete + quit
        sys.inner.stdout.clear();
        sys.inner.stdin = b"p\nd\nq\n".to_vec();
        sys.inner.stdin_pos = 0;
        assert_eq!(run_mailx(b"mailx", &[b"-N", b"-u", b"bob"], &mut sys), 0);
        let body_out = core::str::from_utf8(&sys.inner.stdout).unwrap();
        assert!(body_out.contains("Hello Bob!"));
        assert_eq!(run_mailx(b"mailx", &[b"-e", b"-u", b"bob"], &mut sys), 1);

        // -E discards empty body
        sys.inner.stdin = b"".to_vec();
        sys.inner.stdin_pos = 0;
        assert_eq!(run_mailx(b"mailx", &[b"-E", b"-s", b"Empty", b"bob"], &mut sys), 0);
        assert_eq!(run_mailx(b"mailx", &[b"-e", b"-u", b"bob"], &mut sys), 1);
    }

    #[test]
    fn test_fuser_mount_c_and_man_sections_and_crontab_validation() {
        let mut sys = MockSys::default();
        sys.dirs.push(b"/mnt".to_vec());
        sys.stats.insert(
            b"/mnt".to_vec(),
            FileStat { dev: 77, ino: 1, mode: 0o040755, ..Default::default() },
        );
        sys.dirs.push(b"/proc".to_vec());
        sys.dirs.push(b"/proc/55".to_vec());
        sys.symlinks.insert(b"/proc/55/cwd".to_vec(), b"/mnt/sub".to_vec());
        sys.stats.insert(
            b"/mnt/sub".to_vec(),
            FileStat { dev: 77, ino: 99, mode: 0o040755, ..Default::default() },
        );
        assert_eq!(run_fuser(b"fuser", &[b"-c", b"/mnt"], &mut sys), 0);
        assert_eq!(sys.stdout, b" 55\n");
        assert_eq!(sys.stderr, b"/mnt:c\n");

        // man with -M and section + .TP/.IP/.nf
        let mut msys = MockSys::default();
        msys.dirs.push(b"/opt/man".to_vec());
        msys.dirs.push(b"/opt/man/man3p".to_vec());
        msys.files.insert(
            b"/opt/man/man3p/foo.3p".to_vec(),
            b".TH FOO 3P\n.SH OPTIONS\n.TP\n.B -x\nEnable x.\n.nf\nline1\nline2\n.fi\n".to_vec(),
        );
        assert_eq!(run_man(b"man", &[b"-M", b"/opt/man", b"3p", b"foo"], &mut msys), 0);
        let mout = core::str::from_utf8(&msys.stdout).unwrap();
        assert!(mout.contains("FOO(3P)"));
        assert!(mout.contains("-x"));
        assert!(mout.contains("Enable x."));

        // crontab rejects malformed entry
        let mut csys = MemSys::new();
        csys.inner.env.push((b"RUSTBOX_CRON_SPOOL".to_vec(), b"/spool/cron".to_vec()));
        csys.inner.env.push((b"USER".to_vec(), b"alice".to_vec()));
        csys.inner.stdin = b"bad cron line\n".to_vec();
        assert_eq!(run_crontab(b"crontab", &[b"-"], &mut csys), 1);

        // at natural-language timespec + lp -o/-t/LPDEST
        let mut asys = MemSys::new();
        asys.inner.now_sec = 1_764_672_000;
        asys.inner.env.push((b"RUSTBOX_AT_SPOOL".to_vec(), b"/spool/at".to_vec()));
        asys.inner.env.push((b"RUSTBOX_LP_SPOOL".to_vec(), b"/spool/lp".to_vec()));
        asys.inner.env.push((b"LPDEST".to_vec(), b"pdf".to_vec()));
        asys.inner.stdin = b"pwd\n".to_vec();
        assert_eq!(run_at(b"at", &[b"0730", b"tomorrow"], &mut asys), 0);
        assert_eq!(run_at(b"at", &[b"-l", b"-q", b"a"], &mut asys), 0);
        assert!(core::str::from_utf8(&asys.inner.stdout).unwrap().contains("a.00001\t"));

        asys.inner.stdout.clear();
        asys.inner.stdin = b"raw stdin doc\n".to_vec();
        asys.inner.stdin_pos = 0;
        assert_eq!(run_lp(b"lp", &[b"-o", b"landscape", b"-t", b"Report"], &mut asys), 0);
        assert_eq!(asys.inner.stdout, b"request id is pdf-1 (1 file(s))\n");
        let meta = core::str::from_utf8(asys.inner.files.get(b"/spool/lp/pdf-1.meta".as_slice()).unwrap()).unwrap();
        assert!(meta.contains("title=Report\n"));
        assert!(meta.contains("option=landscape\n"));
    }
}
