// SPDX-License-Identifier: GPL-2.0-or-later

use alloc::format;
use alloc::vec::Vec;
use core::cmp::Ordering;
use rustbox_core::diag::append_strerror;
use rustbox_core::passwd::{lookup_passwd_by_name, lookup_uid_in_passwd};
use rustbox_core::procps_shadow::pmap_exit_code;
use rustbox_core::regex_bre::{RegexSyntax, compile_regex};
use rustbox_core::signal::{operand2sig, sig2str};
use rustbox_core::sleep::parse_sleep_duration;
use rustbox_core::utmp::{
    UTMP_USER_PROCESS, UtmpEntry, parse_proc_loadavg, parse_proc_uptime_secs,
    parse_utmp_records, unix_to_ymd_hms_utc,
};
use rustbox_sys::Sys;

use crate::common::{emit_stderr, finish_stdout, read_yesno, write_stdout_checked};
use crate::procps_catalog::{CatalogReply, lookup_help, lookup_version};

const PRIO_PROCESS: i32 = 0;

fn normalize_procps_name(program_name: &[u8]) -> &[u8] {
    let base = program_name.rsplit(|&b| b == b'/').next().unwrap_or(program_name);
    base.strip_prefix(b"procps-").unwrap_or(base)
}

fn emit_catalog(sys: &mut dyn Sys, prog: &[u8], rep: CatalogReply) -> i32 {
    if !rep.stdout.is_empty() {
        if let Err(c) = write_stdout_checked(sys, prog, rep.stdout, 1) {
            return c;
        }
    }
    if !rep.stderr.is_empty() {
        emit_stderr(sys, rep.stderr);
    }
    finish_stdout(sys, prog, rep.status, 1)
}

fn emit_usage_error(sys: &mut dyn Sys, prog: &[u8]) -> i32 {
    if let Some(rep) = lookup_help(prog) {
        emit_stderr(sys, rep.stdout);
    }
    1
}

fn check_help_or_version(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> Option<i32> {
    for &arg in args {
        if arg == b"--" {
            break;
        }
        if arg == b"--help" || (arg == b"-h" && prog != b"free" && prog != b"ps" && prog != b"w") {
            if let Some(rep) = lookup_help(prog) {
                return Some(emit_catalog(sys, prog, rep));
            }
        }
        let is_ver = arg == b"--version"
            || (prog == b"watch" && arg == b"-v")
            || (prog != b"watch" && arg == b"-V");
        if is_ver {
            if let Some(rep) = lookup_version(prog) {
                return Some(emit_catalog(sys, prog, rep));
            }
        }
    }
    None
}

fn parse_u32_ascii(s: &[u8]) -> Option<u32> {
    if s.is_empty() || !s.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    core::str::from_utf8(s).ok()?.parse().ok()
}

fn parse_i32_ascii(s: &[u8]) -> Option<i32> {
    if s.is_empty() {
        return None;
    }
    core::str::from_utf8(s).ok()?.parse().ok()
}

fn parse_u64_ascii(s: &[u8]) -> Option<u64> {
    if s.is_empty() || !s.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    core::str::from_utf8(s).ok()?.parse().ok()
}

fn parse_i64_ascii(s: &[u8]) -> Option<i64> {
    if s.is_empty() {
        return None;
    }
    core::str::from_utf8(s).ok()?.parse().ok()
}

fn parse_hex_u64(s: &[u8]) -> Option<u64> {
    let hex = s.strip_prefix(b"0x").or_else(|| s.strip_prefix(b"0X")).unwrap_or(s);
    if hex.is_empty() {
        return None;
    }
    core::str::from_utf8(hex).ok().and_then(|t| u64::from_str_radix(t, 16).ok())
}

fn parse_delay_secs_nsecs(s: &[u8]) -> Option<(u64, u32)> {
    let mut normalized = Vec::with_capacity(s.len());
    for &b in s {
        normalized.push(if b == b',' { b'.' } else { b });
    }
    parse_sleep_duration(&normalized)
}

fn ascii_eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).all(|(&x, &y)| x.eq_ignore_ascii_case(&y))
}

fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b.is_ascii_whitespace() {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn append_padded_bytes(out: &mut Vec<u8>, s: &[u8], width: usize, right_align: bool) {
    if s.len() >= width {
        out.extend_from_slice(s);
        return;
    }
    let pad = width - s.len();
    if right_align {
        for _ in 0..pad {
            out.push(b' ');
        }
        out.extend_from_slice(s);
    } else {
        out.extend_from_slice(s);
        for _ in 0..pad {
            out.push(b' ');
        }
    }
}

fn format_human_bytes(bytes: u64, si: bool) -> Vec<u8> {
    let base: u64 = if si { 1000 } else { 1024 };
    let suffixes: [&[u8]; 6] = if si {
        [b"B", b"K", b"M", b"G", b"T", b"P"]
    } else {
        [b"B", b"Ki", b"Mi", b"Gi", b"Ti", b"Pi"]
    };
    if bytes < base {
        return format!("{bytes}B").into_bytes();
    }
    let mut idx = 0usize;
    let mut val_tenths = bytes * 10;
    while val_tenths >= base * 1000 && idx + 1 < suffixes.len() {
        val_tenths /= base;
        idx += 1;
    }
    if idx + 1 < suffixes.len() && val_tenths >= base * 10 {
        val_tenths /= base;
        idx += 1;
    }
    let whole = val_tenths / 10;
    let frac = val_tenths % 10;
    let mut out = if whole >= 10 || frac == 0 {
        format!("{whole}").into_bytes()
    } else {
        format!("{whole}.{frac}").into_bytes()
    };
    out.extend_from_slice(suffixes[idx]);
    out
}

fn format_tenths(num: u64, den: u64) -> (u64, u64) {
    if den == 0 {
        return (0, 0);
    }
    let scaled = (num.saturating_mul(1000)) / den;
    (scaled / 10, scaled % 10)
}

fn check_interactive_quit(sys: &mut dyn Sys) -> bool {
    if !sys.is_tty(0) {
        return false;
    }
    let prev = sys.set_stdin_nonblock(true, None).ok();
    let mut buf = [0u8; 16];
    let quit = match sys.read_stdin(&mut buf) {
        Ok(0) => true,
        Ok(n) => buf[..n].iter().any(|&b| b == b'q' || b == b'Q' || b == 3),
        Err(_) => false,
    };
    if let Some(flags) = prev {
        let _ = sys.set_stdin_nonblock(false, Some(flags));
    }
    quit
}

fn read_proc_pids(sys: &dyn Sys) -> Vec<u32> {
    let mut pids = Vec::new();
    let Ok(entries) = sys.read_dir(b"/proc") else {
        return pids;
    };
    for (name, _) in entries {
        if let Some(pid) = parse_u32_ascii(&name) {
            if pid > 0 {
                pids.push(pid);
            }
        }
    }
    pids.sort_unstable();
    pids
}

fn read_proc_threads(sys: &dyn Sys, pid: u32) -> Vec<u32> {
    let path = format!("/proc/{pid}/task");
    let Ok(entries) = sys.read_dir(path.as_bytes()) else {
        return alloc::vec![pid];
    };
    let mut tids = Vec::new();
    for (name, _) in entries {
        if let Some(tid) = parse_u32_ascii(&name) {
            if tid > 0 {
                tids.push(tid);
            }
        }
    }
    if tids.is_empty() {
        tids.push(pid);
    }
    tids.sort_unstable();
    tids
}

#[derive(Clone)]
struct ProcStatInfo {
    pid: u32,
    comm: Vec<u8>,
    state: u8,
    ppid: u32,
    pgrp: u32,
    session: u32,
    tty_nr: i32,
    tpgid: i32,
    utime: u64,
    stime: u64,
    cutime: u64,
    cstime: u64,
    priority: i64,
    nice: i64,
    num_threads: u64,
    starttime: u64,
    vsize: u64,
    rss_pages: u64,
    policy: i32,
}

fn parse_proc_stat_bytes(pid: u32, raw: &[u8]) -> Option<ProcStatInfo> {
    let lpar = raw.iter().position(|&b| b == b'(')?;
    let rpar = raw.iter().rposition(|&b| b == b')')?;
    if rpar <= lpar {
        return None;
    }
    let comm = raw[lpar + 1..rpar].to_vec();
    let rest = raw.get(rpar + 2..)?;
    let fields: Vec<&[u8]> = rest
        .split(|&b| b == b' ' || b == b'\n' || b == b'\t')
        .filter(|s| !s.is_empty())
        .collect();
    let state = fields.first().and_then(|f| f.first().copied()).unwrap_or(b'?');
    let ppid = fields.get(1).and_then(|f| parse_u32_ascii(f)).unwrap_or(0);
    let pgrp = fields.get(2).and_then(|f| parse_u32_ascii(f)).unwrap_or(0);
    let session = fields.get(3).and_then(|f| parse_u32_ascii(f)).unwrap_or(0);
    let tty_nr = fields.get(4).and_then(|f| parse_i32_ascii(f)).unwrap_or(0);
    let tpgid = fields.get(5).and_then(|f| parse_i32_ascii(f)).unwrap_or(-1);
    let utime = fields.get(11).and_then(|f| parse_u64_ascii(f)).unwrap_or(0);
    let stime = fields.get(12).and_then(|f| parse_u64_ascii(f)).unwrap_or(0);
    let cutime = fields.get(13).and_then(|f| parse_u64_ascii(f)).unwrap_or(0);
    let cstime = fields.get(14).and_then(|f| parse_u64_ascii(f)).unwrap_or(0);
    let priority = fields.get(15).and_then(|f| parse_i64_ascii(f)).unwrap_or(20);
    let nice = fields.get(16).and_then(|f| parse_i64_ascii(f)).unwrap_or(0);
    let num_threads = fields.get(17).and_then(|f| parse_u64_ascii(f)).unwrap_or(1);
    let starttime = fields.get(19).and_then(|f| parse_u64_ascii(f)).unwrap_or(0);
    let vsize = fields.get(20).and_then(|f| parse_u64_ascii(f)).unwrap_or(0);
    let rss_pages = fields.get(21).and_then(|f| parse_u64_ascii(f)).unwrap_or(0);
    let policy = fields.get(38).and_then(|f| parse_i32_ascii(f)).unwrap_or(0);
    Some(ProcStatInfo {
        pid,
        comm,
        state,
        ppid,
        pgrp,
        session,
        tty_nr,
        tpgid,
        utime,
        stime,
        cutime,
        cstime,
        priority,
        nice,
        num_threads,
        starttime,
        vsize,
        rss_pages,
        policy,
    })
}

fn read_proc_stat(sys: &dyn Sys, pid: u32) -> Option<ProcStatInfo> {
    let path = format!("/proc/{pid}/stat");
    let raw = sys.read_file(path.as_bytes()).ok()?;
    parse_proc_stat_bytes(pid, &raw)
}

fn read_proc_task_stat(sys: &dyn Sys, tgid: u32, tid: u32) -> Option<ProcStatInfo> {
    let path = format!("/proc/{tgid}/task/{tid}/stat");
    if let Ok(raw) = sys.read_file(path.as_bytes()) {
        if let Some(info) = parse_proc_stat_bytes(tid, &raw) {
            return Some(info);
        }
    }
    read_proc_stat(sys, tid)
}

struct ProcStatusInfo {
    ruid: u32,
    euid: u32,
    suid: u32,
    fsuid: u32,
    rgid: u32,
    egid: u32,
    tgid: u32,
    sig_blk: Vec<u8>,
    sig_cgt: Vec<u8>,
    sig_ign: Vec<u8>,
    sig_pnd: Vec<u8>,
    shd_pnd: Vec<u8>,
}

fn read_proc_status(sys: &dyn Sys, pid: u32) -> Option<ProcStatusInfo> {
    let path = format!("/proc/{pid}/status");
    let raw = sys.read_file(path.as_bytes()).ok()?;
    let mut info = ProcStatusInfo {
        ruid: 0,
        euid: 0,
        suid: 0,
        fsuid: 0,
        rgid: 0,
        egid: 0,
        tgid: pid,
        sig_blk: b"0000000000000000".to_vec(),
        sig_cgt: b"0000000000000000".to_vec(),
        sig_ign: b"0000000000000000".to_vec(),
        sig_pnd: b"0000000000000000".to_vec(),
        shd_pnd: b"0000000000000000".to_vec(),
    };
    for line in raw.split(|&b| b == b'\n') {
        if let Some(rest) = line.strip_prefix(b"Uid:") {
            let nums: Vec<u32> = rest
                .split(|&b| b == b' ' || b == b'\t')
                .filter(|s| !s.is_empty())
                .filter_map(parse_u32_ascii)
                .collect();
            if let Some(&r) = nums.first() {
                info.ruid = r;
                info.euid = nums.get(1).copied().unwrap_or(r);
                info.suid = nums.get(2).copied().unwrap_or(info.euid);
                info.fsuid = nums.get(3).copied().unwrap_or(info.euid);
            }
        } else if let Some(rest) = line.strip_prefix(b"Gid:") {
            let nums: Vec<u32> = rest
                .split(|&b| b == b' ' || b == b'\t')
                .filter(|s| !s.is_empty())
                .filter_map(parse_u32_ascii)
                .collect();
            if let Some(&r) = nums.first() {
                info.rgid = r;
                info.egid = nums.get(1).copied().unwrap_or(r);
            }
        } else if let Some(rest) = line.strip_prefix(b"Tgid:") {
            if let Some(t) = trim_ascii(rest).split(|&b| b.is_ascii_whitespace()).next().and_then(parse_u32_ascii) {
                info.tgid = t;
            }
        } else if let Some(rest) = line.strip_prefix(b"SigBlk:") {
            info.sig_blk = trim_ascii(rest).to_vec();
        } else if let Some(rest) = line.strip_prefix(b"SigCgt:") {
            info.sig_cgt = trim_ascii(rest).to_vec();
        } else if let Some(rest) = line.strip_prefix(b"SigIgn:") {
            info.sig_ign = trim_ascii(rest).to_vec();
        } else if let Some(rest) = line.strip_prefix(b"SigPnd:") {
            info.sig_pnd = trim_ascii(rest).to_vec();
        } else if let Some(rest) = line.strip_prefix(b"ShdPnd:") {
            info.shd_pnd = trim_ascii(rest).to_vec();
        }
    }
    Some(info)
}

struct ProcStatmInfo {
    size_pages: u64,
    resident_pages: u64,
    shared_pages: u64,
}

fn read_proc_statm(sys: &dyn Sys, pid: u32) -> Option<ProcStatmInfo> {
    let path = format!("/proc/{pid}/statm");
    let raw = sys.read_file(path.as_bytes()).ok()?;
    let nums: Vec<u64> = raw
        .split(|&b| b == b' ' || b == b'\t' || b == b'\n')
        .filter(|s| !s.is_empty())
        .filter_map(parse_u64_ascii)
        .collect();
    if nums.len() < 3 {
        return None;
    }
    Some(ProcStatmInfo {
        size_pages: nums[0],
        resident_pages: nums[1],
        shared_pages: nums[2],
    })
}

fn read_proc_cmdline(sys: &dyn Sys, pid: u32) -> Vec<u8> {
    let path = format!("/proc/{pid}/cmdline");
    let Ok(raw) = sys.read_file(path.as_bytes()) else {
        return Vec::new();
    };
    let mut end = raw.len();
    while end > 0 && raw[end - 1] == 0 {
        end -= 1;
    }
    let mut out = Vec::with_capacity(end);
    for &b in &raw[..end] {
        out.push(if b == 0 { b' ' } else { b });
    }
    out
}

fn read_proc_cmdline_argv0(sys: &dyn Sys, pid: u32) -> Vec<u8> {
    let path = format!("/proc/{pid}/cmdline");
    let Ok(raw) = sys.read_file(path.as_bytes()) else {
        return Vec::new();
    };
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    raw[..end].to_vec()
}

fn tty_nr_to_name(tty_nr: i32) -> Vec<u8> {
    if tty_nr <= 0 {
        return b"?".to_vec();
    }
    let u = tty_nr as u32;
    let major = (u >> 8) & 0xfff;
    let minor = (u & 0xff) | ((u >> 12) & 0xfff00);
    if (136..=143).contains(&major) {
        let pty = (major - 136) * 256 + minor;
        format!("pts/{pty}").into_bytes()
    } else if major == 4 {
        if minor < 64 {
            format!("tty{minor}").into_bytes()
        } else {
            format!("ttyS{}", minor - 64).into_bytes()
        }
    } else if major == 5 && minor == 1 {
        b"console".to_vec()
    } else if major == 204 {
        format!("ttyAMA{minor}").into_bytes()
    } else if major == 229 {
        format!("hvc{minor}").into_bytes()
    } else {
        format!("tty{minor}").into_bytes()
    }
}

fn tty_name_to_nr(name: &[u8]) -> Option<i32> {
    let short = name.strip_prefix(b"/dev/").unwrap_or(name);
    if short == b"console" {
        return Some((5 << 8) | 1);
    }
    if let Some(rest) = short.strip_prefix(b"pts/") {
        let n = parse_u32_ascii(rest)?;
        let major = 136 + (n / 256);
        let minor = n % 256;
        return Some(((major << 8) | (minor & 0xff) | ((minor & !0xff) << 12)) as i32);
    }
    if let Some(rest) = short.strip_prefix(b"ttyS") {
        let n = parse_u32_ascii(rest)?;
        let minor = 64 + n;
        return Some(((4 << 8) | (minor & 0xff) | ((minor & !0xff) << 12)) as i32);
    }
    if let Some(rest) = short.strip_prefix(b"tty") {
        if let Some(n) = parse_u32_ascii(rest) {
            return Some(((4 << 8) | (n & 0xff) | ((n & !0xff) << 12)) as i32);
        }
    }
    None
}

fn tty_name_matches_nr(name: &[u8], tty_nr: i32, sys: &dyn Sys) -> bool {
    if tty_nr <= 0 {
        return false;
    }
    let short = name.strip_prefix(b"/dev/").unwrap_or(name);
    let dev_path = if name.starts_with(b"/dev/") {
        name.to_vec()
    } else {
        let mut p = b"/dev/".to_vec();
        p.extend_from_slice(short);
        p
    };
    if let Ok(st) = sys.stat(&dev_path, true) {
        if st.rdev != 0 && st.rdev as i32 == tty_nr {
            return true;
        }
    }
    if let Some(expected) = tty_name_to_nr(short) {
        return expected == tty_nr;
    }
    tty_nr_to_name(tty_nr) == short
}

fn read_utmp_entries(sys: &dyn Sys) -> Vec<UtmpEntry> {
    if let Ok(bytes) = sys.read_file(b"/var/run/utmp") {
        return parse_utmp_records(&bytes);
    }
    if let Ok(bytes) = sys.read_file(b"/run/utmp") {
        return parse_utmp_records(&bytes);
    }
    Vec::new()
}

fn count_active_users(sys: &dyn Sys) -> usize {
    read_utmp_entries(sys)
        .into_iter()
        .filter(|e| e.ut_type == UTMP_USER_PROCESS && !e.user.is_empty() && (e.pid <= 0 || sys.process_exists(e.pid)))
        .count()
}

fn resolve_uid_name(passwd: &[u8], uid: u32) -> Vec<u8> {
    if let Some(name) = lookup_uid_in_passwd(passwd, uid) {
        name.to_vec()
    } else {
        format!("{uid}").into_bytes()
    }
}

fn resolve_gid_name(group_data: &[u8], gid: u32) -> Vec<u8> {
    for line in group_data.split(|&b| b == b'\n') {
        let mut parts = line.split(|&b| b == b':');
        let Some(name) = parts.next() else { continue };
        let _pw = parts.next();
        let Some(id_tok) = parts.next() else { continue };
        if parse_u32_ascii(id_tok) == Some(gid) && !name.is_empty() {
            return name.to_vec();
        }
    }
    format!("{gid}").into_bytes()
}

fn resolve_user_spec(passwd: &[u8], spec: &[u8]) -> Option<u32> {
    if let Some(uid) = parse_u32_ascii(spec) {
        return Some(uid);
    }
    lookup_passwd_by_name(passwd, spec).map(|r| r.uid)
}

fn format_uptime_line(sys: &dyn Sys, prefix: &[u8], users: usize) -> Vec<u8> {
    let now = sys.clock_realtime_sec().unwrap_or(0);
    let up_secs: i64 = sys
        .read_file(b"/proc/uptime")
        .ok()
        .and_then(|d| parse_proc_uptime_secs(&d))
        .unwrap_or(0);
    let (_, _, _, ch, cm, cs) = unix_to_ymd_hms_utc(now);
    let days = up_secs / 86_400;
    let uh = (up_secs % 86_400) / 3600;
    let um = (up_secs % 3600) / 60;
    let avgs = sys
        .read_file(b"/proc/loadavg")
        .ok()
        .and_then(|b| parse_proc_loadavg(&b))
        .unwrap_or([0, 0, 0]);
    let user_word = if users == 1 { "user" } else { "users" };
    let mut out = Vec::new();
    out.extend_from_slice(prefix);
    let l1a = avgs[0] / 100;
    let l1b = avgs[0] % 100;
    let l5a = avgs[1] / 100;
    let l5b = avgs[1] % 100;
    let l15a = avgs[2] / 100;
    let l15b = avgs[2] % 100;
    if days > 0 {
        let day_word = if days == 1 { "day" } else { "days" };
        out.extend_from_slice(
            format!(
                " {ch:02}:{cm:02}:{cs:02} up {days} {day_word}, {uh:2}:{um:02},  {users} {user_word},  load average: {l1a}.{l1b:02}, {l5a}.{l5b:02}, {l15a}.{l15b:02}\n"
            )
            .as_bytes(),
        );
    } else {
        out.extend_from_slice(
            format!(
                " {ch:02}:{cm:02}:{cs:02} up {uh:2}:{um:02},  {users} {user_word},  load average: {l1a}.{l1b:02}, {l5a}.{l5b:02}, {l15a}.{l15b:02}\n"
            )
            .as_bytes(),
        );
    }
    out
}

fn parse_meminfo_kb(meminfo: &[u8], key: &[u8]) -> u64 {
    for line in meminfo.split(|&b| b == b'\n') {
        if let Some(rest) = line.strip_prefix(key) {
            let trimmed: Vec<u8> = rest
                .iter()
                .copied()
                .skip_while(|&b| b == b' ' || b == b':')
                .take_while(|b| b.is_ascii_digit())
                .collect();
            if let Ok(v) = core::str::from_utf8(&trimmed).unwrap_or("").parse::<u64>() {
                return v;
            }
        }
    }
    0
}

#[derive(Clone, Default)]
struct CpuTicks {
    user: u64,
    nice: u64,
    sys: u64,
    idle: u64,
    iowait: u64,
    irq: u64,
    softirq: u64,
    steal: u64,
    guest: u64,
    guest_nice: u64,
}

impl CpuTicks {
    fn non_guest_user(&self) -> u64 {
        self.user.saturating_sub(self.guest)
    }

    fn non_guest_nice(&self) -> u64 {
        self.nice.saturating_sub(self.guest_nice)
    }

    fn total_all(&self) -> u64 {
        self.non_guest_user()
            + self.non_guest_nice()
            + self.sys
            + self.idle
            + self.iowait
            + self.irq
            + self.softirq
            + self.steal
            + self.guest
            + self.guest_nice
    }

    fn delta(&self, prev: &Self) -> Self {
        Self {
            user: self.user.saturating_sub(prev.user),
            nice: self.nice.saturating_sub(prev.nice),
            sys: self.sys.saturating_sub(prev.sys),
            idle: self.idle.saturating_sub(prev.idle),
            iowait: self.iowait.saturating_sub(prev.iowait),
            irq: self.irq.saturating_sub(prev.irq),
            softirq: self.softirq.saturating_sub(prev.softirq),
            steal: self.steal.saturating_sub(prev.steal),
            guest: self.guest.saturating_sub(prev.guest),
            guest_nice: self.guest_nice.saturating_sub(prev.guest_nice),
        }
    }
}

#[derive(Clone, Default)]
struct GlobalProcStat {
    total_cpu: CpuTicks,
    per_cpu: Vec<(Vec<u8>, CpuTicks)>,
    intr: u64,
    ctxt: u64,
    btime: u64,
    processes: u64,
    procs_running: u64,
    procs_blocked: u64,
}

fn parse_cpu_ticks_line(rest: &[u8]) -> CpuTicks {
    let nums: Vec<u64> = rest
        .split(|&b| b == b' ' || b == b'\t')
        .filter(|s| !s.is_empty())
        .filter_map(parse_u64_ascii)
        .collect();
    CpuTicks {
        user: nums.first().copied().unwrap_or(0),
        nice: nums.get(1).copied().unwrap_or(0),
        sys: nums.get(2).copied().unwrap_or(0),
        idle: nums.get(3).copied().unwrap_or(0),
        iowait: nums.get(4).copied().unwrap_or(0),
        irq: nums.get(5).copied().unwrap_or(0),
        softirq: nums.get(6).copied().unwrap_or(0),
        steal: nums.get(7).copied().unwrap_or(0),
        guest: nums.get(8).copied().unwrap_or(0),
        guest_nice: nums.get(9).copied().unwrap_or(0),
    }
}

fn read_global_proc_stat(sys: &dyn Sys) -> GlobalProcStat {
    let mut gs = GlobalProcStat::default();
    let Ok(raw) = sys.read_file(b"/proc/stat") else {
        return gs;
    };
    for line in raw.split(|&b| b == b'\n') {
        if let Some(rest) = line.strip_prefix(b"cpu ") {
            gs.total_cpu = parse_cpu_ticks_line(rest);
        } else if line.starts_with(b"cpu") {
            let mut parts = line.splitn(2, |&b| b == b' ');
            if let (Some(name), Some(rest)) = (parts.next(), parts.next()) {
                if name.len() > 3 && name[3..].iter().all(|b| b.is_ascii_digit()) {
                    gs.per_cpu.push((name.to_vec(), parse_cpu_ticks_line(rest)));
                }
            }
        } else if let Some(rest) = line.strip_prefix(b"intr ") {
            gs.intr = rest
                .split(|&b| b == b' ')
                .find(|s| !s.is_empty())
                .and_then(parse_u64_ascii)
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix(b"ctxt ") {
            gs.ctxt = trim_ascii(rest).split(|&b| b == b' ').next().and_then(parse_u64_ascii).unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix(b"btime ") {
            gs.btime = trim_ascii(rest).split(|&b| b == b' ').next().and_then(parse_u64_ascii).unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix(b"processes ") {
            gs.processes = trim_ascii(rest).split(|&b| b == b' ').next().and_then(parse_u64_ascii).unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix(b"procs_running ") {
            gs.procs_running = trim_ascii(rest).split(|&b| b == b' ').next().and_then(parse_u64_ascii).unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix(b"procs_blocked ") {
            gs.procs_blocked = trim_ascii(rest).split(|&b| b == b' ').next().and_then(parse_u64_ascii).unwrap_or(0);
        }
    }
    gs
}

// ============================================================================
// kill
// ============================================================================

fn emit_signal_list(sys: &mut dyn Sys, prog: &[u8], table: bool, operands: &[&[u8]]) -> i32 {
    if operands.is_empty() {
        let mut out = Vec::new();
        if table {
            for s in 1..=31 {
                if let Some(name) = sig2str(s) {
                    let s_str = core::str::from_utf8(&name).unwrap_or("");
                    out.extend_from_slice(format!("{s:>2} {s_str:<8}").as_bytes());
                    if s % 7 == 0 {
                        out.push(b'\n');
                    }
                }
            }
            if !out.ends_with(b"\n") {
                out.push(b'\n');
            }
        } else {
            for s in 1..=31 {
                if let Some(name) = sig2str(s) {
                    if !out.is_empty() {
                        out.push(b' ');
                    }
                    out.extend_from_slice(&name);
                }
            }
            out.push(b'\n');
        }
        return match write_stdout_checked(sys, prog, &out, 1) {
            Ok(()) => 0,
            Err(c) => c,
        };
    }
    let mut out = Vec::new();
    for &op in operands {
        if let Some(num) = parse_i32_ascii(op) {
            if let Some(name) = sig2str(num) {
                out.extend_from_slice(&name);
                out.push(b'\n');
            } else {
                emit_stderr(sys, b"kill: unknown signal\n");
                return 1;
            }
        } else if let Some(num) = operand2sig(op) {
            out.extend_from_slice(format!("{num}\n").as_bytes());
        } else {
            let mut msg = Vec::new();
            msg.extend_from_slice(prog);
            msg.extend_from_slice(b": unknown signal: ");
            msg.extend_from_slice(op);
            msg.push(b'\n');
            emit_stderr(sys, &msg);
            return 1;
        }
    }
    match write_stdout_checked(sys, prog, &out, 1) {
        Ok(()) => 0,
        Err(c) => c,
    }
}

fn run_kill(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    if args.is_empty() {
        return emit_usage_error(sys, prog);
    }
    let mut list_mode = false;
    let mut table_mode = false;
    let mut sig: i32 = 15;
    let mut sig_specified = false;
    let mut queue_val: Option<i32> = None;
    let mut i = 0usize;
    let mut operands = Vec::new();
    while i < args.len() {
        let a = args[i];
        if a == b"--" {
            operands.extend_from_slice(&args[i + 1..]);
            break;
        }
        if a == b"-l" || a == b"--list" {
            list_mode = true;
        } else if let Some(rest) = a.strip_prefix(b"-l") {
            list_mode = true;
            if !rest.is_empty() {
                operands.push(rest);
            }
        } else if let Some(rest) = a.strip_prefix(b"--list=") {
            list_mode = true;
            if !rest.is_empty() {
                operands.push(rest);
            }
        } else if a == b"-L" || a == b"--table" {
            list_mode = true;
            table_mode = true;
        } else if a == b"-s" || a == b"--signal" {
            i += 1;
            if i >= args.len() {
                emit_stderr(sys, b"kill: option requires an argument -- 's'\n");
                return 1;
            }
            match operand2sig(args[i]) {
                Some(n) => {
                    sig = n;
                    sig_specified = true;
                }
                None => {
                    let mut msg = b"kill: unknown signal: ".to_vec();
                    msg.extend_from_slice(args[i]);
                    msg.push(b'\n');
                    emit_stderr(sys, &msg);
                    return 1;
                }
            }
        } else if let Some(rest) = a.strip_prefix(b"--signal=") {
            match operand2sig(rest) {
                Some(n) => {
                    sig = n;
                    sig_specified = true;
                }
                None => {
                    let mut msg = b"kill: unknown signal: ".to_vec();
                    msg.extend_from_slice(rest);
                    msg.push(b'\n');
                    emit_stderr(sys, &msg);
                    return 1;
                }
            }
        } else if a == b"-q" || a == b"--queue" {
            i += 1;
            if i >= args.len() {
                emit_stderr(sys, b"kill: option requires an argument -- 'q'\n");
                return 1;
            }
            let Some(v) = parse_i32_ascii(args[i]) else {
                emit_stderr(sys, b"kill: invalid queue value\n");
                return 1;
            };
            queue_val = Some(v);
        } else if let Some(rest) = a.strip_prefix(b"--queue=") {
            let Some(v) = parse_i32_ascii(rest) else {
                emit_stderr(sys, b"kill: invalid queue value\n");
                return 1;
            };
            queue_val = Some(v);
        } else if a.starts_with(b"-") && a.len() > 1 && operands.is_empty() && !list_mode && !sig_specified {
            if let Some(n) = operand2sig(&a[1..]) {
                sig = n;
                sig_specified = true;
            } else {
                let mut msg = b"kill: unknown signal: ".to_vec();
                msg.extend_from_slice(&a[1..]);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
                return 1;
            }
        } else {
            operands.push(a);
        }
        i += 1;
    }

    if list_mode {
        return emit_signal_list(sys, prog, table_mode, &operands);
    }

    if operands.is_empty() {
        return emit_usage_error(sys, prog);
    }
    let mut rc = 0;
    for op in operands {
        let Some(pid) = parse_i32_ascii(op) else {
            let mut msg = b"kill: cannot parse pid: ".to_vec();
            msg.extend_from_slice(op);
            msg.push(b'\n');
            emit_stderr(sys, &msg);
            rc = 1;
            continue;
        };
        let res = if let Some(val) = queue_val {
            sys.kill_sigqueue(pid, sig, val)
        } else {
            sys.kill_signal(pid, sig)
        };
        if let Err(e) = res {
            let mut msg = format!("kill: ({pid}): ").into_bytes();
            append_strerror(&mut msg, e);
            msg.push(b'\n');
            emit_stderr(sys, &msg);
            rc = 1;
        }
    }
    rc
}

// ============================================================================
// pgrep / pkill / pidwait
// ============================================================================

fn parse_u32_list(s: &[u8], out: &mut Vec<u32>) {
    for tok in s.split(|&b| b == b',' || b == b' ') {
        if let Some(v) = parse_u32_ascii(tok) {
            out.push(v);
        }
    }
}

fn split_pgrep_list<'a>(sys: &mut dyn Sys, prog: &[u8], raw: &'a [u8]) -> Result<Vec<&'a [u8]>, i32> {
    if raw.is_empty() || raw == b"," {
        let mut msg = prog.to_vec();
        msg.extend_from_slice(b": invalid empty list\n");
        emit_stderr(sys, &msg);
        return Err(2);
    }
    let items: Vec<&[u8]> = raw
        .split(|&b| b == b',' || b == b' ')
        .filter(|t| !t.is_empty())
        .collect();
    if items.is_empty() {
        let mut msg = prog.to_vec();
        msg.extend_from_slice(b": invalid empty list\n");
        emit_stderr(sys, &msg);
        return Err(2);
    }
    Ok(items)
}

fn is_shell_token_safe(token: &[u8]) -> bool {
    if token.is_empty() {
        return false;
    }
    token.iter().all(|&b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'_' | b'@' | b'%' | b'+' | b':' | b',' | b'.' | b'/' | b'-')
    })
}

fn append_shell_quoted_token(out: &mut Vec<u8>, token: &[u8]) {
    if is_shell_token_safe(token) {
        out.extend_from_slice(token);
        return;
    }
    out.push(b'\'');
    for &b in token {
        if b == b'\'' {
            out.extend_from_slice(b"'\\''");
        } else {
            out.push(b);
        }
    }
    out.push(b'\'');
}

fn read_proc_cmdline_quoted(sys: &dyn Sys, pid: u32, fallback_comm: &[u8]) -> Vec<u8> {
    let path = format!("/proc/{pid}/cmdline");
    let Ok(raw) = sys.read_file(path.as_bytes()) else {
        let mut out = Vec::new();
        append_shell_quoted_token(&mut out, fallback_comm);
        return out;
    };
    let mut end = raw.len();
    while end > 0 && raw[end - 1] == 0 {
        end -= 1;
    }
    if end == 0 {
        let mut out = Vec::new();
        append_shell_quoted_token(&mut out, fallback_comm);
        return out;
    }
    let mut out = Vec::new();
    for (idx, tok) in raw[..end].split(|&b| b == 0).enumerate() {
        if idx > 0 {
            out.push(b' ');
        }
        append_shell_quoted_token(&mut out, tok);
    }
    out
}

fn run_pgrep_family(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut full = false;
    let mut exact = false;
    let mut ignore_case = false;
    let mut count_only = false;
    let mut list_name = false;
    let mut list_full = false;
    let mut inverse = false;
    let mut quiet = false;
    let mut echo = false;
    let mut newest = false;
    let mut oldest = false;
    let mut lightweight = false;
    let mut ignore_ancestors = false;
    let mut shell_quote = false;
    let mut sig: i32 = 15;
    let mut sig_arg_idx: Option<usize> = None;
    let mut queue_val: Option<i32> = None;
    let mut delim = b"\n".to_vec();
    let mut has_pid_opt = false;
    let mut pids_filter: Vec<u32> = Vec::new();
    let mut ppids_filter: Vec<u32> = Vec::new();
    let mut pgids_filter: Vec<u32> = Vec::new();
    let mut sids_filter: Vec<u32> = Vec::new();
    let mut euids_filter: Vec<u32> = Vec::new();
    let mut uids_filter: Vec<u32> = Vec::new();
    let mut gids_filter: Vec<u32> = Vec::new();
    let mut ttys_filter: Vec<Vec<u8>> = Vec::new();
    let mut runstates_filter: Vec<u8> = Vec::new();
    let mut env_filter: Vec<Vec<u8>> = Vec::new();
    let mut pidfile: Option<Vec<u8>> = None;
    let mut operands = Vec::new();
    let passwd = sys.read_file(b"/etc/passwd").unwrap_or_default();

    if prog == b"pkill" {
        for (idx, &a) in args.iter().enumerate() {
            if a == b"--" {
                break;
            }
            if a.starts_with(b"-") && a.len() > 1 && !a.starts_with(b"--") {
                if let Some(n) = operand2sig(&a[1..]) {
                    sig = n;
                    sig_arg_idx = Some(idx);
                    break;
                }
            }
        }
    }

    let apply_opt_with_val = |ch: u8,
                              val: &[u8],
                              sys: &mut dyn Sys,
                              delim: &mut Vec<u8>,
                              queue_val: &mut Option<i32>,
                              has_pid_opt: &mut bool,
                              pids_filter: &mut Vec<u32>,
                              ppids_filter: &mut Vec<u32>,
                              pgids_filter: &mut Vec<u32>,
                              sids_filter: &mut Vec<u32>,
                              euids_filter: &mut Vec<u32>,
                              uids_filter: &mut Vec<u32>,
                              gids_filter: &mut Vec<u32>,
                              ttys_filter: &mut Vec<Vec<u8>>,
                              runstates_filter: &mut Vec<u8>,
                              pidfile: &mut Option<Vec<u8>>|
     -> Result<(), i32> {
        match ch {
            b'd' => *delim = val.to_vec(),
            b'q' => *queue_val = parse_i32_ascii(val),
            b'p' => {
                *has_pid_opt = true;
                for tok in split_pgrep_list(sys, prog, val)? {
                    let Some(v) = parse_u32_ascii(tok) else {
                        let mut msg = prog.to_vec();
                        msg.extend_from_slice(b": invalid process id\n");
                        emit_stderr(sys, &msg);
                        return Err(2);
                    };
                    pids_filter.push(v);
                }
            }
            b'P' => {
                for tok in split_pgrep_list(sys, prog, val)? {
                    let Some(v) = parse_u32_ascii(tok) else {
                        let mut msg = prog.to_vec();
                        msg.extend_from_slice(b": invalid process id\n");
                        emit_stderr(sys, &msg);
                        return Err(2);
                    };
                    ppids_filter.push(v);
                }
            }
            b'g' => {
                for tok in split_pgrep_list(sys, prog, val)? {
                    let Some(v) = parse_u32_ascii(tok) else {
                        let mut msg = prog.to_vec();
                        msg.extend_from_slice(b": invalid process group\n");
                        emit_stderr(sys, &msg);
                        return Err(2);
                    };
                    pgids_filter.push(v);
                }
            }
            b's' => {
                for tok in split_pgrep_list(sys, prog, val)? {
                    let Some(v) = parse_u32_ascii(tok) else {
                        let mut msg = prog.to_vec();
                        msg.extend_from_slice(b": invalid session id\n");
                        emit_stderr(sys, &msg);
                        return Err(2);
                    };
                    sids_filter.push(v);
                }
            }
            b'u' => {
                for tok in split_pgrep_list(sys, prog, val)? {
                    let Some(u) = resolve_user_spec(&passwd, tok) else {
                        let mut msg = prog.to_vec();
                        msg.extend_from_slice(b": invalid user name: ");
                        msg.extend_from_slice(tok);
                        msg.push(b'\n');
                        emit_stderr(sys, &msg);
                        return Err(2);
                    };
                    euids_filter.push(u);
                }
            }
            b'U' => {
                for tok in split_pgrep_list(sys, prog, val)? {
                    let Some(u) = resolve_user_spec(&passwd, tok) else {
                        let mut msg = prog.to_vec();
                        msg.extend_from_slice(b": invalid user name: ");
                        msg.extend_from_slice(tok);
                        msg.push(b'\n');
                        emit_stderr(sys, &msg);
                        return Err(2);
                    };
                    uids_filter.push(u);
                }
            }
            b'G' => {
                for tok in split_pgrep_list(sys, prog, val)? {
                    let Some(v) = parse_u32_ascii(tok) else {
                        let mut msg = prog.to_vec();
                        msg.extend_from_slice(b": invalid group name\n");
                        emit_stderr(sys, &msg);
                        return Err(2);
                    };
                    gids_filter.push(v);
                }
            }
            b't' => {
                for tok in split_pgrep_list(sys, prog, val)? {
                    ttys_filter.push(tok.to_vec());
                }
            }
            b'r' => {
                for &b in val {
                    if b != b',' && b != b' ' {
                        runstates_filter.push(b);
                    }
                }
            }
            b'F' => *pidfile = Some(val.to_vec()),
            b'O' => {}
            _ => {}
        }
        Ok(())
    };

    let mut i = 0usize;
    while i < args.len() {
        if sig_arg_idx == Some(i) {
            i += 1;
            continue;
        }
        let a = args[i];
        if a == b"--" {
            operands.extend_from_slice(&args[i + 1..]);
            break;
        }
        if a.starts_with(b"--") {
            let (opt_name, eq_val) = if let Some(eq) = a.iter().position(|&b| b == b'=') {
                (&a[..eq], Some(&a[eq + 1..]))
            } else {
                (a, None)
            };
            let take_val = |i: &mut usize, sys: &mut dyn Sys| -> Result<&[u8], i32> {
                if let Some(v) = eq_val {
                    Ok(v)
                } else if *i + 1 < args.len() {
                    *i += 1;
                    Ok(args[*i])
                } else {
                    let mut msg = prog.to_vec();
                    msg.extend_from_slice(b": option '");
                    msg.extend_from_slice(opt_name);
                    msg.extend_from_slice(b"' requires an argument\n");
                    emit_stderr(sys, &msg);
                    Err(2)
                }
            };
            match opt_name {
                b"--full" => full = true,
                b"--exact" => exact = true,
                b"--ignore-case" => ignore_case = true,
                b"--count" => count_only = true,
                b"--list-name" => list_name = true,
                b"--list-full" => list_full = true,
                b"--inverse" => inverse = true,
                b"--quiet" => quiet = true,
                b"--echo" => echo = true,
                b"--newest" => newest = true,
                b"--oldest" => oldest = true,
                b"--lightweight" => lightweight = true,
                b"--ignore-ancestors" => ignore_ancestors = true,
                b"--shell-quote" => shell_quote = true,
                b"--logpidfile" | b"--require-handler" | b"--mrelease" => {}
                b"--signal" => {
                    let v = match take_val(&mut i, sys) {
                        Ok(v) => v,
                        Err(rc) => return rc,
                    };
                    if let Some(n) = operand2sig(v) {
                        sig = n;
                    } else {
                        let mut msg = b"Unknown signal \"".to_vec();
                        msg.extend_from_slice(v);
                        msg.extend_from_slice(b"\".\n");
                        emit_stderr(sys, &msg);
                        return 2;
                    }
                }
                b"--env" => {
                    let v = match take_val(&mut i, sys) {
                        Ok(v) => v,
                        Err(rc) => return rc,
                    };
                    let items = match split_pgrep_list(sys, prog, v) {
                        Ok(it) => it,
                        Err(rc) => return rc,
                    };
                    for tok in items {
                        env_filter.push(tok.to_vec());
                    }
                }
                b"--delimiter" | b"--queue" | b"--pid" | b"--parent" | b"--pgroup"
                | b"--session" | b"--euid" | b"--uid" | b"--group" | b"--terminal"
                | b"--runstates" | b"--pidfile" | b"--older" => {
                    let short = match opt_name {
                        b"--delimiter" => b'd',
                        b"--queue" => b'q',
                        b"--pid" => b'p',
                        b"--parent" => b'P',
                        b"--pgroup" => b'g',
                        b"--session" => b's',
                        b"--euid" => b'u',
                        b"--uid" => b'U',
                        b"--group" => b'G',
                        b"--terminal" => b't',
                        b"--runstates" => b'r',
                        b"--pidfile" => b'F',
                        _ => b'O',
                    };
                    let v = match take_val(&mut i, sys) {
                        Ok(v) => v,
                        Err(rc) => return rc,
                    };
                    if let Err(rc) = apply_opt_with_val(
                        short,
                        v,
                        sys,
                        &mut delim,
                        &mut queue_val,
                        &mut has_pid_opt,
                        &mut pids_filter,
                        &mut ppids_filter,
                        &mut pgids_filter,
                        &mut sids_filter,
                        &mut euids_filter,
                        &mut uids_filter,
                        &mut gids_filter,
                        &mut ttys_filter,
                        &mut runstates_filter,
                        &mut pidfile,
                    ) {
                        return rc;
                    }
                }
                b"--cgroup" | b"--ns" | b"--nslist" => {
                    if take_val(&mut i, sys).is_err() {
                        return 2;
                    }
                }
                _ => {
                    let mut msg = prog.to_vec();
                    msg.extend_from_slice(b": unrecognized option '");
                    msg.extend_from_slice(a);
                    msg.extend_from_slice(b"'\n");
                    emit_stderr(sys, &msg);
                    return 2;
                }
            }
        } else if a.starts_with(b"-") && a.len() > 1 {
            let mut j = 1usize;
            while j < a.len() {
                let ch = a[j];
                match ch {
                    b'f' => full = true,
                    b'x' => exact = true,
                    b'i' => ignore_case = true,
                    b'c' => count_only = true,
                    b'l' if prog != b"pkill" => list_name = true,
                    b'a' if prog != b"pkill" => list_full = true,
                    b'v' if prog != b"pkill" => inverse = true,
                    b'w' if prog != b"pkill" => lightweight = true,
                    b'e' => echo = true,
                    b'n' => newest = true,
                    b'o' => oldest = true,
                    b'A' => ignore_ancestors = true,
                    b'Q' => shell_quote = true,
                    b'L' => {}
                    b'H' | b'm' => {}
                    b'd' | b'q' | b'p' | b'P' | b'g' | b's' | b'u' | b'U' | b'G' | b't' | b'r'
                    | b'F' | b'O' => {
                        if ch == b'd' && prog == b"pkill" {
                            let mut msg = prog.to_vec();
                            msg.extend_from_slice(b": invalid option -- 'd'\n");
                            emit_stderr(sys, &msg);
                            return 2;
                        }
                        let val = if j + 1 < a.len() {
                            &a[j + 1..]
                        } else if i + 1 < args.len() {
                            i += 1;
                            args[i]
                        } else {
                            let mut msg = prog.to_vec();
                            msg.extend_from_slice(b": option requires an argument -- '");
                            msg.push(ch);
                            msg.extend_from_slice(b"'\n");
                            emit_stderr(sys, &msg);
                            return 2;
                        };
                        if let Err(rc) = apply_opt_with_val(
                            ch,
                            val,
                            sys,
                            &mut delim,
                            &mut queue_val,
                            &mut has_pid_opt,
                            &mut pids_filter,
                            &mut ppids_filter,
                            &mut pgids_filter,
                            &mut sids_filter,
                            &mut euids_filter,
                            &mut uids_filter,
                            &mut gids_filter,
                            &mut ttys_filter,
                            &mut runstates_filter,
                            &mut pidfile,
                        ) {
                            return rc;
                        }
                        break;
                    }
                    _ => {
                        let mut msg = prog.to_vec();
                        msg.extend_from_slice(b": invalid option -- '");
                        msg.push(ch);
                        msg.extend_from_slice(b"'\n");
                        emit_stderr(sys, &msg);
                        return 2;
                    }
                }
                j += 1;
            }
        } else {
            operands.push(a);
        }
        i += 1;
    }

    if let Some(pf) = pidfile {
        if has_pid_opt {
            let mut msg = prog.to_vec();
            msg.extend_from_slice(b": Cannot use pidfile and pid option together\n");
            emit_stderr(sys, &msg);
            return 1;
        }
        if let Ok(data) = sys.read_file(&pf) {
            for tok in data.split(|&b| b.is_ascii_whitespace()) {
                if let Some(p) = parse_u32_ascii(tok) {
                    pids_filter.push(p);
                }
            }
        } else {
            return 1;
        }
    }

    let has_filters = !pids_filter.is_empty()
        || !ppids_filter.is_empty()
        || !pgids_filter.is_empty()
        || !sids_filter.is_empty()
        || !euids_filter.is_empty()
        || !uids_filter.is_empty()
        || !gids_filter.is_empty()
        || !ttys_filter.is_empty()
        || !runstates_filter.is_empty()
        || !env_filter.is_empty();

    if operands.is_empty() && !has_filters {
        let mut msg = Vec::new();
        msg.extend_from_slice(prog);
        msg.extend_from_slice(b": no matching criteria specified\nTry `");
        msg.extend_from_slice(prog);
        msg.extend_from_slice(b" --help' for more information.\n");
        emit_stderr(sys, &msg);
        return 2;
    }

    let compiled = if let Some(&pat) = operands.first() {
        let pat_lower: Vec<u8> = if ignore_case {
            pat.iter().map(|b| b.to_ascii_lowercase()).collect()
        } else {
            pat.to_vec()
        };
        if !full && !exact && pat.len() > 15 {
            let mut msg = Vec::new();
            msg.extend_from_slice(prog);
            msg.extend_from_slice(
                b": pattern that searches for process name longer than 15 characters will result in zero matches\nTry `",
            );
            msg.extend_from_slice(prog);
            msg.extend_from_slice(b" -f' option to match against the complete command line.\n");
            emit_stderr(sys, &msg);
        }
        match compile_regex(&pat_lower, RegexSyntax::PosixExtended) {
            Ok(r) => Some(r),
            Err(_) => {
                let mut msg = Vec::new();
                msg.extend_from_slice(prog);
                msg.extend_from_slice(b": regex error: Invalid regular expression\n");
                emit_stderr(sys, &msg);
                return 2;
            }
        }
    } else {
        None
    };

    let self_pid = sys.getpid() as u32;
    let mut ancestors = Vec::new();
    if ignore_ancestors {
        let mut cur = self_pid;
        for _ in 0..64 {
            ancestors.push(cur);
            let Some(st) = read_proc_stat(sys, cur) else {
                break;
            };
            if st.ppid == 0 || st.ppid == cur {
                break;
            }
            cur = st.ppid;
        }
    }

    let mut matched: Vec<(ProcStatInfo, Vec<u8>)> = Vec::new();
    for pid in read_proc_pids(sys) {
        if pid == self_pid || ancestors.contains(&pid) {
            continue;
        }
        let tids = if lightweight {
            read_proc_threads(sys, pid)
        } else {
            alloc::vec![pid]
        };
        for tid in tids {
            let Some(st) = (if tid == pid {
                read_proc_stat(sys, pid)
            } else {
                read_proc_task_stat(sys, pid, tid)
            }) else {
                continue;
            };
            if !pids_filter.is_empty() && !pids_filter.contains(&st.pid) {
                continue;
            }
            if !ppids_filter.is_empty() && !ppids_filter.contains(&st.ppid) {
                continue;
            }
            if !pgids_filter.is_empty() && !pgids_filter.contains(&st.pgrp) {
                continue;
            }
            if !sids_filter.is_empty() && !sids_filter.contains(&st.session) {
                continue;
            }
            if !runstates_filter.is_empty() && !runstates_filter.contains(&st.state) {
                continue;
            }
            if !ttys_filter.is_empty() && !ttys_filter.iter().any(|t| tty_name_matches_nr(t, st.tty_nr, sys)) {
                continue;
            }
            if !euids_filter.is_empty() || !uids_filter.is_empty() || !gids_filter.is_empty() {
                let Some(ust) = read_proc_status(sys, pid) else {
                    continue;
                };
                if !euids_filter.is_empty() && !euids_filter.contains(&ust.euid) {
                    continue;
                }
                if !uids_filter.is_empty() && !uids_filter.contains(&ust.ruid) {
                    continue;
                }
                if !gids_filter.is_empty() && !gids_filter.contains(&ust.rgid) {
                    continue;
                }
            }
            if !env_filter.is_empty() {
                let env_path = format!("/proc/{pid}/environ");
                let Ok(raw_env) = sys.read_file(env_path.as_bytes()) else {
                    continue;
                };
                let env_match = env_filter.iter().any(|pat| {
                    let has_eq = pat.contains(&b'=');
                    raw_env.split(|&b| b == 0).filter(|e| !e.is_empty()).any(|entry| {
                        if has_eq {
                            entry == pat.as_slice()
                        } else {
                            entry.starts_with(pat) && entry.get(pat.len()) == Some(&b'=')
                        }
                    })
                });
                if !env_match {
                    continue;
                }
            }
            let hay = if full {
                let cmd = read_proc_cmdline(sys, pid);
                if cmd.is_empty() { st.comm.clone() } else { cmd }
            } else {
                st.comm.clone()
            };
            let is_match = if let Some(ref regex) = compiled {
                let test_hay: Vec<u8> = if ignore_case {
                    hay.iter().map(|b| b.to_ascii_lowercase()).collect()
                } else {
                    hay.clone()
                };
                if exact {
                    regex
                        .find_next_captures(&test_hay, 0, false)
                        .is_some_and(|(s, e, _)| s == 0 && e == test_hay.len())
                } else {
                    regex.has_match(&test_hay)
                }
            } else {
                true
            };
            let keep = if inverse { !is_match } else { is_match };
            if keep {
                matched.push((st, hay));
            }
        }
    }

    if newest && matched.len() > 1 {
        let mut best_idx = 0usize;
        for idx in 1..matched.len() {
            if (matched[idx].0.starttime, matched[idx].0.pid) > (matched[best_idx].0.starttime, matched[best_idx].0.pid) {
                best_idx = idx;
            }
        }
        matched = alloc::vec![matched.swap_remove(best_idx)];
    } else if oldest && matched.len() > 1 {
        let mut best_idx = 0usize;
        for idx in 1..matched.len() {
            if (matched[idx].0.starttime, matched[idx].0.pid) < (matched[best_idx].0.starttime, matched[best_idx].0.pid) {
                best_idx = idx;
            }
        }
        matched = alloc::vec![matched.swap_remove(best_idx)];
    }

    if count_only && prog == b"pgrep" {
        let out = format!("{}\n", matched.len()).into_bytes();
        return match write_stdout_checked(sys, prog, &out, 2) {
            Ok(()) => if matched.is_empty() { 1 } else { 0 },
            Err(c) => c,
        };
    }

    if prog == b"pkill" {
        let mut any = false;
        let mut out = Vec::new();
        for (st, _) in &matched {
            let res = if let Some(qv) = queue_val {
                sys.kill_sigqueue(st.pid as i32, sig, qv)
            } else {
                sys.kill_signal(st.pid as i32, sig)
            };
            if res.is_ok() {
                any = true;
                if echo {
                    out.extend_from_slice(&st.comm);
                    out.extend_from_slice(format!(" killed (pid {})\n", st.pid).as_bytes());
                }
            }
        }
        if !out.is_empty() {
            let _ = write_stdout_checked(sys, prog, &out, 2);
        }
        return if any { 0 } else { 1 };
    }
    if prog == b"pidwait" {
        return if matched.is_empty() { 1 } else { 0 };
    }

    if matched.is_empty() {
        return 1;
    }
    if quiet {
        return 0;
    }
    let mut out = Vec::new();
    for (idx, (st, hay)) in matched.iter().enumerate() {
        if idx > 0 {
            out.extend_from_slice(&delim);
        }
        out.extend_from_slice(format!("{}", st.pid).as_bytes());
        if list_full {
            out.push(b' ');
            if shell_quote {
                out.extend_from_slice(&read_proc_cmdline_quoted(sys, st.pid, &st.comm));
            } else {
                out.extend_from_slice(hay);
            }
        } else if list_name || shell_quote {
            out.push(b' ');
            if shell_quote {
                append_shell_quoted_token(&mut out, &st.comm);
            } else {
                out.extend_from_slice(&st.comm);
            }
        }
    }
    out.push(b'\n');
    match write_stdout_checked(sys, prog, &out, 2) {
        Ok(()) => 0,
        Err(c) => c,
    }
}

// ============================================================================
// pidof
// ============================================================================

fn run_pidof(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut single_shot = false;
    let mut quiet = false;
    let mut sep = b" ".to_vec();
    let mut omit_pids: Vec<u32> = Vec::new();
    let mut targets = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if a == b"--" {
            targets.extend_from_slice(&args[i + 1..]);
            break;
        }
        if a == b"-s" || a == b"--single-shot" {
            single_shot = true;
        } else if a == b"-q" || a == b"--quiet" {
            quiet = true;
        } else if a == b"-S" || a == b"--separator" {
            i += 1;
            if i < args.len() {
                sep = args[i].to_vec();
            }
        } else if a == b"-o" || a == b"--omit-pid" {
            i += 1;
            if i < args.len() {
                parse_u32_list(args[i], &mut omit_pids);
            }
        } else if !a.starts_with(b"-") {
            targets.push(a);
        }
        i += 1;
    }
    if targets.is_empty() {
        return 1;
    }

    let self_pid = sys.getpid() as u32;
    let mut found_pids = Vec::new();
    for pid in read_proc_pids(sys).into_iter().rev() {
        if pid == self_pid || omit_pids.contains(&pid) {
            continue;
        }
        let Some(st) = read_proc_stat(sys, pid) else {
            continue;
        };
        let argv0 = read_proc_cmdline_argv0(sys, pid);
        let argv0_base = argv0.rsplit(|&b| b == b'/').next().unwrap_or(&argv0);
        if targets.iter().any(|&t| {
            let tb = t.rsplit(|&b| b == b'/').next().unwrap_or(t);
            st.comm == tb || argv0_base == tb || argv0 == t
        }) {
            found_pids.push(pid);
            if single_shot {
                break;
            }
        }
    }
    if found_pids.is_empty() {
        return 1;
    }
    if !quiet {
        let mut out = Vec::new();
        for (idx, pid) in found_pids.iter().enumerate() {
            if idx > 0 {
                out.extend_from_slice(&sep);
            }
            out.extend_from_slice(format!("{pid}").as_bytes());
        }
        out.push(b'\n');
        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }
    }
    0
}

// ============================================================================
// pmap
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
enum PmapMode {
    Default,
    Extended,
    Device,
    Extra,
    All,
}

struct SmapEntry {
    start: u64,
    end: u64,
    perms: Vec<u8>,
    offset: Vec<u8>,
    device: Vec<u8>,
    inode: Vec<u8>,
    mapping: Vec<u8>,
    fields: Vec<(Vec<u8>, Vec<u8>)>,
}

fn parse_smaps(raw: &[u8]) -> Vec<SmapEntry> {
    let mut entries: Vec<SmapEntry> = Vec::new();
    for line in raw.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&[u8]> = line.split(|&b| b == b' ' || b == b'\t').filter(|s| !s.is_empty()).collect();
        if parts.is_empty() {
            continue;
        }
        if let Some(dash) = parts[0].iter().position(|&b| b == b'-') {
            if let (Some(start), Some(end)) = (parse_hex_u64(&parts[0][..dash]), parse_hex_u64(&parts[0][dash + 1..])) {
                let perms = parts.get(1).copied().unwrap_or(b"----").to_vec();
                let offset = parts.get(2).copied().unwrap_or(b"00000000").to_vec();
                let device = parts.get(3).copied().unwrap_or(b"00:00").to_vec();
                let inode = parts.get(4).copied().unwrap_or(b"0").to_vec();
                let mapping = if parts.len() >= 6 {
                    // Rejoin original mapping from line after 5th field to preserve spaces
                    let mut field_idx = 0usize;
                    let mut in_ws = true;
                    let mut pos = line.len();
                    for (idx, &b) in line.iter().enumerate() {
                        let ws = b == b' ' || b == b'\t';
                        if !ws && in_ws {
                            if field_idx == 5 {
                                pos = idx;
                                break;
                            }
                            field_idx += 1;
                        }
                        in_ws = ws;
                    }
                    line[pos..].to_vec()
                } else {
                    Vec::new()
                };
                entries.push(SmapEntry {
                    start,
                    end,
                    perms,
                    offset,
                    device,
                    inode,
                    mapping,
                    fields: Vec::new(),
                });
                continue;
            }
        }
        if let Some(cur) = entries.last_mut() {
            if let Some(colon) = line.iter().position(|&b| b == b':') {
                let key = trim_ascii(&line[..colon]).to_vec();
                let val_raw = trim_ascii(&line[colon + 1..]);
                let val = val_raw.strip_suffix(b" kB").unwrap_or(val_raw).to_vec();
                cur.fields.push((key, trim_ascii(&val).to_vec()));
            }
        }
    }
    entries
}

fn smap_field_u64(e: &SmapEntry, key: &[u8]) -> Option<u64> {
    e.fields
        .iter()
        .find(|(k, _)| k.as_slice() == key)
        .and_then(|(_, v)| parse_u64_ascii(v))
}

fn format_mode5(perms: &[u8]) -> [u8; 5] {
    let mut mode5 = [b'-'; 5];
    for k in 0..4.min(perms.len()) {
        mode5[k] = if k == 3 && perms[k] == b'p' { b'-' } else { perms[k] };
    }
    mode5
}

fn pmap_mapping_display(e: &SmapEntry, show_path: bool, _use_kernel: bool) -> Vec<u8> {
    let dev_major = e
        .device
        .split(|&b| b == b':')
        .next()
        .and_then(parse_hex_u64)
        .unwrap_or(1);
    if dev_major == 0
        && e.perms.get(3) == Some(&b's')
        && e.mapping.windows(5).any(|w| w == b"/SYSV")
    {
        if let Some(ino) = parse_u64_ascii(&e.inode) {
            return format!("  [ shmid=0x{ino:x} ]").into_bytes();
        }
    }
    if e.mapping.is_empty() {
        return b"  [ anon ]".to_vec();
    }
    if show_path || e.mapping.starts_with(b"[") {
        e.mapping.clone()
    } else {
        e.mapping.rsplit(|&b| b == b'/').next().unwrap_or(&e.mapping).to_vec()
    }
}

fn parse_pmap_range(spec: &[u8]) -> (Option<u64>, Option<u64>) {
    if let Some(comma) = spec.iter().position(|&b| b == b',') {
        (parse_hex_u64(&spec[..comma]), parse_hex_u64(&spec[comma + 1..]))
    } else {
        let addr = parse_hex_u64(spec);
        (addr, addr)
    }
}

fn format_pmap_device(dev: &[u8]) -> Vec<u8> {
    let mut parts = dev.splitn(2, |&b| b == b':');
    let maj = parts.next().and_then(parse_hex_u64).unwrap_or(0);
    let min = parts.next().and_then(parse_hex_u64).unwrap_or(0);
    format!("{maj:03x}:{min:05x}").into_bytes()
}

fn run_pmap(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut mode = PmapMode::Default;
    let mut quiet = false;
    let mut show_path = false;
    let mut use_kernel = false;
    let mut range_low: Option<u64> = None;
    let mut range_high: Option<u64> = None;
    let mut pids = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if a == b"--" {
            for &op in &args[i + 1..] {
                let p_part = op.strip_prefix(b"/proc/").unwrap_or(op);
                if let Some(p) = parse_u32_ascii(p_part).filter(|&p| p >= 1) {
                    pids.push(p);
                } else {
                    emit_stderr(sys, b"pmap: invalid process id\n");
                    return 1;
                }
            }
            break;
        }
        if a == b"-x" || a == b"--extended" {
            mode = PmapMode::Extended;
        } else if a == b"-X" {
            mode = PmapMode::Extra;
        } else if a == b"-XX" {
            mode = PmapMode::All;
        } else if a == b"-d" || a == b"--device" {
            mode = PmapMode::Device;
        } else if a == b"-q" || a == b"--quiet" {
            quiet = true;
        } else if a == b"-p" || a == b"--show-path" {
            show_path = true;
        } else if a == b"-k" || a == b"--use-kernel-name" {
            use_kernel = true;
        } else if a == b"-c" || a == b"--read-rc" || a == b"-n" || a == b"--create-rc" {
            // Accepted for compatibility
        } else if (a == b"-C" || a == b"--read-rc-from" || a == b"-N" || a == b"--create-rc-to") && i + 1 < args.len() {
            i += 1;
        } else if a == b"-A" || a == b"--range" {
            i += 1;
            if i >= args.len() {
                emit_stderr(sys, b"pmap: option requires an argument -- 'A'\n");
                return 1;
            }
            (range_low, range_high) = parse_pmap_range(args[i]);
        } else if let Some(rest) = a.strip_prefix(b"--range=").or_else(|| a.strip_prefix(b"-A")) {
            (range_low, range_high) = parse_pmap_range(rest);
        } else if a.starts_with(b"-") && a.len() > 1 && !a.starts_with(b"--") {
            for &ch in &a[1..] {
                match ch {
                    b'x' => mode = PmapMode::Extended,
                    b'X' => {
                        mode = if mode == PmapMode::Extra { PmapMode::All } else { PmapMode::Extra };
                    }
                    b'd' => mode = PmapMode::Device,
                    b'q' => quiet = true,
                    b'p' => show_path = true,
                    b'k' => use_kernel = true,
                    b'c' | b'n' | b'r' => {}
                    _ => {}
                }
            }
        } else if !a.starts_with(b"-") {
            let p_part = a.strip_prefix(b"/proc/").unwrap_or(a);
            if let Some(p) = parse_u32_ascii(p_part).filter(|&p| p >= 1) {
                pids.push(p);
            } else {
                emit_stderr(sys, b"pmap: invalid process id\n");
                return 1;
            }
        }
        i += 1;
    }
    if pids.is_empty() {
        return emit_usage_error(sys, prog);
    }

    let mut found_any = false;
    let mut all_found = true;
    let mut out = Vec::new();
    for pid in pids {
        let smaps_path = format!("/proc/{pid}/smaps");
        let maps_path = format!("/proc/{pid}/maps");
        let entries = if mode != PmapMode::Default && mode != PmapMode::Device {
            if let Ok(raw) = sys.read_file(smaps_path.as_bytes()) {
                parse_smaps(&raw)
            } else if let Ok(raw) = sys.read_file(maps_path.as_bytes()) {
                parse_smaps(&raw)
            } else {
                all_found = false;
                continue;
            }
        } else if let Ok(raw) = sys.read_file(maps_path.as_bytes()) {
            parse_smaps(&raw)
        } else if let Ok(raw) = sys.read_file(smaps_path.as_bytes()) {
            parse_smaps(&raw)
        } else {
            all_found = false;
            continue;
        };

        found_any = true;
        let filtered: Vec<&SmapEntry> = entries
            .iter()
            .filter(|e| {
                let low_ok = range_low.is_none_or(|lo| e.end > lo);
                let high_ok = range_high.is_none_or(|hi| e.start <= hi);
                low_ok && high_ok
            })
            .collect();

        let cmd = read_proc_cmdline(sys, pid);
        out.extend_from_slice(format!("{pid}:   ").as_bytes());
        out.extend_from_slice(&cmd);
        out.push(b'\n');

        match mode {
            PmapMode::Default => {
                let mut total_k = 0u64;
                for e in &filtered {
                    let kb = (e.end.saturating_sub(e.start)) / 1024;
                    total_k += kb;
                    let mode5 = format_mode5(&e.perms);
                    let map = pmap_mapping_display(e, show_path, use_kernel);
                    out.extend_from_slice(format!("{:016x} {kb:>6}K ", e.start).as_bytes());
                    out.extend_from_slice(&mode5);
                    out.push(b' ');
                    out.extend_from_slice(&map);
                    out.push(b'\n');
                }
                if !quiet {
                    out.extend_from_slice(format!(" total {total_k:>16}K\n").as_bytes());
                }
            }
            PmapMode::Extended => {
                if !quiet {
                    out.extend_from_slice(b"Address           Kbytes     RSS   Dirty Mode  Mapping\n");
                }
                let mut tot_kb = 0u64;
                let mut tot_rss = 0u64;
                let mut tot_dirty = 0u64;
                for e in &filtered {
                    let kb = smap_field_u64(e, b"Size").unwrap_or_else(|| (e.end.saturating_sub(e.start)) / 1024);
                    let rss = smap_field_u64(e, b"Rss").unwrap_or(0);
                    let dirty = smap_field_u64(e, b"Shared_Dirty").unwrap_or(0)
                        + smap_field_u64(e, b"Private_Dirty").unwrap_or(0);
                    tot_kb += kb;
                    tot_rss += rss;
                    tot_dirty += dirty;
                    let mode5 = format_mode5(&e.perms);
                    let map = pmap_mapping_display(e, show_path, use_kernel);
                    out.extend_from_slice(format!("{:016x} {kb:>7} {rss:>7} {dirty:>7} ", e.start).as_bytes());
                    out.extend_from_slice(&mode5);
                    out.push(b' ');
                    out.extend_from_slice(&map);
                    out.push(b'\n');
                }
                if !quiet {
                    out.extend_from_slice(b"---------------- ------- ------- ------- \n");
                    out.extend_from_slice(format!("total kB         {tot_kb:>7} {tot_rss:>7} {tot_dirty:>7}\n").as_bytes());
                }
            }
            PmapMode::Device => {
                if !quiet {
                    out.extend_from_slice(b"Address           Kbytes Mode  Offset           Device    Mapping\n");
                }
                let mut tot_kb = 0u64;
                let mut priv_kb = 0u64;
                let mut shared_kb = 0u64;
                for e in &filtered {
                    let kb = (e.end.saturating_sub(e.start)) / 1024;
                    tot_kb += kb;
                    if e.perms.get(3) == Some(&b's') {
                        shared_kb += kb;
                    } else if e.perms.get(1) == Some(&b'w') {
                        priv_kb += kb;
                    }
                    let mode5 = format_mode5(&e.perms);
                    let map = pmap_mapping_display(e, show_path, use_kernel);
                    let off_val = parse_hex_u64(&e.offset).unwrap_or(0);
                    let dev_fmt = format_pmap_device(&e.device);
                    let dev_s = core::str::from_utf8(&dev_fmt).unwrap_or("000:00000");
                    out.extend_from_slice(format!("{:016x} {kb:>7} ", e.start).as_bytes());
                    out.extend_from_slice(&mode5);
                    out.extend_from_slice(format!(" {off_val:016x} {dev_s:<9} ").as_bytes());
                    out.extend_from_slice(&map);
                    out.push(b'\n');
                }
                if !quiet {
                    out.extend_from_slice(
                        format!("mapped: {tot_kb}K    writeable/private: {priv_kb}K    shared: {shared_kb}K\n").as_bytes(),
                    );
                }
            }
            PmapMode::Extra | PmapMode::All => {
                let mut field_names: Vec<Vec<u8>> = Vec::new();
                for e in &filtered {
                    for (k, _) in &e.fields {
                        if mode == PmapMode::Extra && k.as_slice() == b"VmFlags" {
                            continue;
                        }
                        if !field_names.contains(k) {
                            field_names.push(k.clone());
                        }
                    }
                }
                if field_names.is_empty() {
                    field_names.push(b"Size".to_vec());
                    field_names.push(b"Rss".to_vec());
                }
                let mut widths: Vec<usize> = field_names.iter().map(|k| k.len().max(7)).collect();
                for e in &filtered {
                    for (idx, k) in field_names.iter().enumerate() {
                        if let Some((_, v)) = e.fields.iter().find(|(fk, _)| fk == k) {
                            widths[idx] = widths[idx].max(v.len());
                        }
                    }
                }
                if !quiet {
                    out.extend_from_slice(b"         Address Perm   Offset Device   Inode");
                    for (idx, k) in field_names.iter().enumerate() {
                        out.push(b' ');
                        append_padded_bytes(&mut out, k, widths[idx], true);
                    }
                    out.extend_from_slice(b" Mapping\n");
                }
                let mut totals = alloc::vec![0u64; field_names.len()];
                let mut numeric_col = alloc::vec![true; field_names.len()];
                for e in &filtered {
                    let off_s = core::str::from_utf8(&e.offset).unwrap_or("0");
                    let dev_s = core::str::from_utf8(&e.device).unwrap_or("00:00");
                    let ino_s = core::str::from_utf8(&e.inode).unwrap_or("0");
                    let perm_s = core::str::from_utf8(&e.perms).unwrap_or("----");
                    out.extend_from_slice(
                        format!("{:016x} {perm_s:<4} {off_s:>8} {dev_s:<6} {ino_s:>7}", e.start).as_bytes(),
                    );
                    for (idx, k) in field_names.iter().enumerate() {
                        out.push(b' ');
                        let val = e
                            .fields
                            .iter()
                            .find(|(fk, _)| fk == k)
                            .map(|(_, v)| v.as_slice())
                            .unwrap_or(b"0");
                        let computed_kb;
                        let disp = if k.as_slice() == b"Size" && e.fields.iter().all(|(fk, _)| fk.as_slice() != b"Size") {
                            computed_kb = format!("{}", (e.end.saturating_sub(e.start)) / 1024).into_bytes();
                            computed_kb.as_slice()
                        } else {
                            val
                        };
                        if let Some(n) = parse_u64_ascii(disp) {
                            totals[idx] = totals[idx].saturating_add(n);
                        } else {
                            numeric_col[idx] = false;
                        }
                        append_padded_bytes(&mut out, disp, widths[idx], true);
                    }
                    out.push(b' ');
                    let map = pmap_mapping_display(e, show_path, use_kernel);
                    out.extend_from_slice(&map);
                    out.push(b'\n');
                }
                if !quiet {
                    out.extend_from_slice(b"================ ==== ======== ====== =======");
                    for &w in &widths {
                        out.push(b' ');
                        for _ in 0..w {
                            out.push(b'=');
                        }
                    }
                    out.extend_from_slice(b" =======\n");
                    out.extend_from_slice(b"                                             ");
                    for (idx, &w) in widths.iter().enumerate() {
                        out.push(b' ');
                        if numeric_col[idx] {
                            let s = format!("{}", totals[idx]).into_bytes();
                            append_padded_bytes(&mut out, &s, w, true);
                        } else {
                            append_padded_bytes(&mut out, b"", w, true);
                        }
                    }
                    out.extend_from_slice(b" KB\n");
                }
            }
        }
    }
    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }
    }
    pmap_exit_code(found_any, all_found) as i32
}

// ============================================================================
// ps
// ============================================================================

fn format_ps_time(ticks: u64) -> Vec<u8> {
    let secs = ticks / 100;
    let d = secs / 86400;
    let h = (secs % 86400) / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if d > 0 {
        format!("{d}-{h:02}:{m:02}:{s:02}").into_bytes()
    } else {
        format!("{h:02}:{m:02}:{s:02}").into_bytes()
    }
}

fn format_ps_bsdtime(ticks: u64) -> Vec<u8> {
    let secs = ticks / 100;
    format!("{:>3}:{:02}", secs / 60, secs % 60).into_bytes()
}

fn format_ps_etime(elapsed_secs: u64) -> Vec<u8> {
    let dd = elapsed_secs / 86400;
    let hh = (elapsed_secs % 86400) / 3600;
    let mm = (elapsed_secs % 3600) / 60;
    let ss = elapsed_secs % 60;
    if dd > 0 {
        format!("{dd}-{hh:02}:{mm:02}:{ss:02}").into_bytes()
    } else if hh > 0 {
        format!("{hh:02}:{mm:02}:{ss:02}").into_bytes()
    } else {
        format!("{mm:02}:{ss:02}").into_bytes()
    }
}

const PS_MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const PS_WDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];

fn format_ps_bsdstart(start_sec: i64, now_sec: i64) -> Vec<u8> {
    let (sy, sm, sd, sh, smin, _) = unix_to_ymd_hms_utc(start_sec);
    let (ny, nm, nd, _, _, _) = unix_to_ymd_hms_utc(now_sec);
    if sy != ny {
        format!("  {sy:04}").into_bytes()
    } else if sm != nm || sd != nd {
        let m_str = PS_MONTHS.get((sm.saturating_sub(1)) as usize).copied().unwrap_or("Jan");
        format!("{m_str} {sd:>2}").into_bytes()
    } else {
        format!(" {sh:02}:{smin:02}").into_bytes()
    }
}

fn format_ps_start(start_sec: i64, now_sec: i64) -> Vec<u8> {
    let (_, sm, sd, sh, smin, ssec) = unix_to_ymd_hms_utc(start_sec);
    if now_sec - start_sec < 86400 {
        format!("{sh:02}:{smin:02}:{ssec:02}").into_bytes()
    } else {
        let m_str = PS_MONTHS.get((sm.saturating_sub(1)) as usize).copied().unwrap_or("Jan");
        format!("  {m_str} {sd:02}").into_bytes()
    }
}

fn format_ps_lstart(start_sec: i64) -> Vec<u8> {
    let (sy, sm, sd, sh, smin, ssec) = unix_to_ymd_hms_utc(start_sec);
    let days = start_sec.div_euclid(86400);
    let w_str = PS_WDAYS[days.rem_euclid(7) as usize];
    let m_str = PS_MONTHS.get((sm.saturating_sub(1)) as usize).copied().unwrap_or("Jan");
    format!("{w_str} {m_str} {sd:>2} {sh:02}:{smin:02}:{ssec:02} {sy:04}").into_bytes()
}

fn format_ps_sig(hex: &[u8]) -> Vec<u8> {
    let trimmed = trim_ascii(hex);
    let leading_zeros = trimmed.iter().take_while(|&&b| b == b'0').count();
    if trimmed.len().saturating_sub(leading_zeros) > 8 {
        let mut out = Vec::with_capacity(9);
        out.push(b'<');
        out.extend_from_slice(&trimmed[trimmed.len() - 8..]);
        out
    } else if trimmed.len() < 8 {
        let mut out = alloc::vec![b'0'; 8 - trimmed.len()];
        out.extend_from_slice(trimmed);
        out
    } else {
        trimmed[trimmed.len() - 8..].to_vec()
    }
}

fn ps_sched_class(policy: i32) -> &'static [u8] {
    match policy {
        -1 => b"-",
        0 => b"TS",
        1 => b"FF",
        2 => b"RR",
        3 => b"B",
        4 => b"ISO",
        5 => b"IDL",
        6 => b"DLN",
        7 => b"#7",
        8 => b"#8",
        9 => b"#9",
        _ => b"?",
    }
}

#[derive(Clone)]
enum PsColKind {
    Field {
        spec: Vec<u8>,
        header: Vec<u8>,
    },
    Literal(Vec<u8>),
}

fn ps_spec_default_header(spec: &[u8]) -> Option<&'static [u8]> {
    match spec {
        b"pid" => Some(b"PID"),
        b"ppid" => Some(b"PPID"),
        b"pgid" | b"pgrp" => Some(b"PGID"),
        b"sid" | b"sess" | b"session" => Some(b"SID"),
        b"tpgid" => Some(b"TPGID"),
        b"uid" | b"euid" => Some(b"UID"),
        b"ruid" => Some(b"RUID"),
        b"suid" => Some(b"SUID"),
        b"fuid" | b"fsuid" => Some(b"FUID"),
        b"gid" | b"egid" => Some(b"GID"),
        b"rgid" => Some(b"RGID"),
        b"user" | b"euser" | b"uname" => Some(b"USER"),
        b"ruser" => Some(b"RUSER"),
        b"group" | b"egroup" => Some(b"GROUP"),
        b"rgroup" => Some(b"RGROUP"),
        b"tty" | b"tt" => Some(b"TT"),
        b"tname" => Some(b"TTY"),
        b"time" | b"cputime" | b"bsdtime" | b"cputimes" | b"times" => Some(b"TIME"),
        b"etime" | b"etimes" => Some(b"ELAPSED"),
        b"bsdstart" | b"start_time" => Some(b"START"),
        b"start" | b"lstart" => Some(b"STARTED"),
        b"stime" => Some(b"STIME"),
        b"vsz" | b"vsize" => Some(b"VSZ"),
        b"rss" | b"rssize" | b"rsz" => Some(b"RSS"),
        b"sz" => Some(b"SZ"),
        b"ni" | b"nice" => Some(b"NI"),
        b"pri" | b"priority" | b"opri" => Some(b"PRI"),
        b"c" => Some(b"C"),
        b"%cpu" | b"pcpu" => Some(b"%CPU"),
        b"%mem" | b"pmem" => Some(b"%MEM"),
        b"s" | b"state" => Some(b"S"),
        b"stat" => Some(b"STAT"),
        b"comm" | b"ucomm" | b"args" | b"command" => Some(b"COMMAND"),
        b"cmd" | b"ucmd" => Some(b"CMD"),
        b"blocked" | b"sig_block" | b"sigmask" => Some(b"BLOCKED"),
        b"caught" | b"sigcatch" => Some(b"CAUGHT"),
        b"sig_catch" => Some(b"CATCHED"),
        b"ignored" | b"sigignore" | b"sig_ignore" => Some(b"IGNORED"),
        b"pending" | b"sig" => Some(b"PENDING"),
        b"cls" | b"class" => Some(b"CLS"),
        b"policy" => Some(b"POL"),
        b"fds" => Some(b"FDS"),
        b"nlwp" | b"thcount" => Some(b"NLWP"),
        b"tid" | b"spid" => Some(b"TID"),
        b"htprv" => Some(b"HTPRV"),
        b"htshr" => Some(b"HTSHR"),
        b"f" | b"flag" | b"flags" => Some(b"F"),
        b"psr" => Some(b"PSR"),
        b"wchan" => Some(b"WCHAN"),
        _ => None,
    }
}

fn ps_aix_lookup(ch: u8) -> Option<(&'static [u8], &'static [u8])> {
    match ch {
        b'C' => Some((b"pcpu", b"%CPU")),
        b'G' => Some((b"group", b"GROUP")),
        b'P' => Some((b"ppid", b"PPID")),
        b'U' => Some((b"user", b"USER")),
        b'a' => Some((b"args", b"COMMAND")),
        b'c' => Some((b"comm", b"COMMAND")),
        b'g' => Some((b"rgroup", b"RGROUP")),
        b'n' => Some((b"nice", b"NI")),
        b'p' => Some((b"pid", b"PID")),
        b'r' => Some((b"pgid", b"PGID")),
        b't' => Some((b"etime", b"ELAPSED")),
        b'u' => Some((b"ruser", b"RUSER")),
        b'x' => Some((b"time", b"TIME")),
        b'y' => Some((b"tty", b"TTY")),
        b'z' => Some((b"vsz", b"VSZ")),
        _ => None,
    }
}

fn parse_ps_aix_format(sf: &[u8]) -> Result<Vec<PsColKind>, Vec<u8>> {
    // State machine matching procps-ng sortformat.c aix_format_parse
    let mut idx = 0usize;
    let first = sf.first().copied().unwrap_or(0);
    if first != b'%' && first != b' ' {
        return Err(b"improper AIX field descriptor".to_vec());
    }
    enum State {
        Initial,
        GetMore,
        GetDesc,
    }
    let mut st = State::Initial;
    loop {
        match st {
            State::Initial => {
                let c = sf.get(idx).copied().unwrap_or(0);
                idx += 1;
                if c == b'%' {
                    st = State::GetDesc;
                } else if c == 0 {
                    break;
                } else {
                    st = State::GetMore;
                }
            }
            State::GetMore => {
                let c = sf.get(idx).copied().unwrap_or(0);
                idx += 1;
                if c == b'%' {
                    st = State::GetDesc;
                } else if c == 0 {
                    break;
                } else {
                    st = State::GetMore;
                }
            }
            State::GetDesc => {
                let c = sf.get(idx).copied().unwrap_or(0);
                idx += 1;
                if c != 0 && c != b' ' {
                    st = State::Initial;
                } else {
                    return Err(b"missing AIX field descriptor".to_vec());
                }
            }
        }
    }

    let mut cols = Vec::new();
    let mut walk = sf;
    while !walk.is_empty() {
        if walk[0] == b'%' {
            walk = &walk[1..];
            if walk.is_empty() || walk[0] == b'%' {
                return Err(b"missing AIX field descriptor".to_vec());
            }
            let ch = walk[0];
            walk = &walk[1..];
            let Some((spec, head)) = ps_aix_lookup(ch) else {
                return Err(b"unknown AIX field descriptor".to_vec());
            };
            cols.push(PsColKind::Field {
                spec: spec.to_vec(),
                header: head.to_vec(),
            });
        } else {
            let len = walk.iter().position(|&b| b == b'%').unwrap_or(walk.len());
            cols.push(PsColKind::Literal(walk[..len].to_vec()));
            walk = &walk[len..];
        }
    }
    Ok(cols)
}

fn parse_ps_format_spec(sf: &[u8]) -> Result<Vec<PsColKind>, Vec<u8>> {
    let mut cols = Vec::new();
    let mut normal_err: Option<Vec<u8>> = None;

    let mut need_item = true;
    let mut items = 0usize;
    for &b in sf {
        match b {
            b' ' | b',' | b'\t' | b'\n' => {
                if need_item {
                    normal_err = Some(b"improper format list".to_vec());
                    break;
                }
                need_item = true;
            }
            _ => {
                if need_item {
                    items += 1;
                }
                need_item = false;
            }
        }
    }
    if normal_err.is_none() && items == 0 {
        normal_err = Some(b"empty format list".to_vec());
    }

    if normal_err.is_none() {
        let mut rest = sf;
        while !rest.is_empty() && items > 0 {
            items -= 1;
            let sep_pos = rest.iter().position(|&b| matches!(b, b' ' | b',' | b'\t' | b'\n'));
            let (tok, next_rest) = if items > 0 {
                if let Some(p) = sep_pos {
                    (&rest[..p], &rest[p + 1..])
                } else {
                    (rest, b"".as_slice())
                }
            } else {
                let mut t = rest;
                while t.last().is_some_and(|&b| matches!(b, b' ' | b',' | b'\t' | b'\n')) {
                    t = &t[..t.len() - 1];
                }
                (t, b"".as_slice())
            };
            rest = next_rest;

            let (spec_part, override_head) = if let Some(eq) = tok.iter().position(|&b| b == b'=') {
                (&tok[..eq], Some(&tok[eq + 1..]))
            } else {
                (tok, None)
            };
            let spec_name = if let Some(colon) = spec_part.iter().position(|&b| b == b':') {
                let w_bytes = &spec_part[colon + 1..];
                if w_bytes.is_empty()
                    || w_bytes[0] == b'0'
                    || !w_bytes.iter().all(|b| b.is_ascii_digit())
                {
                    normal_err = Some(b"column widths must be unsigned decimal numbers".to_vec());
                    break;
                }
                &spec_part[..colon]
            } else {
                spec_part
            };
            if let Some(def_head) = ps_spec_default_header(spec_name) {
                cols.push(PsColKind::Field {
                    spec: spec_name.to_vec(),
                    header: override_head.unwrap_or(def_head).to_vec(),
                });
            } else {
                let name_s = core::str::from_utf8(spec_name).unwrap_or("?");
                normal_err = Some(format!("unknown user-defined format specifier \"{name_s}\"").into_bytes());
                break;
            }
        }
    }

    if let Some(err) = normal_err {
        if sf.contains(&b'%')
            && sf != b"%cpu"
            && !sf.starts_with(b"%cpu ")
            && !sf.starts_with(b"%cpu,")
            && !sf.starts_with(b"%m")
        {
            return parse_ps_aix_format(sf);
        }
        return Err(err);
    }
    Ok(cols)
}

#[derive(Default)]
struct PsParsedOpts {
    filter_pids: Vec<u32>,
    filter_ppids: Vec<u32>,
    filter_sids: Vec<u32>,
    filter_euids: Vec<u32>,
    filter_comms: Vec<Vec<u8>>,
    filter_ttys: Vec<Vec<u8>>,
    format_spec: Option<Vec<u8>>,
    simple_select: u32,
    all_processes: bool,
    deselect: bool,
    full_fmt: bool,
    long_fmt: bool,
    no_headers: bool,
    show_threads: bool,
    bsd_c_option: bool,
    unix_f_option: bool,
    prefer_bsd_defaults: bool,
    delim: Option<u8>,
}

const SS_U_A: u32 = 1 << 0;
const SS_U_D: u32 = 1 << 1;
const SS_B_A: u32 = 1 << 2;
const SS_B_G: u32 = 1 << 3;
const SS_B_X: u32 = 1 << 4;

fn parse_ps_pass(
    args: &[&[u8]],
    passwd: &[u8],
    force_bsd: bool,
    per_force_bsd: bool,
    init_prefer_bsd: bool,
) -> Result<PsParsedOpts, Vec<u8>> {
    let mut opts = PsParsedOpts {
        prefer_bsd_defaults: init_prefer_bsd,
        ..Default::default()
    };

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if a.is_empty() {
            return Err(b"garbage option".to_vec());
        }
        let is_gnu = a.starts_with(b"--") && a.len() > 2;
        let is_bsd_alpha = a[0].is_ascii_alphabetic();
        let is_pid_trailing = a[0].is_ascii_digit() || a[0] == b'+';
        let is_sysv = a.starts_with(b"-") && a.len() > 1 && a[1].is_ascii_alphabetic();

        if is_gnu {
            let (opt_name, eq_val) = if let Some(eq) = a.iter().position(|&b| b == b'=') {
                (&a[..eq], Some(&a[eq + 1..]))
            } else {
                (a, None)
            };
            let take_arg = |i: &mut usize| -> Option<&[u8]> {
                if let Some(v) = eq_val {
                    Some(v)
                } else if *i + 1 < args.len() {
                    *i += 1;
                    Some(args[*i])
                } else {
                    None
                }
            };
            match opt_name {
                b"--deselect" => opts.deselect = true,
                b"--no-headers" | b"--no-heading" | b"--no-header" | b"--no-headings" => {
                    opts.no_headers = true;
                }
                b"--headers" | b"--header" | b"--heading" | b"--headings"
                | b"--cumulative" | b"--forest" | b"--signames" | b"--context" => {}
                b"--delimiter" => {
                    let Some(v) = take_arg(&mut i) else {
                        return Err(b"delimiter character must follow --delimiter".to_vec());
                    };
                    if v.len() != 1 {
                        return Err(b"delimiter must be a single character".to_vec());
                    }
                    opts.delim = Some(v[0]);
                }
                b"--pid" | b"--quick-pid" => {
                    let Some(v) = take_arg(&mut i) else {
                        return Err(b"list of process IDs must follow --pid".to_vec());
                    };
                    let before = opts.filter_pids.len();
                    parse_u32_list(v, &mut opts.filter_pids);
                    if opts.filter_pids.len() == before {
                        return Err(b"process ID list syntax error".to_vec());
                    }
                }
                b"--ppid" => {
                    let Some(v) = take_arg(&mut i) else {
                        return Err(b"list of process IDs must follow --ppid".to_vec());
                    };
                    parse_u32_list(v, &mut opts.filter_ppids);
                }
                b"--sid" => {
                    let Some(v) = take_arg(&mut i) else {
                        return Err(b"some sid thing(s) must follow --sid".to_vec());
                    };
                    parse_u32_list(v, &mut opts.filter_sids);
                }
                b"--user" | b"--User" => {
                    let Some(v) = take_arg(&mut i) else {
                        return Err(b"list of effective users must follow --user".to_vec());
                    };
                    for tok in v.split(|&b| b == b',' || b == b' ') {
                        if let Some(u) = resolve_user_spec(passwd, tok) {
                            opts.filter_euids.push(u);
                        }
                    }
                }
                b"--tty" => {
                    let Some(v) = take_arg(&mut i) else {
                        return Err(b"list of ttys must follow --tty".to_vec());
                    };
                    for tok in v.split(|&b| b == b',') {
                        if !tok.is_empty() {
                            opts.filter_ttys.push(tok.to_vec());
                        }
                    }
                }
                b"--format" => {
                    let Some(v) = take_arg(&mut i) else {
                        return Err(b"format specification must follow --format".to_vec());
                    };
                    opts.format_spec = Some(v.to_vec());
                }
                b"--cols" | b"--columns" | b"--rows" | b"--lines" | b"--date-format" | b"--sort" => {
                    if take_arg(&mut i).is_none() {
                        return Err(b"missing option argument".to_vec());
                    }
                }
                _ => {
                    let s = core::str::from_utf8(a).unwrap_or("");
                    return Err(format!("unsupported option '{s}'").into_bytes());
                }
            }
        } else if is_sysv && !force_bsd {
            let mut j = 1usize;
            while j < a.len() {
                let ch = a[j];
                let take_sysv_arg = |j: usize, i: &mut usize| -> Option<&[u8]> {
                    if j + 1 < a.len() {
                        Some(&a[j + 1..])
                    } else if *i + 1 < args.len() && !args[*i + 1].is_empty() {
                        *i += 1;
                        Some(args[*i])
                    } else {
                        None
                    }
                };
                match ch {
                    b'e' | b'A' => opts.all_processes = true,
                    b'a' => opts.simple_select |= SS_U_A,
                    b'd' => opts.simple_select |= SS_U_D,
                    b'N' => opts.deselect = true,
                    b'f' | b'F' => {
                        opts.full_fmt = true;
                        opts.unix_f_option = true;
                    }
                    b'l' => opts.long_fmt = true,
                    b'L' | b'T' => opts.show_threads = true,
                    b'm' => opts.show_threads = true,
                    b'H' | b'w' | b'y' | b'c' | b'j' => {}
                    b'p' | b'q' => {
                        let Some(v) = take_sysv_arg(j, &mut i) else {
                            return Err(b"list of process IDs must follow -p".to_vec());
                        };
                        let before = opts.filter_pids.len();
                        parse_u32_list(v, &mut opts.filter_pids);
                        if opts.filter_pids.len() == before {
                            return Err(b"process ID list syntax error".to_vec());
                        }
                        break;
                    }
                    b's' => {
                        let Some(v) = take_sysv_arg(j, &mut i) else {
                            return Err(b"some sid thing(s) must follow -s".to_vec());
                        };
                        parse_u32_list(v, &mut opts.filter_sids);
                        break;
                    }
                    b'u' | b'U' => {
                        let Some(v) = take_sysv_arg(j, &mut i) else {
                            return Err(b"list of users must follow -u".to_vec());
                        };
                        for tok in v.split(|&b| b == b',' || b == b' ') {
                            if let Some(u) = resolve_user_spec(passwd, tok) {
                                opts.filter_euids.push(u);
                            }
                        }
                        break;
                    }
                    b'C' => {
                        let Some(v) = take_sysv_arg(j, &mut i) else {
                            return Err(b"list of command names must follow -C".to_vec());
                        };
                        for tok in v.split(|&b| b == b',') {
                            if !tok.is_empty() {
                                opts.filter_comms.push(tok.to_vec());
                            }
                        }
                        break;
                    }
                    b't' => {
                        let Some(v) = take_sysv_arg(j, &mut i) else {
                            return Err(b"list of ttys must follow -t".to_vec());
                        };
                        for tok in v.split(|&b| b == b',') {
                            if !tok.is_empty() {
                                opts.filter_ttys.push(tok.to_vec());
                            }
                        }
                        break;
                    }
                    b'o' => {
                        let Some(v) = take_sysv_arg(j, &mut i) else {
                            return Err(b"format specification must follow -o".to_vec());
                        };
                        opts.format_spec = Some(v.to_vec());
                        break;
                    }
                    _ => {
                        return Err(b"unsupported option (SysV syntax)".to_vec());
                    }
                }
                j += 1;
            }
        } else if is_bsd_alpha || (is_sysv && force_bsd) {
            if is_bsd_alpha && force_bsd && !per_force_bsd {
                return Err(b"way bad".to_vec());
            }
            opts.prefer_bsd_defaults = true;
            let start_j = if a.starts_with(b"-") { 1 } else { 0 };
            let mut j = start_j;
            while j < a.len() {
                let ch = a[j];
                let take_bsd_arg = |j: usize, i: &mut usize| -> Option<&[u8]> {
                    if j + 1 < a.len() {
                        Some(&a[j + 1..])
                    } else if *i + 1 < args.len() && !args[*i + 1].is_empty() {
                        *i += 1;
                        Some(args[*i])
                    } else {
                        None
                    }
                };
                match ch {
                    b'a' => opts.simple_select |= SS_B_A,
                    b'g' => opts.simple_select |= SS_B_G,
                    b'x' => opts.simple_select |= SS_B_X,
                    b'c' => opts.bsd_c_option = true,
                    b'e' | b'f' | b'w' | b'n' | b'S' => {}
                    b'h' => opts.no_headers = true,
                    b'l' => opts.long_fmt = true,
                    b'u' => {
                        opts.format_spec = Some(
                            b"user,pid,%cpu,%mem,vsz,rss,tty,stat,start,time,command".to_vec(),
                        );
                    }
                    b'H' | b'm' | b'T' => opts.show_threads = true,
                    b'o' => {
                        let Some(v) = take_bsd_arg(j, &mut i) else {
                            return Err(b"format specification must follow o".to_vec());
                        };
                        opts.format_spec = Some(v.to_vec());
                        break;
                    }
                    b'p' => {
                        let Some(v) = take_bsd_arg(j, &mut i) else {
                            return Err(b"process ID list must follow p".to_vec());
                        };
                        let before = opts.filter_pids.len();
                        parse_u32_list(v, &mut opts.filter_pids);
                        if opts.filter_pids.len() == before {
                            return Err(b"process ID list syntax error".to_vec());
                        }
                        break;
                    }
                    b'U' => {
                        let Some(v) = take_bsd_arg(j, &mut i) else {
                            return Err(b"user list must follow U".to_vec());
                        };
                        for tok in v.split(|&b| b == b',' || b == b' ') {
                            if let Some(u) = resolve_user_spec(passwd, tok) {
                                opts.filter_euids.push(u);
                            }
                        }
                        break;
                    }
                    b't' => {
                        let Some(v) = take_bsd_arg(j, &mut i) else {
                            return Err(b"tty list must follow t".to_vec());
                        };
                        for tok in v.split(|&b| b == b',') {
                            if !tok.is_empty() {
                                opts.filter_ttys.push(tok.to_vec());
                            }
                        }
                        break;
                    }
                    _ => {
                        return Err(b"unsupported option (BSD syntax)".to_vec());
                    }
                }
                j += 1;
            }
        } else if is_pid_trailing {
            opts.prefer_bsd_defaults = true;
            for &op in &args[i..] {
                if let Some(sid_s) = op.strip_prefix(b"+") {
                    if let Some(v) = parse_u32_ascii(sid_s).filter(|&v| v >= 1) {
                        opts.filter_sids.push(v);
                    } else {
                        return Err(b"process ID list syntax error".to_vec());
                    }
                } else if let Some(v) = parse_u32_ascii(op).filter(|&v| v >= 1) {
                    opts.filter_pids.push(v);
                } else {
                    return Err(b"process ID list syntax error".to_vec());
                }
            }
            break;
        } else {
            return Err(b"garbage option".to_vec());
        }
        i += 1;
    }

    if !opts.all_processes && opts.simple_select != 0 {
        match opts.simple_select {
            SS_U_A | SS_U_D | 3 /* SS_U_A | SS_U_D */ => {}
            SS_B_A | 12 /* SS_B_A | SS_B_G */ => {}
            SS_B_X | 24 /* SS_B_X | SS_B_G */ => {}
            20 /* SS_B_A | SS_B_X */ | 28 /* SS_B_A | SS_B_X | SS_B_G */ => {
                opts.all_processes = true;
            }
            _ => return Err(b"process selection options conflict".to_vec()),
        }
    }
    Ok(opts)
}

fn run_ps(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let passwd = sys.read_file(b"/etc/passwd").unwrap_or_default();
    let group_data = sys.read_file(b"/etc/group").unwrap_or_default();

    let personality = sys.env_var(b"PS_PERSONALITY").unwrap_or_default();
    let (per_force_bsd, init_prefer_bsd) = if personality.eq_ignore_ascii_case(b"bsd")
        || personality.eq_ignore_ascii_case(b"old")
        || personality.eq_ignore_ascii_case(b"gnu")
        || personality.eq_ignore_ascii_case(b"debian")
    {
        (personality.eq_ignore_ascii_case(b"bsd") || personality.eq_ignore_ascii_case(b"old"), true)
    } else {
        (false, false)
    };

    let opts = if per_force_bsd {
        match parse_ps_pass(args, &passwd, true, true, init_prefer_bsd) {
            Ok(o) => o,
            Err(err) => {
                let mut msg = b"error: ".to_vec();
                msg.extend_from_slice(&err);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
                return 1;
            }
        }
    } else {
        match parse_ps_pass(args, &passwd, false, false, init_prefer_bsd) {
            Ok(o) => o,
            Err(err1) => match parse_ps_pass(args, &passwd, true, false, true) {
                Ok(o) => o,
                Err(_) => {
                    let mut msg = b"error: ".to_vec();
                    msg.extend_from_slice(&err1);
                    msg.push(b'\n');
                    emit_stderr(sys, &msg);
                    return 1;
                }
            },
        }
    };

    let default_fmt = if opts.full_fmt {
        b"uid,pid,ppid,c,stime,tname,time,cmd".as_slice()
    } else if opts.long_fmt {
        b"f,s,uid,pid,ppid,c,pri,ni,sz,wchan,tname,time,ucmd".as_slice()
    } else if opts.prefer_bsd_defaults {
        b"pid,tname,stat,time,command".as_slice()
    } else {
        b"pid,tname,time,ucmd".as_slice()
    };

    let cols = match parse_ps_format_spec(opts.format_spec.as_deref().unwrap_or(default_fmt)) {
        Ok(c) => c,
        Err(err) => {
            let mut msg = b"error: ".to_vec();
            msg.extend_from_slice(&err);
            msg.push(b'\n');
            emit_stderr(sys, &msg);
            return 1;
        }
    };

    let has_list_selection = !opts.filter_pids.is_empty()
        || !opts.filter_ppids.is_empty()
        || !opts.filter_sids.is_empty()
        || !opts.filter_euids.is_empty()
        || !opts.filter_comms.is_empty()
        || !opts.filter_ttys.is_empty();

    let mut select_my_euid = false;
    let mut select_my_tty = false;
    let mut select_no_leader = false;
    let mut select_has_tty = false;

    if !opts.all_processes && !has_list_selection {
        match opts.simple_select {
            0 => {
                select_my_euid = true;
                if opts.prefer_bsd_defaults {
                    select_has_tty = true;
                } else {
                    select_my_tty = true;
                }
            }
            SS_U_A => {
                select_no_leader = true;
                select_has_tty = true;
            }
            SS_U_D | 3 => {
                select_no_leader = true;
            }
            SS_B_A | 12 => {
                select_has_tty = true;
            }
            SS_B_X | 24 => {
                select_my_euid = true;
            }
            _ => {}
        }
    }

    let my_pid = sys.getpid() as u32;
    let my_euid = sys.geteuid();
    let my_tty_nr = read_proc_stat(sys, my_pid).map(|s| s.tty_nr).unwrap_or(0);

    let show_header = !opts.no_headers
        && !cols.is_empty()
        && !cols.iter().all(|c| match c {
            PsColKind::Field { header, .. } => header.is_empty(),
            PsColKind::Literal(_) => false,
        });

    let sep_byte = opts.delim.unwrap_or(b' ');
    let unpadded = opts.delim.is_some();

    let mut out = Vec::new();
    if show_header {
        for (ci, col) in cols.iter().enumerate() {
            if ci > 0 {
                out.push(sep_byte);
            }
            match col {
                PsColKind::Literal(lit) => out.extend_from_slice(lit),
                PsColKind::Field { spec, header } => {
                    if unpadded || opts.format_spec.is_some() && header != ps_spec_default_header(spec).unwrap_or(header) {
                        out.extend_from_slice(header);
                    } else {
                        match spec.as_slice() {
                            b"pid" | b"ppid" | b"pgid" | b"pgrp" | b"sid" | b"sess" | b"session"
                            | b"tpgid" | b"tid" | b"spid" => {
                                append_padded_bytes(&mut out, header, 7, true);
                            }
                            b"uid" | b"euid" | b"ruid" | b"suid" | b"fuid" | b"fsuid"
                            | b"gid" | b"egid" | b"rgid" | b"sz" | b"htprv" | b"htshr" => {
                                append_padded_bytes(&mut out, header, 5, true);
                            }
                            b"user" | b"euser" | b"uname" | b"ruser" | b"group" | b"egroup"
                            | b"rgroup" | b"tty" | b"tname" | b"tt" => {
                                append_padded_bytes(&mut out, header, 8, false);
                            }
                            b"time" | b"cputime" | b"cputimes" | b"times" => {
                                append_padded_bytes(&mut out, header, 8, true);
                            }
                            b"bsdtime" => append_padded_bytes(&mut out, header, 6, true),
                            b"etime" => append_padded_bytes(&mut out, header, 11, true),
                            b"etimes" => append_padded_bytes(&mut out, header, 7, true),
                            b"bsdstart" => append_padded_bytes(&mut out, header, 6, true),
                            b"start" => append_padded_bytes(&mut out, header, 8, true),
                            b"lstart" => append_padded_bytes(&mut out, header, 24, true),
                            b"stime" => append_padded_bytes(&mut out, header, 5, true),
                            b"vsz" | b"vsize" | b"rss" | b"rssize" | b"rsz" => {
                                append_padded_bytes(&mut out, header, 7, true);
                            }
                            b"ni" | b"nice" | b"pri" | b"priority" | b"opri" | b"fds"
                            | b"psr" => {
                                append_padded_bytes(&mut out, header, 3, true);
                            }
                            b"c" => append_padded_bytes(&mut out, header, 2, true),
                            b"%cpu" | b"pcpu" | b"%mem" | b"pmem" => {
                                append_padded_bytes(&mut out, header, 4, true);
                            }
                            b"stat" => append_padded_bytes(&mut out, header, 4, false),
                            b"blocked" | b"sig_block" | b"sigmask" | b"caught" | b"sigcatch"
                            | b"sig_catch" | b"ignored" | b"sigignore" | b"sig_ignore"
                            | b"pending" | b"sig" => {
                                append_padded_bytes(&mut out, header, 9, false);
                            }
                            b"cls" | b"class" | b"policy" => {
                                append_padded_bytes(&mut out, header, 3, false);
                            }
                            b"nlwp" | b"thcount" => append_padded_bytes(&mut out, header, 5, true),
                            _ => out.extend_from_slice(header),
                        }
                    }
                }
            }
        }
        out.push(b'\n');
    }

    let candidate_pids = read_proc_pids(sys);
    let page_kb = (sys.page_size().max(4096) / 1024) as u64;
    let meminfo = sys.read_file(b"/proc/meminfo").unwrap_or_default();
    let mem_total_kb = parse_meminfo_kb(&meminfo, b"MemTotal:");
    let btime = read_btime_unix(sys).unwrap_or(0);
    let now_sec = sys.clock_realtime_sec().unwrap_or(btime);
    let uptime_secs = sys
        .read_file(b"/proc/uptime")
        .ok()
        .and_then(|u| parse_proc_uptime_secs(&u))
        .map(|s| s as u64)
        .unwrap_or_else(|| (now_sec - btime).max(0) as u64);

    let mut matched_any = false;
    for pid in candidate_pids {
        let tids = if opts.show_threads {
            read_proc_threads(sys, pid)
        } else {
            alloc::vec![pid]
        };
        for tid in tids {
            let Some(st) = (if tid == pid {
                read_proc_stat(sys, pid)
            } else {
                read_proc_task_stat(sys, pid, tid)
            }) else {
                continue;
            };
            let ust = read_proc_status(sys, pid);
            let euid = ust.as_ref().map(|u| u.euid).unwrap_or(0);

            let mut ok = true;
            if opts.all_processes {
                ok = true;
            } else if has_list_selection {
                if !opts.filter_pids.is_empty() {
                    ok &= opts.filter_pids.contains(&st.pid);
                }
                if !opts.filter_ppids.is_empty() {
                    ok &= opts.filter_ppids.contains(&st.ppid);
                }
                if !opts.filter_sids.is_empty() {
                    ok &= opts.filter_sids.contains(&st.session);
                }
                if !opts.filter_comms.is_empty() {
                    ok &= opts.filter_comms.iter().any(|c| c.as_slice() == st.comm.as_slice());
                }
                if !opts.filter_ttys.is_empty() {
                    ok &= opts.filter_ttys.iter().any(|t| tty_name_matches_nr(t, st.tty_nr, sys));
                }
                if !opts.filter_euids.is_empty() {
                    ok &= opts.filter_euids.contains(&euid);
                }
            } else {
                if select_my_euid && euid != my_euid {
                    ok = false;
                }
                if select_my_tty && st.tty_nr != my_tty_nr {
                    ok = false;
                }
                if select_no_leader && st.session == st.pid {
                    ok = false;
                }
                if select_has_tty && st.tty_nr == 0 {
                    ok = false;
                }
            }
            if opts.deselect {
                ok = !ok;
            }
            if !ok {
                continue;
            }

            matched_any = true;
            for (ci, col) in cols.iter().enumerate() {
                if ci > 0 {
                    out.push(sep_byte);
                }
                let PsColKind::Field { spec, .. } = col else {
                    if let PsColKind::Literal(lit) = col {
                        out.extend_from_slice(lit);
                    }
                    continue;
                };
                let mut cell = Vec::new();
                let mut pad_width: Option<(usize, bool)> = None;
                match spec.as_slice() {
                    b"pid" => {
                        cell.extend_from_slice(format!("{}", st.pid).as_bytes());
                        pad_width = Some((7, true));
                    }
                    b"ppid" => {
                        cell.extend_from_slice(format!("{}", st.ppid).as_bytes());
                        pad_width = Some((7, true));
                    }
                    b"pgid" | b"pgrp" => {
                        cell.extend_from_slice(format!("{}", st.pgrp).as_bytes());
                        pad_width = Some((7, true));
                    }
                    b"sid" | b"sess" | b"session" => {
                        cell.extend_from_slice(format!("{}", st.session).as_bytes());
                        pad_width = Some((7, true));
                    }
                    b"tpgid" => {
                        cell.extend_from_slice(format!("{}", st.tpgid).as_bytes());
                        pad_width = Some((7, true));
                    }
                    b"tid" | b"spid" => {
                        cell.extend_from_slice(format!("{tid}").as_bytes());
                        pad_width = Some((7, true));
                    }
                    b"uid" | b"euid" => {
                        cell.extend_from_slice(format!("{euid}").as_bytes());
                        pad_width = Some((5, true));
                    }
                    b"ruid" => {
                        let v = ust.as_ref().map(|u| u.ruid).unwrap_or(0);
                        cell.extend_from_slice(format!("{v}").as_bytes());
                        pad_width = Some((5, true));
                    }
                    b"suid" => {
                        let v = ust.as_ref().map(|u| u.suid).unwrap_or(0);
                        cell.extend_from_slice(format!("{v}").as_bytes());
                        pad_width = Some((5, true));
                    }
                    b"fuid" | b"fsuid" => {
                        let v = ust.as_ref().map(|u| u.fsuid).unwrap_or(0);
                        cell.extend_from_slice(format!("{v}").as_bytes());
                        pad_width = Some((5, true));
                    }
                    b"gid" | b"egid" => {
                        let v = ust.as_ref().map(|u| u.egid).unwrap_or(0);
                        cell.extend_from_slice(format!("{v}").as_bytes());
                        pad_width = Some((5, true));
                    }
                    b"rgid" => {
                        let v = ust.as_ref().map(|u| u.rgid).unwrap_or(0);
                        cell.extend_from_slice(format!("{v}").as_bytes());
                        pad_width = Some((5, true));
                    }
                    b"user" | b"euser" | b"uname" => {
                        let name = resolve_uid_name(&passwd, euid);
                        cell.extend_from_slice(&name[..name.len().min(8)]);
                        pad_width = Some((8, false));
                    }
                    b"ruser" => {
                        let ruid = ust.as_ref().map(|u| u.ruid).unwrap_or(0);
                        let name = resolve_uid_name(&passwd, ruid);
                        cell.extend_from_slice(&name[..name.len().min(8)]);
                        pad_width = Some((8, false));
                    }
                    b"group" | b"egroup" => {
                        let egid = ust.as_ref().map(|u| u.egid).unwrap_or(0);
                        let name = resolve_gid_name(&group_data, egid);
                        cell.extend_from_slice(&name[..name.len().min(8)]);
                        pad_width = Some((8, false));
                    }
                    b"rgroup" => {
                        let rgid = ust.as_ref().map(|u| u.rgid).unwrap_or(0);
                        let name = resolve_gid_name(&group_data, rgid);
                        cell.extend_from_slice(&name[..name.len().min(8)]);
                        pad_width = Some((8, false));
                    }
                    b"tty" | b"tname" | b"tt" => {
                        cell.extend_from_slice(&tty_nr_to_name(st.tty_nr));
                        pad_width = Some((8, false));
                    }
                    b"time" | b"cputime" => {
                        cell.extend_from_slice(&format_ps_time(st.utime + st.stime));
                        pad_width = Some((8, true));
                    }
                    b"bsdtime" => {
                        cell.extend_from_slice(&format_ps_bsdtime(st.utime + st.stime));
                        pad_width = Some((6, true));
                    }
                    b"cputimes" | b"times" => {
                        let secs = (st.utime + st.stime) / 100;
                        cell.extend_from_slice(format!("{secs}").as_bytes());
                        pad_width = Some((8, true));
                    }
                    b"etime" => {
                        let elapsed = uptime_secs.saturating_sub(st.starttime / 100);
                        cell.extend_from_slice(&format_ps_etime(elapsed));
                        pad_width = Some((11, true));
                    }
                    b"etimes" => {
                        let elapsed = uptime_secs.saturating_sub(st.starttime / 100);
                        cell.extend_from_slice(format!("{elapsed}").as_bytes());
                        pad_width = Some((7, true));
                    }
                    b"bsdstart" | b"start_time" => {
                        let start_sec = btime + (st.starttime / 100) as i64;
                        cell.extend_from_slice(&format_ps_bsdstart(start_sec, now_sec));
                        pad_width = Some((6, true));
                    }
                    b"start" | b"stime" => {
                        let start_sec = btime + (st.starttime / 100) as i64;
                        cell.extend_from_slice(&format_ps_start(start_sec, now_sec));
                        pad_width = Some((8, true));
                    }
                    b"lstart" => {
                        let start_sec = btime + (st.starttime / 100) as i64;
                        cell.extend_from_slice(&format_ps_lstart(start_sec));
                    }
                    b"vsz" | b"vsize" => {
                        cell.extend_from_slice(format!("{}", st.vsize / 1024).as_bytes());
                        pad_width = Some((7, true));
                    }
                    b"rss" | b"rssize" | b"rsz" => {
                        cell.extend_from_slice(format!("{}", st.rss_pages * page_kb).as_bytes());
                        pad_width = Some((7, true));
                    }
                    b"sz" => {
                        cell.extend_from_slice(format!("{}", (st.vsize / 1024) / page_kb.max(1)).as_bytes());
                        pad_width = Some((5, true));
                    }
                    b"ni" | b"nice" => {
                        if st.policy != 0 && st.policy != 3 && st.policy != -1 {
                            cell.push(b'-');
                        } else {
                            cell.extend_from_slice(format!("{}", st.nice).as_bytes());
                        }
                        pad_width = Some((3, true));
                    }
                    b"pri" | b"priority" | b"opri" => {
                        cell.extend_from_slice(format!("{}", st.priority).as_bytes());
                        pad_width = Some((3, true));
                    }
                    b"c" => {
                        cell.extend_from_slice(b"0");
                        pad_width = Some((2, true));
                    }
                    b"%cpu" | b"pcpu" => {
                        cell.extend_from_slice(b"0.0");
                        pad_width = Some((4, true));
                    }
                    b"%mem" | b"pmem" => {
                        let rss_kb = st.rss_pages * page_kb;
                        let (w, t) = format_tenths(rss_kb, mem_total_kb);
                        cell.extend_from_slice(format!("{w}.{t}").as_bytes());
                        pad_width = Some((4, true));
                    }
                    b"s" | b"state" => {
                        cell.push(st.state);
                    }
                    b"stat" => {
                        cell.push(st.state);
                        if st.nice < 0 {
                            cell.push(b'<');
                        } else if st.nice > 0 {
                            cell.push(b'N');
                        }
                        if st.session == st.pid {
                            cell.push(b's');
                        }
                        if st.num_threads > 1 {
                            cell.push(b'l');
                        }
                        if st.tpgid > 0 && st.pgrp as i32 == st.tpgid {
                            cell.push(b'+');
                        }
                        pad_width = Some((4, false));
                    }
                    b"blocked" | b"sig_block" | b"sigmask" => {
                        let hex = ust.as_ref().map(|u| u.sig_blk.as_slice()).unwrap_or(b"0");
                        cell.extend_from_slice(&format_ps_sig(hex));
                        pad_width = Some((9, true));
                    }
                    b"caught" | b"sigcatch" | b"sig_catch" => {
                        let hex = ust.as_ref().map(|u| u.sig_cgt.as_slice()).unwrap_or(b"0");
                        cell.extend_from_slice(&format_ps_sig(hex));
                        pad_width = Some((9, true));
                    }
                    b"ignored" | b"sigignore" | b"sig_ignore" => {
                        let hex = ust.as_ref().map(|u| u.sig_ign.as_slice()).unwrap_or(b"0");
                        cell.extend_from_slice(&format_ps_sig(hex));
                        pad_width = Some((9, true));
                    }
                    b"pending" | b"sig" => {
                        let hex = ust.as_ref().map(|u| u.shd_pnd.as_slice()).unwrap_or(b"0");
                        cell.extend_from_slice(&format_ps_sig(hex));
                        pad_width = Some((9, true));
                    }
                    b"cls" | b"class" | b"policy" => {
                        cell.extend_from_slice(ps_sched_class(st.policy));
                        pad_width = Some((3, false));
                    }
                    b"fds" => {
                        let fd_dir = format!("/proc/{pid}/fd");
                        let count = sys
                            .read_dir(fd_dir.as_bytes())
                            .map(|entries| {
                                entries
                                    .into_iter()
                                    .filter(|(n, _)| n.as_slice() != b"." && n.as_slice() != b"..")
                                    .count()
                            })
                            .unwrap_or(0);
                        cell.extend_from_slice(format!("{count}").as_bytes());
                        pad_width = Some((3, true));
                    }
                    b"nlwp" | b"thcount" => {
                        cell.extend_from_slice(format!("{}", st.num_threads).as_bytes());
                        pad_width = Some((5, true));
                    }
                    b"htprv" | b"htshr" => {
                        let sr_path = format!("/proc/{pid}/smaps_rollup");
                        let kb = sys
                            .read_file(sr_path.as_bytes())
                            .map(|raw| {
                                let key = if spec.as_slice() == b"htprv" {
                                    b"Private_Hugetlb:".as_slice()
                                } else {
                                    b"Shared_Hugetlb:".as_slice()
                                };
                                parse_meminfo_kb(&raw, key)
                            })
                            .unwrap_or(0);
                        cell.extend_from_slice(format!("{kb}").as_bytes());
                        pad_width = Some((5, true));
                    }
                    b"f" | b"flag" | b"flags" => cell.push(b'0'),
                    b"psr" => {
                        cell.push(b'0');
                        pad_width = Some((3, true));
                    }
                    b"wchan" => cell.push(b'-'),
                    b"comm" | b"ucmd" | b"ucomm" => {
                        if opts.unix_f_option {
                            let c = read_proc_cmdline(sys, pid);
                            if c.is_empty() {
                                cell.extend_from_slice(&st.comm);
                            } else {
                                cell.extend_from_slice(&c);
                            }
                        } else {
                            cell.extend_from_slice(&st.comm);
                        }
                    }
                    b"cmd" | b"args" | b"command" => {
                        if opts.bsd_c_option {
                            cell.extend_from_slice(&st.comm);
                        } else {
                            let c = read_proc_cmdline(sys, pid);
                            if c.is_empty() {
                                cell.extend_from_slice(&st.comm);
                            } else {
                                cell.extend_from_slice(&c);
                            }
                        }
                    }
                    _ => cell.extend_from_slice(&st.comm),
                }
                if !unpadded {
                    if let Some((w, right)) = pad_width {
                        append_padded_bytes(&mut out, &cell, w, right);
                        continue;
                    }
                }
                out.extend_from_slice(&cell);
            }
            out.push(b'\n');
        }
    }

    if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
        return c;
    }
    if matched_any { 0 } else { 1 }
}

// ============================================================================
// pwdx
// ============================================================================

fn run_pwdx(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let pids: Vec<&[u8]> = args.iter().copied().filter(|a| !a.starts_with(b"-")).collect();
    if pids.is_empty() {
        return emit_usage_error(sys, prog);
    }
    let mut rc = 0;
    let mut out = Vec::new();
    for op in pids {
        let num_part = op.strip_prefix(b"/proc/").unwrap_or(op);
        let Some(pid) = parse_u32_ascii(num_part).filter(|&p| p >= 1) else {
            let mut msg = b"pwdx: invalid process id: ".to_vec();
            msg.extend_from_slice(op);
            msg.push(b'\n');
            emit_stderr(sys, &msg);
            return 1;
        };
        let path = format!("/proc/{pid}/cwd");
        match sys.readlink(path.as_bytes()) {
            Ok(target) => {
                out.extend_from_slice(format!("{pid}: ").as_bytes());
                out.extend_from_slice(&target);
                out.push(b'\n');
            }
            Err(_) => {
                let msg = format!("{pid}: No such process\n");
                emit_stderr(sys, msg.as_bytes());
                rc = 1;
            }
        }
    }
    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }
    }
    rc
}

// ============================================================================
// sysctl
// ============================================================================

fn collect_proc_sys_keys(sys: &dyn Sys, dir: &[u8], prefix: &[u8], out: &mut Vec<(Vec<u8>, Vec<u8>)>) {
    let Ok(mut entries) = sys.read_dir(dir) else {
        return;
    };
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, dtype) in entries {
        if name == b"." || name == b".." {
            continue;
        }
        let mut full = dir.to_vec();
        if !full.ends_with(b"/") {
            full.push(b'/');
        }
        full.extend_from_slice(&name);
        let mut key = prefix.to_vec();
        if !key.is_empty() {
            key.push(b'.');
        }
        key.extend_from_slice(&name);
        if dtype == 4 || sys.read_dir(&full).is_ok() {
            collect_proc_sys_keys(sys, &full, &key, out);
        } else {
            out.push((key, full));
        }
    }
}

fn sysctl_slashdot(s: &[u8], old: u8, new: u8) -> Vec<u8> {
    let mut out = s.to_vec();
    let Some(first) = out.iter().position(|&b| b == b'/' || b == b'.') else {
        return out;
    };
    if out[first] == new {
        return out;
    }
    for b in &mut out[first..] {
        if *b == old {
            *b = new;
        } else if *b == new {
            *b = old;
        }
    }
    out
}

fn sysctl_key_to_path(key: &[u8]) -> Vec<u8> {
    let mut path = b"/proc/sys/".to_vec();
    path.extend_from_slice(&sysctl_slashdot(key, b'.', b'/'));
    path
}

fn sysctl_is_proc_path(path: &[u8]) -> bool {
    let mut stack: Vec<&[u8]> = Vec::new();
    for comp in path.split(|&b| b == b'/') {
        if comp.is_empty() || comp == b"." {
            continue;
        }
        if comp == b".." {
            if stack.pop().is_none() {
                return false;
            }
        } else {
            stack.push(comp);
        }
    }
    stack.len() >= 2 && stack[0] == b"proc" && stack[1] == b"sys"
}

fn run_sysctl(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    if args.is_empty() {
        return emit_usage_error(sys, prog);
    }
    let mut values_only = false;
    let mut names_only = false;
    let mut binary_mode = false;
    let mut ignore_err = false;
    let mut quiet = false;
    let mut dry_run = false;
    let mut write_mode = false;
    let mut show_all = false;
    let mut pattern: Option<&[u8]> = None;
    let mut load_files: Vec<&[u8]> = Vec::new();
    let mut keys: Vec<&[u8]> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if a == b"--" {
            keys.extend_from_slice(&args[i + 1..]);
            break;
        }
        if a == b"-n" || a == b"--values" {
            values_only = true;
        } else if a == b"-N" || a == b"--names" {
            names_only = true;
        } else if a == b"-b" || a == b"--binary" {
            binary_mode = true;
        } else if a == b"-e" || a == b"--ignore" {
            ignore_err = true;
        } else if a == b"-q" || a == b"--quiet" {
            quiet = true;
        } else if a == b"--dry-run" {
            dry_run = true;
        } else if a == b"-w" || a == b"--write" {
            write_mode = true;
        } else if a == b"-a" || a == b"--all" || a == b"-A" || a == b"-X" {
            show_all = true;
        } else if a == b"--deprecated" || a == b"-o" || a == b"-x" {
            // Accepted for procps-ng compatibility
        } else if a == b"-d" {
            if let Some(rep) = lookup_help(prog) {
                return emit_catalog(sys, prog, rep);
            }
        } else if a == b"-r" || a == b"--pattern" {
            i += 1;
            if i < args.len() {
                pattern = Some(args[i]);
            }
        } else if a == b"-p" || a == b"--load" || a == b"-f" {
            if i + 1 < args.len() && !args[i + 1].starts_with(b"-") {
                i += 1;
                load_files.push(args[i]);
            } else {
                load_files.push(b"/etc/sysctl.conf");
            }
        } else if let Some(rest) = a.strip_prefix(b"--load=") {
            load_files.push(if rest.is_empty() { b"/etc/sysctl.conf" } else { rest });
        } else if a == b"--system" {
            load_files.push(b"/etc/sysctl.conf");
        } else if !a.starts_with(b"-") {
            keys.push(a);
        }
        i += 1;
    }

    let regex = if let Some(pat) = pattern {
        match compile_regex(pat, RegexSyntax::PosixExtended) {
            Ok(r) => Some(r),
            Err(_) => {
                emit_stderr(sys, b"sysctl: invalid regex pattern\n");
                return 1;
            }
        }
    } else {
        None
    };

    let mut out = Vec::new();
    let mut rc = 0;

    let apply_setting = |sys: &mut dyn Sys, k: &[u8], v: &[u8], out: &mut Vec<u8>, rc: &mut i32| {
        let path = sysctl_key_to_path(k);
        if !sysctl_is_proc_path(&path) {
            let mut msg = b"sysctl: Path is not under /proc/sys/: ".to_vec();
            msg.extend_from_slice(&path);
            msg.push(b'\n');
            emit_stderr(sys, &msg);
            *rc = 1;
            return;
        }
        if !dry_run {
            match sys.open_write_target(&path, false) {
                Ok(fd) => {
                    let mut payload = v.to_vec();
                    payload.push(b'\n');
                    let wres = sys.write_fd(fd, &payload);
                    let _ = sys.close_fd(fd);
                    if let Err(e) = wres {
                        if !ignore_err {
                            let mut msg = b"sysctl: setting key \"".to_vec();
                            msg.extend_from_slice(k);
                            msg.extend_from_slice(b"\": ");
                            append_strerror(&mut msg, e);
                            msg.push(b'\n');
                            emit_stderr(sys, &msg);
                            *rc = 1;
                        }
                        return;
                    }
                }
                Err(e) => {
                    if !ignore_err {
                        let mut msg = b"sysctl: cannot stat ".to_vec();
                        msg.extend_from_slice(&path);
                        msg.extend_from_slice(b": ");
                        append_strerror(&mut msg, e);
                        msg.push(b'\n');
                        emit_stderr(sys, &msg);
                        *rc = 1;
                    }
                    return;
                }
            }
        }
        if !quiet {
            if !values_only {
                out.extend_from_slice(k);
                if !names_only {
                    out.extend_from_slice(b" = ");
                }
            }
            if !names_only {
                out.extend_from_slice(v);
            }
            if !binary_mode {
                out.push(b'\n');
            }
        }
    };

    for lf in load_files {
        match sys.read_file(lf) {
            Ok(data) => {
                for line in data.split(|&b| b == b'\n') {
                    let t = trim_ascii(line);
                    if t.is_empty() || t[0] == b'#' || t[0] == b';' {
                        continue;
                    }
                    if let Some(eq) = t.iter().position(|&b| b == b'=') {
                        let k = trim_ascii(&t[..eq]);
                        let v = trim_ascii(&t[eq + 1..]);
                        if regex.as_ref().is_none_or(|r| r.has_match(k)) {
                            apply_setting(sys, k, v, &mut out, &mut rc);
                        }
                    }
                }
            }
            Err(e) => {
                if !ignore_err {
                    let mut msg = b"sysctl: cannot open \"".to_vec();
                    msg.extend_from_slice(lf);
                    msg.extend_from_slice(b"\": ");
                    append_strerror(&mut msg, e);
                    msg.push(b'\n');
                    emit_stderr(sys, &msg);
                    rc = 1;
                }
            }
        }
    }

    if show_all {
        let mut all_entries = Vec::new();
        collect_proc_sys_keys(sys, b"/proc/sys", b"", &mut all_entries);
        for (k, path) in all_entries {
            if regex.as_ref().is_some_and(|r| !r.has_match(&k)) {
                continue;
            }
            if let Ok(data) = sys.read_file(&path) {
                let mut trimmed = data.as_slice();
                while trimmed.last() == Some(&b'\n') {
                    trimmed = &trimmed[..trimmed.len() - 1];
                }
                if !values_only {
                    out.extend_from_slice(&k);
                    if !names_only {
                        out.extend_from_slice(b" = ");
                    }
                }
                if !names_only {
                    out.extend_from_slice(trimmed);
                }
                if !binary_mode {
                    out.push(b'\n');
                }
            }
        }
    }

    for key in keys {
        if let Some(eq) = key.iter().position(|&b| b == b'=') {
            let k = trim_ascii(&key[..eq]);
            let v = trim_ascii(&key[eq + 1..]);
            apply_setting(sys, k, v, &mut out, &mut rc);
            continue;
        }
        if write_mode {
            let mut msg = b"sysctl: \"".to_vec();
            msg.extend_from_slice(key);
            msg.extend_from_slice(b"\" must be of the form name=value\n");
            emit_stderr(sys, &msg);
            rc = 1;
            continue;
        }
        if regex.as_ref().is_some_and(|r| !r.has_match(key)) {
            continue;
        }
        let path = sysctl_key_to_path(key);
        if !sysctl_is_proc_path(&path) {
            let mut msg = b"sysctl: Path is not under /proc/sys/: ".to_vec();
            msg.extend_from_slice(&path);
            msg.push(b'\n');
            emit_stderr(sys, &msg);
            rc = 1;
            continue;
        }
        let outname = sysctl_slashdot(key, b'/', b'.');
        if sys.read_dir(&path).is_ok() {
            let mut sub_entries = Vec::new();
            collect_proc_sys_keys(sys, &path, &outname, &mut sub_entries);
            for (sk, spath) in sub_entries {
                if regex.as_ref().is_some_and(|r| !r.has_match(&sk)) {
                    continue;
                }
                match sys.read_file(&spath) {
                    Ok(data) => {
                        if !values_only {
                            out.extend_from_slice(&sk);
                            if !names_only {
                                out.extend_from_slice(b" = ");
                            }
                        }
                        if !names_only {
                            let mut trimmed = data.as_slice();
                            while trimmed.last() == Some(&b'\n') {
                                trimmed = &trimmed[..trimmed.len() - 1];
                            }
                            out.extend_from_slice(trimmed);
                        }
                        if !binary_mode {
                            out.push(b'\n');
                        }
                    }
                    Err(e) => {
                        if e == 13 {
                            let mut msg = b"sysctl: permission denied on key '".to_vec();
                            msg.extend_from_slice(&sk);
                            msg.extend_from_slice(b"'\n");
                            emit_stderr(sys, &msg);
                            rc = 1;
                        }
                    }
                }
            }
            continue;
        }
        match sys.read_file(&path) {
            Ok(data) => {
                if !values_only {
                    out.extend_from_slice(&outname);
                    if !names_only {
                        out.extend_from_slice(b" = ");
                    }
                }
                if !names_only {
                    let mut trimmed = data.as_slice();
                    while trimmed.last() == Some(&b'\n') {
                        trimmed = &trimmed[..trimmed.len() - 1];
                    }
                    out.extend_from_slice(trimmed);
                }
                if !binary_mode {
                    out.push(b'\n');
                }
            }
            Err(e) => {
                if e == 13 {
                    let mut msg = b"sysctl: permission denied on key '".to_vec();
                    msg.extend_from_slice(&outname);
                    msg.extend_from_slice(b"'\n");
                    emit_stderr(sys, &msg);
                    rc = 1;
                } else if !ignore_err {
                    let mut msg = b"sysctl: cannot stat ".to_vec();
                    msg.extend_from_slice(&path);
                    msg.extend_from_slice(b": ");
                    append_strerror(&mut msg, e);
                    msg.push(b'\n');
                    emit_stderr(sys, &msg);
                    rc = 1;
                }
            }
        }
    }
    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }
    }
    rc
}

// ============================================================================
// uptime
// ============================================================================

fn read_btime_unix(sys: &dyn Sys) -> Option<i64> {
    if let Ok(raw) = sys.read_file(b"/proc/stat") {
        for line in raw.split(|&b| b == b'\n') {
            if let Some(rest) = line.strip_prefix(b"btime ") {
                let trimmed = rest.split(|&b| b == b' ').next().unwrap_or(rest);
                if let Ok(v) = core::str::from_utf8(trimmed).ok()?.parse::<i64>() {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn format_pretty_uptime(up_secs: i64) -> Vec<u8> {
    let mins_total = up_secs.max(0) / 60;
    let weeks = mins_total / (7 * 24 * 60);
    let days = (mins_total / (24 * 60)) % 7;
    let hours = (mins_total / 60) % 24;
    let mins = mins_total % 60;
    let mut parts: Vec<Vec<u8>> = Vec::new();
    if weeks > 0 {
        parts.push(format!("{weeks} {}", if weeks == 1 { "week" } else { "weeks" }).into_bytes());
    }
    if days > 0 {
        parts.push(format!("{days} {}", if days == 1 { "day" } else { "days" }).into_bytes());
    }
    if hours > 0 {
        parts.push(format!("{hours} {}", if hours == 1 { "hour" } else { "hours" }).into_bytes());
    }
    if mins > 0 || parts.is_empty() {
        parts.push(format!("{mins} {}", if mins == 1 { "minute" } else { "minutes" }).into_bytes());
    }
    let mut out = b"up ".to_vec();
    for (idx, p) in parts.iter().enumerate() {
        if idx > 0 {
            out.extend_from_slice(b", ");
        }
        out.extend_from_slice(p);
    }
    out.push(b'\n');
    out
}

fn run_uptime(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let since = args.iter().any(|&a| a == b"-s" || a == b"--since");
    let pretty = args.iter().any(|&a| a == b"-p" || a == b"--pretty");
    let raw = args.iter().any(|&a| a == b"-r" || a == b"--raw");
    let now = sys.clock_realtime_sec().unwrap_or(0);
    let up_secs: i64 = sys
        .read_file(b"/proc/uptime")
        .ok()
        .and_then(|d| parse_proc_uptime_secs(&d))
        .unwrap_or(0);
    let users = count_active_users(sys);

    if since {
        let btime = read_btime_unix(sys).unwrap_or_else(|| now.saturating_sub(up_secs));
        let (y, mo, day, h, mi, s) = unix_to_ymd_hms_utc(btime);
        let msg = format!("{y:04}-{mo:02}-{day:02} {h:02}:{mi:02}:{s:02}\n");
        return match write_stdout_checked(sys, prog, msg.as_bytes(), 1) {
            Ok(()) => 0,
            Err(c) => c,
        };
    }
    if pretty {
        let msg = format_pretty_uptime(up_secs);
        return match write_stdout_checked(sys, prog, &msg, 1) {
            Ok(()) => 0,
            Err(c) => c,
        };
    }
    if raw {
        let avgs = sys
            .read_file(b"/proc/loadavg")
            .ok()
            .and_then(|b| parse_proc_loadavg(&b))
            .unwrap_or([0, 0, 0]);
        let msg = format!(
            "{now} {up_secs}.00 {users} {}.{:02} {}.{:02} {}.{:02}\n",
            avgs[0] / 100,
            avgs[0] % 100,
            avgs[1] / 100,
            avgs[1] % 100,
            avgs[2] / 100,
            avgs[2] % 100
        );
        return match write_stdout_checked(sys, prog, msg.as_bytes(), 1) {
            Ok(()) => 0,
            Err(c) => c,
        };
    }
    let msg = format_uptime_line(sys, b"", users);
    match write_stdout_checked(sys, prog, &msg, 1) {
        Ok(()) => 0,
        Err(c) => c,
    }
}

// ============================================================================
// free
// ============================================================================

#[derive(Clone, Copy)]
enum FreeUnit {
    Bytes,
    Kibi,
    Mebi,
    Gibi,
    Tebi,
    Pebi,
    Kilo,
    Mega,
    Giga,
    Tera,
    Peta,
    Human,
}

fn free_scale_val(kb: u64, unit: FreeUnit, si: bool) -> Vec<u8> {
    let bytes = kb.saturating_mul(1024);
    let base: u64 = if si { 1000 } else { 1024 };
    match unit {
        FreeUnit::Bytes => format!("{bytes}").into_bytes(),
        FreeUnit::Kibi => format!("{}", bytes / base).into_bytes(),
        FreeUnit::Mebi => format!("{}", bytes / (base * base)).into_bytes(),
        FreeUnit::Gibi => format!("{}", bytes / (base * base * base)).into_bytes(),
        FreeUnit::Tebi => format!("{}", bytes / (base * base * base * base)).into_bytes(),
        FreeUnit::Pebi => format!("{}", bytes / (base * base * base * base * base)).into_bytes(),
        FreeUnit::Kilo => format!("{}", bytes / 1000).into_bytes(),
        FreeUnit::Mega => format!("{}", bytes / 1_000_000).into_bytes(),
        FreeUnit::Giga => format!("{}", bytes / 1_000_000_000).into_bytes(),
        FreeUnit::Tera => format!("{}", bytes / 1_000_000_000_000).into_bytes(),
        FreeUnit::Peta => format!("{}", bytes / 1_000_000_000_000_000).into_bytes(),
        FreeUnit::Human => format_human_bytes(bytes, si),
    }
}

fn run_free(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut unit = FreeUnit::Kibi;
    let mut si = false;
    let mut wide = false;
    let mut lohi = false;
    let mut one_line = false;
    let mut total_line = false;
    let mut committed = false;
    let mut delay: Option<(u64, u32)> = None;
    let mut count: Option<u64> = None;

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        match a {
            b"-b" | b"--bytes" => unit = FreeUnit::Bytes,
            b"-k" | b"--kibi" => unit = FreeUnit::Kibi,
            b"-m" | b"--mebi" => unit = FreeUnit::Mebi,
            b"-g" | b"--gibi" => unit = FreeUnit::Gibi,
            b"--tebi" => unit = FreeUnit::Tebi,
            b"--pebi" => unit = FreeUnit::Pebi,
            b"--kilo" => {
                unit = FreeUnit::Kilo;
                si = true;
            }
            b"--mega" => {
                unit = FreeUnit::Mega;
                si = true;
            }
            b"--giga" => {
                unit = FreeUnit::Giga;
                si = true;
            }
            b"--tera" => {
                unit = FreeUnit::Tera;
                si = true;
            }
            b"--peta" => {
                unit = FreeUnit::Peta;
                si = true;
            }
            b"-h" | b"--human" => unit = FreeUnit::Human,
            b"--si" => si = true,
            b"-w" | b"--wide" => wide = true,
            b"-l" | b"--lohi" => lohi = true,
            b"-L" | b"--line" => one_line = true,
            b"-t" | b"--total" => total_line = true,
            b"-v" | b"--committed" => committed = true,
            b"-s" | b"--seconds" => {
                i += 1;
                if i < args.len() {
                    delay = parse_delay_secs_nsecs(args[i]);
                }
            }
            b"-c" | b"--count" => {
                i += 1;
                if i >= args.len() {
                    emit_stderr(sys, b"free: option requires an argument -- 'c'\n");
                    return 1;
                }
                let raw_c = args[i];
                let Some(n) = parse_i64_ascii(raw_c) else {
                    let mut msg = b"free: failed to parse count argument: '".to_vec();
                    msg.extend_from_slice(raw_c);
                    msg.extend_from_slice(b"'\n");
                    emit_stderr(sys, &msg);
                    return 1;
                };
                if n < 1 {
                    let mut msg = b"free: failed to parse count argument: '".to_vec();
                    msg.extend_from_slice(raw_c);
                    msg.extend_from_slice(b"': Numerical result out of range\n");
                    emit_stderr(sys, &msg);
                    return 1;
                }
                count = Some(n as u64);
            }
            _ if a.starts_with(b"--count=") || (a.starts_with(b"-c") && a.len() > 2) => {
                let raw_c = a.strip_prefix(b"--count=").unwrap_or(&a[2..]);
                let Some(n) = parse_i64_ascii(raw_c) else {
                    let mut msg = b"free: failed to parse count argument: '".to_vec();
                    msg.extend_from_slice(raw_c);
                    msg.extend_from_slice(b"'\n");
                    emit_stderr(sys, &msg);
                    return 1;
                };
                if n < 1 {
                    let mut msg = b"free: failed to parse count argument: '".to_vec();
                    msg.extend_from_slice(raw_c);
                    msg.extend_from_slice(b"': Numerical result out of range\n");
                    emit_stderr(sys, &msg);
                    return 1;
                }
                count = Some(n as u64);
            }
            _ => {}
        }
        i += 1;
    }

    let max_iters = match (delay, count) {
        (_, Some(c)) => c.max(1),
        (Some(_), None) => if sys.is_tty(1) { u64::MAX } else { 1 },
        (None, None) => 1,
    };

    for iter in 0..max_iters {
        let meminfo = sys.read_file(b"/proc/meminfo").unwrap_or_default();
        let total = parse_meminfo_kb(&meminfo, b"MemTotal:");
        let free = parse_meminfo_kb(&meminfo, b"MemFree:");
        let avail = parse_meminfo_kb(&meminfo, b"MemAvailable:");
        let buffers = parse_meminfo_kb(&meminfo, b"Buffers:");
        let cached = parse_meminfo_kb(&meminfo, b"Cached:");
        let sreclaim = parse_meminfo_kb(&meminfo, b"SReclaimable:");
        let shared = parse_meminfo_kb(&meminfo, b"Shmem:");
        let sw_total = parse_meminfo_kb(&meminfo, b"SwapTotal:");
        let sw_free = parse_meminfo_kb(&meminfo, b"SwapFree:");
        let cache_all = cached + sreclaim;
        let buff_cache = buffers + cache_all;
        let used = total.saturating_sub(avail.max(free));
        let sw_used = sw_total.saturating_sub(sw_free);

        let fmt = |kb: u64| -> Vec<u8> { free_scale_val(kb, unit, si) };
        let mut out = Vec::new();
        if one_line {
            out.extend_from_slice(b"SwapUse ");
            append_padded_bytes(&mut out, &fmt(sw_used), 11, true);
            out.extend_from_slice(b" CachUse ");
            append_padded_bytes(&mut out, &fmt(buff_cache), 11, true);
            out.extend_from_slice(b"  MemUse ");
            append_padded_bytes(&mut out, &fmt(used), 11, true);
            out.extend_from_slice(b" MemFree ");
            append_padded_bytes(&mut out, &fmt(free), 11, true);
            out.extend_from_slice(b" \n");
        } else {
            if wide {
                out.extend_from_slice(
                    b"               total        used        free      shared     buffers       cache   available\n",
                );
            } else {
                out.extend_from_slice(
                    b"               total        used        free      shared  buff/cache   available\n",
                );
            }
            out.extend_from_slice(b"Mem:    ");
            for v in if wide {
                alloc::vec![total, used, free, shared, buffers, cache_all, avail]
            } else {
                alloc::vec![total, used, free, shared, buff_cache, avail]
            } {
                append_padded_bytes(&mut out, &fmt(v), 12, true);
            }
            out.push(b'\n');

            if lohi {
                let low_tot = parse_meminfo_kb(&meminfo, b"LowTotal:");
                let low_free = parse_meminfo_kb(&meminfo, b"LowFree:");
                let low_tot = if low_tot == 0 { total } else { low_tot };
                let low_free = if low_free == 0 { free } else { low_free };
                let high_tot = parse_meminfo_kb(&meminfo, b"HighTotal:");
                let high_free = parse_meminfo_kb(&meminfo, b"HighFree:");
                out.extend_from_slice(b"Low:    ");
                append_padded_bytes(&mut out, &fmt(low_tot), 12, true);
                append_padded_bytes(&mut out, &fmt(low_tot.saturating_sub(low_free)), 12, true);
                append_padded_bytes(&mut out, &fmt(low_free), 12, true);
                out.push(b'\n');
                out.extend_from_slice(b"High:   ");
                append_padded_bytes(&mut out, &fmt(high_tot), 12, true);
                append_padded_bytes(&mut out, &fmt(high_tot.saturating_sub(high_free)), 12, true);
                append_padded_bytes(&mut out, &fmt(high_free), 12, true);
                out.push(b'\n');
            }

            out.extend_from_slice(b"Swap:   ");
            for v in [sw_total, sw_used, sw_free] {
                append_padded_bytes(&mut out, &fmt(v), 12, true);
            }
            out.push(b'\n');

            if total_line {
                out.extend_from_slice(b"Total:  ");
                for v in [total + sw_total, used + sw_used, free + sw_free] {
                    append_padded_bytes(&mut out, &fmt(v), 12, true);
                }
                out.push(b'\n');
            }

            if committed {
                let lim = parse_meminfo_kb(&meminfo, b"CommitLimit:");
                let cas = parse_meminfo_kb(&meminfo, b"Committed_AS:");
                out.extend_from_slice(b"Comm:   ");
                for v in [lim, cas, lim.saturating_sub(cas)] {
                    append_padded_bytes(&mut out, &fmt(v), 12, true);
                }
                out.push(b'\n');
            }
        }

        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }
        if iter + 1 < max_iters {
            if let Some((sec, nsec)) = delay {
                let _ = sys.nanosleep(sec, nsec);
            }
            if check_interactive_quit(sys) {
                break;
            }
        }
    }
    0
}

// ============================================================================
// watch
// ============================================================================

fn run_watch(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut cmd_args = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if a == b"--" {
            cmd_args.extend_from_slice(&args[i + 1..]);
            break;
        }
        if matches!(a, b"-n" | b"--interval" | b"-d" | b"--differences" | b"-q" | b"--equexit" | b"-s" | b"--shotsdir")
            && i + 1 < args.len()
        {
            i += 2;
            continue;
        }
        if a.starts_with(b"-") && cmd_args.is_empty() {
            i += 1;
            continue;
        }
        cmd_args.extend_from_slice(&args[i..]);
        break;
    }
    if cmd_args.is_empty() {
        if let Some(rep) = lookup_help(prog) {
            return emit_catalog(sys, prog, rep);
        }
        return 1;
    }
    sys.execvp(cmd_args[0], &cmd_args)
}

// ============================================================================
// vmstat
// ============================================================================

#[derive(Clone, Default)]
struct VmstatCounters {
    pswpin: u64,
    pswpout: u64,
    pgpgin: u64,
    pgpgout: u64,
}

fn read_vmstat_counters(sys: &dyn Sys) -> VmstatCounters {
    let mut vc = VmstatCounters::default();
    let Ok(raw) = sys.read_file(b"/proc/vmstat") else {
        return vc;
    };
    for line in raw.split(|&b| b == b'\n') {
        if let Some(rest) = line.strip_prefix(b"pswpin ") {
            vc.pswpin = parse_u64_ascii(trim_ascii(rest)).unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix(b"pswpout ") {
            vc.pswpout = parse_u64_ascii(trim_ascii(rest)).unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix(b"pgpgin ") {
            vc.pgpgin = parse_u64_ascii(trim_ascii(rest)).unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix(b"pgpgout ") {
            vc.pgpgout = parse_u64_ascii(trim_ascii(rest)).unwrap_or(0);
        }
    }
    vc
}

#[derive(Clone)]
struct DiskStatEntry {
    _major: u32,
    _minor: u32,
    name: Vec<u8>,
    rd_ios: u64,
    rd_merges: u64,
    rd_sectors: u64,
    rd_ticks: u64,
    wr_ios: u64,
    wr_merges: u64,
    wr_sectors: u64,
    wr_ticks: u64,
    in_flight: u64,
    io_ticks: u64,
}

fn parse_diskstats(raw: &[u8]) -> Vec<DiskStatEntry> {
    let mut out = Vec::new();
    for line in raw.split(|&b| b == b'\n') {
        let parts: Vec<&[u8]> = line
            .split(|&b| b == b' ' || b == b'\t')
            .filter(|s| !s.is_empty())
            .collect();
        if parts.len() < 13 {
            continue;
        }
        let major = parse_u32_ascii(parts[0]).unwrap_or(0);
        let minor = parse_u32_ascii(parts[1]).unwrap_or(0);
        let name = parts[2].to_vec();
        let rd_ios = parse_u64_ascii(parts[3]).unwrap_or(0);
        let rd_merges = parse_u64_ascii(parts[4]).unwrap_or(0);
        let rd_sectors = parse_u64_ascii(parts[5]).unwrap_or(0);
        let rd_ticks = parse_u64_ascii(parts[6]).unwrap_or(0);
        let wr_ios = parse_u64_ascii(parts[7]).unwrap_or(0);
        let wr_merges = parse_u64_ascii(parts[8]).unwrap_or(0);
        let wr_sectors = parse_u64_ascii(parts[9]).unwrap_or(0);
        let wr_ticks = parse_u64_ascii(parts[10]).unwrap_or(0);
        let in_flight = parse_u64_ascii(parts[11]).unwrap_or(0);
        let io_ticks = parse_u64_ascii(parts[12]).unwrap_or(0);
        out.push(DiskStatEntry {
            _major: major,
            _minor: minor,
            name,
            rd_ios,
            rd_merges,
            rd_sectors,
            rd_ticks,
            wr_ios,
            wr_merges,
            wr_sectors,
            wr_ticks,
            in_flight,
            io_ticks,
        });
    }
    out
}

#[derive(Clone)]
struct SlabEntry {
    name: Vec<u8>,
    active_objs: u64,
    num_objs: u64,
    objsize: u64,
    objperslab: u64,
    pagesperslab: u64,
    active_slabs: u64,
    num_slabs: u64,
    cache_size_kb: u64,
    use_pct: u64,
}

fn parse_slabinfo(raw: &[u8], page_size: u64) -> Vec<SlabEntry> {
    let mut out = Vec::new();
    let page_kb = (page_size / 1024).max(4);
    for line in raw.split(|&b| b == b'\n') {
        let t = trim_ascii(line);
        if t.is_empty() || t.starts_with(b"slabinfo") || t.starts_with(b"#") {
            continue;
        }
        let parts: Vec<&[u8]> = t.split(|&b| b == b' ' || b == b'\t').filter(|s| !s.is_empty()).collect();
        if parts.len() < 6 {
            continue;
        }
        let name = parts[0].to_vec();
        let active_objs = parse_u64_ascii(parts[1]).unwrap_or(0);
        let num_objs = parse_u64_ascii(parts[2]).unwrap_or(0);
        let objsize = parse_u64_ascii(parts[3]).unwrap_or(0);
        let objperslab = parse_u64_ascii(parts[4]).unwrap_or(0);
        let pagesperslab = parse_u64_ascii(parts[5]).unwrap_or(0);
        let mut active_slabs = 0u64;
        let mut num_slabs = 0u64;
        if let Some(sd_idx) = parts.iter().position(|&p| p == b"slabdata") {
            active_slabs = parts.get(sd_idx + 1).and_then(|p| parse_u64_ascii(p)).unwrap_or(0);
            num_slabs = parts.get(sd_idx + 2).and_then(|p| parse_u64_ascii(p)).unwrap_or(0);
        }
        let cache_size_kb = num_slabs * pagesperslab * page_kb;
        let use_pct = if num_objs > 0 { (active_objs * 100) / num_objs } else { 0 };
        out.push(SlabEntry {
            name,
            active_objs,
            num_objs,
            objsize,
            objperslab,
            pagesperslab,
            active_slabs,
            num_slabs,
            cache_size_kb,
            use_pct,
        });
    }
    out
}

fn vmstat_scale_kb(kb: u64, unit: u8) -> u64 {
    match unit {
        b'k' => (kb.saturating_mul(1024)) / 1000,
        b'm' => (kb.saturating_mul(1024)) / 1_000_000,
        b'M' => kb / 1024,
        _ => kb,
    }
}

fn format_timestamp_utc(now: i64) -> Vec<u8> {
    let (y, mo, d, h, mi, s) = unix_to_ymd_hms_utc(now);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}").into_bytes()
}

fn run_vmstat(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut active_mode = false;
    let mut forks_mode = false;
    let mut slab_mode = false;
    let mut one_header = false;
    let mut stats_mode = false;
    let mut disk_mode = false;
    let mut disk_sum = false;
    let mut partition: Option<&[u8]> = None;
    let mut unit: u8 = b'K';
    let mut timestamp = false;
    let mut wide = false;
    let mut no_first = false;
    let mut positional: Vec<&[u8]> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if a == b"--" {
            positional.extend_from_slice(&args[i + 1..]);
            break;
        }
        match a {
            b"-a" | b"--active" => active_mode = true,
            b"-f" | b"--forks" => forks_mode = true,
            b"-m" | b"--slabs" => slab_mode = true,
            b"-n" | b"--one-header" => one_header = true,
            b"-s" | b"--stats" => stats_mode = true,
            b"-d" | b"--disk" => disk_mode = true,
            b"-D" | b"--disk-sum" => disk_sum = true,
            b"-w" | b"--wide" => wide = true,
            b"-t" | b"--timestamp" => timestamp = true,
            b"-y" | b"--no-first" => no_first = true,
            b"-p" | b"--partition" => {
                i += 1;
                if i >= args.len() {
                    emit_stderr(sys, b"vmstat: option requires an argument -- 'p'\n");
                    return 1;
                }
                partition = Some(args[i]);
            }
            b"-S" | b"--unit" => {
                i += 1;
                if i >= args.len() {
                    emit_stderr(sys, b"vmstat: option requires an argument -- 'S'\n");
                    return 1;
                }
                let u = args[i].first().copied().unwrap_or(0);
                if !matches!(u, b'k' | b'K' | b'm' | b'M') {
                    emit_stderr(sys, b"vmstat: -S requires k, K, m or M (default is KiB)\n");
                    return 1;
                }
                unit = u;
            }
            _ if a.starts_with(b"-S") && a.len() == 3 => {
                let u = a[2];
                if !matches!(u, b'k' | b'K' | b'm' | b'M') {
                    emit_stderr(sys, b"vmstat: -S requires k, K, m or M (default is KiB)\n");
                    return 1;
                }
                unit = u;
            }
            _ if !a.starts_with(b"-") => positional.push(a),
            _ => {
                // Combined short flags like -wt or -an
                if !a.starts_with(b"--") {
                    for &ch in &a[1..] {
                        match ch {
                            b'a' => active_mode = true,
                            b'f' => forks_mode = true,
                            b'm' => slab_mode = true,
                            b'n' => one_header = true,
                            b's' => stats_mode = true,
                            b'd' => disk_mode = true,
                            b'D' => disk_sum = true,
                            b'w' => wide = true,
                            b't' => timestamp = true,
                            b'y' => no_first = true,
                            _ => {
                                let msg = format!("vmstat: invalid option -- '{}'\n", ch as char);
                                emit_stderr(sys, msg.as_bytes());
                                return 1;
                            }
                        }
                    }
                }
            }
        }
        i += 1;
    }

    if forks_mode {
        let gs = read_global_proc_stat(sys);
        let msg = format!("{:>13} forks\n", gs.processes);
        return match write_stdout_checked(sys, prog, msg.as_bytes(), 1) {
            Ok(()) => 0,
            Err(c) => c,
        };
    }

    if slab_mode {
        let raw = sys.read_file(b"/proc/slabinfo").unwrap_or_default();
        let slabs = parse_slabinfo(&raw, sys.page_size().max(4096) as u64);
        let mut out = b"Cache                       Num  Total   Size  Pages\n".to_vec();
        for s in slabs {
            let name_s = core::str::from_utf8(&s.name).unwrap_or("");
            out.extend_from_slice(
                format!(
                    "{name_s:<24} {:>6} {:>6} {:>6} {:>6}\n",
                    s.active_objs, s.num_objs, s.objsize, s.pagesperslab
                )
                .as_bytes(),
            );
        }
        return match write_stdout_checked(sys, prog, &out, 1) {
            Ok(()) => 0,
            Err(c) => c,
        };
    }

    if stats_mode {
        let meminfo = sys.read_file(b"/proc/meminfo").unwrap_or_default();
        let gs = read_global_proc_stat(sys);
        let vc = read_vmstat_counters(sys);
        let total = parse_meminfo_kb(&meminfo, b"MemTotal:");
        let free = parse_meminfo_kb(&meminfo, b"MemFree:");
        let avail = parse_meminfo_kb(&meminfo, b"MemAvailable:");
        let active = parse_meminfo_kb(&meminfo, b"Active:");
        let inactive = parse_meminfo_kb(&meminfo, b"Inactive:");
        let buffers = parse_meminfo_kb(&meminfo, b"Buffers:");
        let cached = parse_meminfo_kb(&meminfo, b"Cached:") + parse_meminfo_kb(&meminfo, b"SReclaimable:");
        let sw_total = parse_meminfo_kb(&meminfo, b"SwapTotal:");
        let sw_free = parse_meminfo_kb(&meminfo, b"SwapFree:");
        let used = total.saturating_sub(avail.max(free));
        let sw_used = sw_total.saturating_sub(sw_free);
        let u_char = unit as char;
        let sc = |v: u64| vmstat_scale_kb(v, unit);
        let mut out = Vec::new();
        for (val, label) in [
            (sc(total), format!("{u_char} total memory")),
            (sc(used), format!("{u_char} used memory")),
            (sc(active), format!("{u_char} active memory")),
            (sc(inactive), format!("{u_char} inactive memory")),
            (sc(free), format!("{u_char} free memory")),
            (sc(buffers), format!("{u_char} buffer memory")),
            (sc(cached), format!("{u_char} swap cache")),
            (sc(sw_total), format!("{u_char} total swap")),
            (sc(sw_used), format!("{u_char} used swap")),
            (sc(sw_free), format!("{u_char} free swap")),
        ] {
            out.extend_from_slice(format!("{val:>13} {label}\n").as_bytes());
        }
        for (val, label) in [
            (gs.total_cpu.non_guest_user(), "non-nice user cpu ticks"),
            (gs.total_cpu.non_guest_nice(), "nice user cpu ticks"),
            (gs.total_cpu.sys, "system cpu ticks"),
            (gs.total_cpu.idle, "idle cpu ticks"),
            (gs.total_cpu.iowait, "IO-wait cpu ticks"),
            (gs.total_cpu.irq, "IRQ cpu ticks"),
            (gs.total_cpu.softirq, "softirq cpu ticks"),
            (gs.total_cpu.steal, "stolen cpu ticks"),
            (gs.total_cpu.guest, "non-nice guest cpu ticks"),
            (gs.total_cpu.guest_nice, "nice guest cpu ticks"),
            (vc.pgpgin, "pages paged in"),
            (vc.pgpgout, "pages paged out"),
            (vc.pswpin, "pages swapped in"),
            (vc.pswpout, "pages swapped out"),
            (gs.intr, "interrupts"),
            (gs.ctxt, "CPU context switches"),
            (gs.btime, "boot time"),
            (gs.processes, "forks"),
        ] {
            out.extend_from_slice(format!("{val:>13} {label}\n").as_bytes());
        }
        return match write_stdout_checked(sys, prog, &out, 1) {
            Ok(()) => 0,
            Err(c) => c,
        };
    }

    if disk_sum {
        let raw = sys.read_file(b"/proc/diskstats").unwrap_or_default();
        let disks = parse_diskstats(&raw);
        let mut nr_disks = 0u64;
        let mut nr_parts = 0u64;
        let mut rd_ios = 0u64;
        let mut rd_merges = 0u64;
        let mut rd_sectors = 0u64;
        let mut rd_ticks = 0u64;
        let mut wr_ios = 0u64;
        let mut wr_merges = 0u64;
        let mut wr_sectors = 0u64;
        let mut wr_ticks = 0u64;
        let mut in_flight = 0u64;
        let mut io_ticks = 0u64;
        for d in disks {
            let is_part = d.name.last().is_some_and(|b| b.is_ascii_digit())
                && !d.name.starts_with(b"loop")
                && !d.name.starts_with(b"ram");
            if is_part {
                nr_parts += 1;
            } else {
                nr_disks += 1;
                rd_ios += d.rd_ios;
                rd_merges += d.rd_merges;
                rd_sectors += d.rd_sectors;
                rd_ticks += d.rd_ticks;
                wr_ios += d.wr_ios;
                wr_merges += d.wr_merges;
                wr_sectors += d.wr_sectors;
                wr_ticks += d.wr_ticks;
                in_flight += d.in_flight;
                io_ticks += d.io_ticks;
            }
        }
        let msg = format!(
            "{nr_disks:>13} disks\n\
             {nr_parts:>13} partitions\n\
             {rd_ios:>13} total reads\n\
             {rd_merges:>13} merged reads\n\
             {rd_sectors:>13} read sectors\n\
             {rd_ticks:>13} milli reading\n\
             {wr_ios:>13} writes\n\
             {wr_merges:>13} merged writes\n\
             {wr_sectors:>13} written sectors\n\
             {wr_ticks:>13} milli writing\n\
             {in_flight:>13} inprogress IO\n\
             {:>13} milli spent IO\n",
            io_ticks / 1000
        );
        return match write_stdout_checked(sys, prog, msg.as_bytes(), 1) {
            Ok(()) => 0,
            Err(c) => c,
        };
    }

    if let Some(part) = partition {
        let short = part.strip_prefix(b"/dev/").unwrap_or(part);
        let raw = sys.read_file(b"/proc/diskstats").unwrap_or_default();
        let disks = parse_diskstats(&raw);
        let Some(found) = disks.into_iter().find(|d| d.name.as_slice() == short) else {
            emit_stderr(sys, b"vmstat: partition not found\n");
            return 1;
        };
        let p_str = core::str::from_utf8(short).unwrap_or("");
        let msg = format!(
            "{p_str:<10}   reads   read sectors  writes    requested writes\n\
             {:>18} {:>14} {:>7} {:>19}\n",
            found.rd_ios, found.rd_sectors, found.wr_ios, found.wr_sectors
        );
        return match write_stdout_checked(sys, prog, msg.as_bytes(), 1) {
            Ok(()) => 0,
            Err(c) => c,
        };
    }

    let delay_val: Option<i64> = if let Some(&d_arg) = positional.first() {
        let Some(d) = parse_i64_ascii(d_arg) else {
            emit_stderr(sys, b"vmstat: invalid delay\n");
            return 1;
        };
        if d <= 0 {
            emit_stderr(sys, b"vmstat: delay must be positive integer\n");
            return 1;
        }
        Some(d)
    } else {
        None
    };

    let count_val: i64 = if let Some(&c_arg) = positional.get(1) {
        let Some(c) = parse_i64_ascii(c_arg) else {
            emit_stderr(sys, b"vmstat: invalid count\n");
            return 1;
        };
        if c <= 0 {
            return 0;
        }
        c
    } else if delay_val.is_some() {
        -1
    } else {
        1
    };

    if disk_mode {
        let mut iter = 0i64;
        let mut printed_header = false;
        loop {
            let mut out = Vec::new();
            if !printed_header || !one_header {
                if wide {
                    out.extend_from_slice(
                        b"disk- ------------reads------------ ------------writes----------- -----IO------\n",
                    );
                    out.extend_from_slice(
                        b"       total merged sectors      ms  total merged sectors      ms    cur    sec\n",
                    );
                } else {
                    out.extend_from_slice(
                        b"disk- ------------reads------------ ------------writes----------- -----IO------\n",
                    );
                    out.extend_from_slice(
                        b"       total merged sectors      ms  total merged sectors      ms    cur    sec\n",
                    );
                }
                printed_header = true;
            }
            let raw = sys.read_file(b"/proc/diskstats").unwrap_or_default();
            for d in parse_diskstats(&raw) {
                let dname = core::str::from_utf8(&d.name).unwrap_or("");
                out.extend_from_slice(
                    format!(
                        "{dname:<5} {:>6} {:>6} {:>7} {:>7} {:>6} {:>6} {:>7} {:>7} {:>6} {:>6}",
                        d.rd_ios,
                        d.rd_merges,
                        d.rd_sectors,
                        d.rd_ticks,
                        d.wr_ios,
                        d.wr_merges,
                        d.wr_sectors,
                        d.wr_ticks,
                        d.in_flight,
                        d.io_ticks / 1000
                    )
                    .as_bytes(),
                );
                if timestamp {
                    out.push(b' ');
                    out.extend_from_slice(&format_timestamp_utc(sys.clock_realtime_sec().unwrap_or(0)));
                }
                out.push(b'\n');
            }
            if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
                return c;
            }
            iter += 1;
            if count_val > 0 && iter >= count_val {
                break;
            }
            if let Some(d) = delay_val {
                let _ = sys.nanosleep(d as u64, 0);
            } else {
                break;
            }
            if count_val < 0 && !sys.is_tty(1) {
                break;
            }
        }
        return 0;
    }

    let page_kb = (sys.page_size().max(4096) / 1024) as u64;
    let mut prev_gs: Option<GlobalProcStat> = None;
    let mut prev_vc: Option<VmstatCounters> = None;
    let mut iter = 0i64;
    let mut printed_header = false;
    let total_iterations = if no_first && delay_val.is_some() && count_val > 0 {
        count_val + 1
    } else {
        count_val
    };

    loop {
        let gs = read_global_proc_stat(sys);
        let vc = read_vmstat_counters(sys);
        let meminfo = sys.read_file(b"/proc/meminfo").unwrap_or_default();

        let skip_print = no_first && delay_val.is_some() && iter == 0;
        if !skip_print {
            let mut out = Vec::new();
            if !printed_header || (!one_header && iter % 22 == 0) {
                if wide {
                    out.extend_from_slice(
                        b"procs -----------------------memory---------------------- ---swap-- -----io---- -system-- --------cpu--------",
                    );
                } else {
                    out.extend_from_slice(
                        b"procs -----------memory---------- ---swap-- -----io---- -system-- -------cpu-------",
                    );
                }
                if timestamp {
                    out.extend_from_slice(b" -----timestamp-----");
                }
                out.push(b'\n');

                let (c5, c6) = if active_mode { ("inact", "active") } else { ("buff", "cache") };
                if wide {
                    out.extend_from_slice(
                        format!(
                            " r  b         swpd         free {c5:>12} {c6:>12}   si   so    bi    bo   in   cs  us  sy  id  wa  st  gu"
                        )
                        .as_bytes(),
                    );
                } else {
                    out.extend_from_slice(
                        format!(
                            " r  b   swpd   free {c5:>6} {c6:>6}   si   so    bi    bo   in   cs us sy id wa st gu"
                        )
                        .as_bytes(),
                    );
                }
                if timestamp {
                    out.extend_from_slice(b"           timestamp");
                }
                out.push(b'\n');
                printed_header = true;
            }

            let swpd = vmstat_scale_kb(
                parse_meminfo_kb(&meminfo, b"SwapTotal:").saturating_sub(parse_meminfo_kb(&meminfo, b"SwapFree:")),
                unit,
            );
            let free = vmstat_scale_kb(parse_meminfo_kb(&meminfo, b"MemFree:"), unit);
            let (col5, col6) = if active_mode {
                (
                    vmstat_scale_kb(parse_meminfo_kb(&meminfo, b"Inactive:"), unit),
                    vmstat_scale_kb(parse_meminfo_kb(&meminfo, b"Active:"), unit),
                )
            } else {
                (
                    vmstat_scale_kb(parse_meminfo_kb(&meminfo, b"Buffers:"), unit),
                    vmstat_scale_kb(
                        parse_meminfo_kb(&meminfo, b"Cached:") + parse_meminfo_kb(&meminfo, b"SReclaimable:"),
                        unit,
                    ),
                )
            };

            let (cpu_diff, d_intr, d_ctxt, d_pswpin, d_pswpout, d_pgpgin, d_pgpgout, secs) =
                if let (Some(pgs), Some(pvc), Some(d)) = (&prev_gs, &prev_vc, delay_val) {
                    (
                        gs.total_cpu.delta(&pgs.total_cpu),
                        gs.intr.saturating_sub(pgs.intr),
                        gs.ctxt.saturating_sub(pgs.ctxt),
                        vc.pswpin.saturating_sub(pvc.pswpin),
                        vc.pswpout.saturating_sub(pvc.pswpout),
                        vc.pgpgin.saturating_sub(pvc.pgpgin),
                        vc.pgpgout.saturating_sub(pvc.pgpgout),
                        (d as u64).max(1),
                    )
                } else {
                    let up = sys
                        .read_file(b"/proc/uptime")
                        .ok()
                        .and_then(|d| parse_proc_uptime_secs(&d))
                        .unwrap_or(1)
                        .max(1) as u64;
                    (
                        gs.total_cpu.clone(),
                        gs.intr,
                        gs.ctxt,
                        vc.pswpin,
                        vc.pswpout,
                        vc.pgpgin,
                        vc.pgpgout,
                        up,
                    )
                };

            let tot_ticks = cpu_diff.total_all();
            let (us, sy, id, wa, st_pct, gu) = if tot_ticks == 0 {
                (0, 0, 100, 0, 0, 0)
            } else {
                let pct = |v: u64| (v * 100 + tot_ticks / 2) / tot_ticks;
                (
                    pct(cpu_diff.non_guest_user() + cpu_diff.non_guest_nice()),
                    pct(cpu_diff.sys + cpu_diff.irq + cpu_diff.softirq),
                    pct(cpu_diff.idle),
                    pct(cpu_diff.iowait),
                    pct(cpu_diff.steal),
                    pct(cpu_diff.guest + cpu_diff.guest_nice),
                )
            };

            let si_val = (d_pswpin * page_kb) / secs;
            let so_val = (d_pswpout * page_kb) / secs;
            let bi_val = d_pgpgin / secs;
            let bo_val = d_pgpgout / secs;
            let in_val = d_intr / secs;
            let cs_val = d_ctxt / secs;
            let r_val = gs.procs_running.max(1);
            let b_val = gs.procs_blocked;

            if wide {
                out.extend_from_slice(
                    format!(
                        "{r_val:>2} {b_val:>2} {swpd:>12} {free:>12} {col5:>12} {col6:>12} {si_val:>4} {so_val:>4} {bi_val:>5} {bo_val:>5} {in_val:>4} {cs_val:>4} {us:>3} {sy:>3} {id:>3} {wa:>3} {st_pct:>3} {gu:>3}"
                    )
                    .as_bytes(),
                );
            } else {
                out.extend_from_slice(
                    format!(
                        "{r_val:>2} {b_val:>2} {swpd:>6} {free:>6} {col5:>6} {col6:>6} {si_val:>4} {so_val:>4} {bi_val:>5} {bo_val:>5} {in_val:>4} {cs_val:>4} {us:>2} {sy:>2} {id:>3} {wa:>2} {st_pct:>2} {gu:>2}"
                    )
                    .as_bytes(),
                );
            }
            if timestamp {
                out.push(b' ');
                out.extend_from_slice(&format_timestamp_utc(sys.clock_realtime_sec().unwrap_or(0)));
            }
            out.push(b'\n');

            if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
                return c;
            }
        }

        prev_gs = Some(gs);
        prev_vc = Some(vc);
        iter += 1;
        if total_iterations > 0 && iter >= total_iterations {
            break;
        }
        if let Some(d) = delay_val {
            let _ = sys.nanosleep(d as u64, 0);
        } else {
            break;
        }
        if total_iterations < 0 && check_interactive_quit(sys) {
            break;
        }
    }
    0
}

// ============================================================================
// w
// ============================================================================

fn format_w_duration(secs: u64, old_style: bool, is_idle: bool) -> Vec<u8> {
    if is_idle && old_style && secs < 60 {
        return b"      ".to_vec();
    }
    if secs < 60 {
        format!("{secs}.00s").into_bytes()
    } else if secs < 3600 {
        format!("{}:{:02}", secs / 60, secs % 60).into_bytes()
    } else if secs < 86_400 {
        format!("{}:{:02}m", secs / 3600, (secs % 3600) / 60).into_bytes()
    } else {
        format!("{}days", secs / 86_400).into_bytes()
    }
}

fn format_w_cputime(ticks: u64) -> Vec<u8> {
    let cs = ticks % 100;
    let secs = ticks / 100;
    if secs < 60 {
        format!("{secs}.{cs:02}s").into_bytes()
    } else if secs < 3600 {
        format!("{}:{:02}", secs / 60, secs % 60).into_bytes()
    } else {
        format!("{}:{:02}m", secs / 3600, (secs % 3600) / 60).into_bytes()
    }
}

fn format_w_login_time(login_sec: i64, now_sec: i64) -> Vec<u8> {
    let (y, mo, d, h, m, _) = unix_to_ymd_hms_utc(login_sec);
    if now_sec.saturating_sub(login_sec) >= 86_400 {
        let mon = rustbox_core::utmp::MONTH_ABBR
            .get((mo as usize).saturating_sub(1))
            .copied()
            .unwrap_or(b"Jan");
        let mon_s = core::str::from_utf8(mon).unwrap_or("Jan");
        let yy = y % 100;
        format!("{d:02}{mon_s}{yy:02}").into_bytes()
    } else {
        format!("{h:02}:{m:02}").into_bytes()
    }
}

fn run_w(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut no_header = false;
    let mut no_current = false;
    let mut short_fmt = false;
    let mut show_from = false;
    let mut ip_addr = false;
    let mut old_style = false;
    let mut show_pids = false;
    let mut _terminal_mode = false;
    let mut _container_mode = false;
    let mut user_filter: Option<&[u8]> = None;

    for &a in args {
        if a == b"--" {
            continue;
        }
        match a {
            b"-h" | b"--no-header" => no_header = true,
            b"-u" | b"--no-current" => no_current = true,
            b"-s" | b"--short" => short_fmt = true,
            b"-f" | b"--from" => show_from = !show_from,
            b"-i" | b"--ip-addr" => {
                ip_addr = true;
                show_from = true;
            }
            b"-o" | b"--old-style" => old_style = true,
            b"-p" | b"--pids" => show_pids = true,
            b"-t" | b"--terminal" => _terminal_mode = true,
            b"-c" | b"--container" => _container_mode = true,
            _ if a.starts_with(b"-") && !a.starts_with(b"--") => {
                for &ch in &a[1..] {
                    match ch {
                        b'h' => no_header = true,
                        b'u' => no_current = true,
                        b's' => short_fmt = true,
                        b'f' => show_from = !show_from,
                        b'i' => {
                            ip_addr = true;
                            show_from = true;
                        }
                        b'o' => old_style = true,
                        b'p' => show_pids = true,
                        b't' => _terminal_mode = true,
                        b'c' => _container_mode = true,
                        _ => {}
                    }
                }
            }
            _ if !a.starts_with(b"-") => user_filter = Some(a),
            _ => {}
        }
    }

    let userlen = sys
        .env_var(b"PROCPS_USERLEN")
        .and_then(|v| parse_u32_ascii(&v))
        .unwrap_or(8)
        .clamp(8, 32) as usize;
    let fromlen = sys
        .env_var(b"PROCPS_FROMLEN")
        .and_then(|v| parse_u32_ascii(&v))
        .unwrap_or(16)
        .clamp(8, 48) as usize;

    let all_utmp = read_utmp_entries(sys);
    let active_entries: Vec<UtmpEntry> = all_utmp
        .into_iter()
        .filter(|e| e.ut_type == UTMP_USER_PROCESS && !e.user.is_empty())
        .collect();
    let total_users = active_entries.len();
    let filtered_entries: Vec<UtmpEntry> = active_entries
        .into_iter()
        .filter(|e| user_filter.is_none_or(|uf| e.user.as_slice() == uf))
        .collect();

    let passwd = sys.read_file(b"/etc/passwd").unwrap_or_default();
    let mut procs: Vec<(ProcStatInfo, Option<ProcStatusInfo>)> = Vec::new();
    for pid in read_proc_pids(sys) {
        if let Some(st) = read_proc_stat(sys, pid) {
            let ust = read_proc_status(sys, pid);
            procs.push((st, ust));
        }
    }

    let now = sys.clock_realtime_sec().unwrap_or(0);
    let mut out = Vec::new();
    if !no_header {
        out.extend_from_slice(&format_uptime_line(sys, b"", total_users));
        append_padded_bytes(&mut out, b"USER", userlen, false);
        out.push(b' ');
        append_padded_bytes(&mut out, b"TTY", 8, false);
        out.push(b' ');
        if show_from {
            append_padded_bytes(&mut out, b"FROM", fromlen, false);
            out.push(b' ');
        }
        if short_fmt {
            out.extend_from_slice(b"  IDLE WHAT\n");
        } else {
            out.extend_from_slice(b"LOGIN@   IDLE   JCPU   PCPU WHAT\n");
        }
    }

    for entry in &filtered_entries {
        let line_short = entry.line.strip_prefix(b"/dev/").unwrap_or(&entry.line);
        let expected_uid = lookup_passwd_by_name(&passwd, &entry.user).map(|r| r.uid);

        let mut jcpu_ticks = 0u64;
        let mut best_proc: Option<&ProcStatInfo> = None;
        for (st, ust) in &procs {
            let tty_match = (!line_short.is_empty() && tty_name_matches_nr(line_short, st.tty_nr, sys))
                || (entry.pid > 0 && (st.pid == entry.pid as u32 || st.session == entry.pid as u32));
            if !tty_match {
                continue;
            }
            if !no_current {
                if let (Some(eu), Some(u)) = (expected_uid, ust) {
                    if u.euid != eu && u.ruid != eu && st.pid != entry.pid as u32 {
                        // Still include JCPU for session jobs, only prefer matching uid for PCPU/WHAT
                    }
                }
            }
            jcpu_ticks = jcpu_ticks.saturating_add(st.utime + st.stime);
            let is_fg = st.tpgid > 0 && st.pgrp as i32 == st.tpgid;
            let better = match best_proc {
                None => true,
                Some(cur) => {
                    let cur_fg = cur.tpgid > 0 && cur.pgrp as i32 == cur.tpgid;
                    (is_fg && !cur_fg) || (is_fg == cur_fg && (st.starttime, st.pid) > (cur.starttime, cur.pid))
                }
            };
            if better {
                best_proc = Some(st);
            }
        }

        let dev_path = if entry.line.starts_with(b"/dev/") {
            entry.line.clone()
        } else {
            let mut p = b"/dev/".to_vec();
            p.extend_from_slice(line_short);
            p
        };
        let idle_secs = sys
            .stat(&dev_path, true)
            .map(|st| now.saturating_sub(st.mtime_sec).max(0) as u64)
            .unwrap_or(0);

        let user_disp = &entry.user[..entry.user.len().min(userlen)];
        append_padded_bytes(&mut out, user_disp, userlen, false);
        out.push(b' ');
        let tty_disp = if line_short.is_empty() { b"-" } else { line_short };
        append_padded_bytes(&mut out, &tty_disp[..tty_disp.len().min(8)], 8, false);
        out.push(b' ');

        if show_from {
            let host_disp = if entry.host.is_empty() {
                b"-".as_slice()
            } else if ip_addr {
                entry.host.as_slice()
            } else {
                entry.host.as_slice()
            };
            append_padded_bytes(&mut out, &host_disp[..host_disp.len().min(fromlen)], fromlen, false);
            out.push(b' ');
        }

        if !short_fmt {
            let login_s = format_w_login_time(entry.tv_sec, now);
            append_padded_bytes(&mut out, &login_s, 6, false);
            out.push(b' ');
        }

        let idle_s = format_w_duration(idle_secs, old_style, true);
        append_padded_bytes(&mut out, &idle_s, 6, true);
        out.push(b' ');

        if !short_fmt {
            let jcpu_s = format_w_cputime(jcpu_ticks);
            append_padded_bytes(&mut out, &jcpu_s, 6, true);
            out.push(b' ');
            let pcpu_ticks = best_proc.map(|p| p.utime + p.stime).unwrap_or(0);
            let pcpu_s = format_w_cputime(pcpu_ticks);
            append_padded_bytes(&mut out, &pcpu_s, 6, true);
            out.push(b' ');
        }

        if let Some(bp) = best_proc {
            if show_pids {
                out.extend_from_slice(format!("{}/", bp.pid).as_bytes());
            }
            let cmd = read_proc_cmdline(sys, bp.pid);
            if cmd.is_empty() {
                out.extend_from_slice(&bp.comm);
            } else {
                out.extend_from_slice(&cmd);
            }
        } else {
            if show_pids && entry.pid > 0 {
                out.extend_from_slice(format!("{}/", entry.pid).as_bytes());
            }
            out.push(b'-');
        }
        out.push(b'\n');
    }

    match write_stdout_checked(sys, prog, &out, 1) {
        Ok(()) => 0,
        Err(c) => c,
    }
}

// ============================================================================
// top
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
enum TopSortField {
    Pid,
    User,
    Pr,
    Ni,
    Virt,
    Res,
    Shr,
    State,
    Cpu,
    Mem,
    Time,
    Command,
}

fn parse_top_sort_field(s: &[u8]) -> Option<(TopSortField, Option<bool>)> {
    let (rev_override, name) = if let Some(r) = s.strip_prefix(b"+") {
        (Some(false), r)
    } else if let Some(r) = s.strip_prefix(b"-") {
        (Some(true), r)
    } else {
        (None, s)
    };
    let field = if ascii_eq_ignore_case(name, b"PID") {
        TopSortField::Pid
    } else if ascii_eq_ignore_case(name, b"USER") {
        TopSortField::User
    } else if ascii_eq_ignore_case(name, b"PR") {
        TopSortField::Pr
    } else if ascii_eq_ignore_case(name, b"NI") {
        TopSortField::Ni
    } else if ascii_eq_ignore_case(name, b"VIRT") {
        TopSortField::Virt
    } else if ascii_eq_ignore_case(name, b"RES") {
        TopSortField::Res
    } else if ascii_eq_ignore_case(name, b"SHR") {
        TopSortField::Shr
    } else if ascii_eq_ignore_case(name, b"S") {
        TopSortField::State
    } else if ascii_eq_ignore_case(name, b"%CPU") || ascii_eq_ignore_case(name, b"CPU") {
        TopSortField::Cpu
    } else if ascii_eq_ignore_case(name, b"%MEM") || ascii_eq_ignore_case(name, b"MEM") {
        TopSortField::Mem
    } else if ascii_eq_ignore_case(name, b"TIME+") || ascii_eq_ignore_case(name, b"TIME") {
        TopSortField::Time
    } else if ascii_eq_ignore_case(name, b"COMMAND") || ascii_eq_ignore_case(name, b"CMD") {
        TopSortField::Command
    } else {
        return None;
    };
    Some((field, rev_override))
}

fn top_mem_scale_div_label(scale: u8) -> (u64, &'static str) {
    match scale {
        b'k' => (1, "KiB"),
        b'g' => (1024 * 1024, "GiB"),
        b't' => (1024 * 1024 * 1024, "TiB"),
        b'p' => (1024 * 1024 * 1024 * 1024, "PiB"),
        b'e' => (1024 * 1024 * 1024 * 1024 * 1024, "EiB"),
        _ => (1024, "MiB"),
    }
}

fn format_top_mem_summary(kb: u64, div: u64) -> Vec<u8> {
    let tenths = (kb.saturating_mul(10)) / div.max(1);
    format!("{}.{}", tenths / 10, tenths % 10).into_bytes()
}

fn format_top_task_mem(kb: u64, scale: u8) -> Vec<u8> {
    match scale {
        b'm' => format!("{}m", kb / 1024).into_bytes(),
        b'g' => format!("{}g", kb / (1024 * 1024)).into_bytes(),
        b't' => format!("{}t", kb / (1024 * 1024 * 1024)).into_bytes(),
        b'p' => format!("{}p", kb / (1024 * 1024 * 1024 * 1024)).into_bytes(),
        _ => format!("{kb}").into_bytes(),
    }
}

fn format_cpu_line(label: &[u8], diff: &CpuTicks) -> Vec<u8> {
    let tot = diff.total_all();
    let (us_w, us_t) = format_tenths(diff.non_guest_user(), tot);
    let (sy_w, sy_t) = format_tenths(diff.sys, tot);
    let (ni_w, ni_t) = format_tenths(diff.non_guest_nice(), tot);
    let (id_w, id_t) = if tot == 0 {
        (100, 0)
    } else {
        format_tenths(diff.idle, tot)
    };
    let (wa_w, wa_t) = format_tenths(diff.iowait, tot);
    let (hi_w, hi_t) = format_tenths(diff.irq, tot);
    let (si_w, si_t) = format_tenths(diff.softirq, tot);
    let (st_w, st_t) = format_tenths(diff.steal, tot);
    let lbl = core::str::from_utf8(label).unwrap_or("%Cpu(s):");
    format!(
        "{lbl:<8} {us_w:>3}.{us_t} us, {sy_w:>3}.{sy_t} sy, {ni_w:>3}.{ni_t} ni, {id_w:>3}.{id_t} id, {wa_w:>3}.{wa_t} wa, {hi_w:>3}.{hi_t} hi, {si_w:>3}.{si_t} si, {st_w:>3}.{st_t} st\n"
    )
    .into_bytes()
}

struct TopTaskRow {
    pid: u32,
    user: Vec<u8>,
    pr: i64,
    ni: i64,
    virt_kb: u64,
    res_kb: u64,
    shr_kb: u64,
    state: u8,
    cpu_tenths: u64,
    mem_tenths: u64,
    time_ticks: u64,
    command: Vec<u8>,
}

fn run_top(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut batch = false;
    let mut cmdline_toggle = false;
    let mut threads_mode = false;
    let mut idle_hide = false;
    let mut accum_time = false;
    let mut single_cpu = false;
    let mut iterations: Option<u64> = None;
    let mut delay: (u64, u32) = (3, 0);
    let mut sum_mem_scale: u8 = b'm';
    let mut task_mem_scale: u8 = b'k';
    let mut filter_pids: Vec<u32> = Vec::new();
    let mut euser_filter: Option<(bool, Vec<u8>)> = None;
    let mut any_user_filter: Option<(bool, Vec<u8>)> = None;
    let mut sort_field = TopSortField::Cpu;
    let mut sort_desc = true;
    let mut width_cols: Option<usize> = None;

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if a == b"--" {
            break;
        }
        match a {
            b"-A" | b"--apply-defaults" | b"-s" | b"--secure-mode" => {}
            b"-b" | b"--batch" | b"--batch-mode" => batch = true,
            b"-c" | b"--cmdline-toggle" => cmdline_toggle = !cmdline_toggle,
            b"-H" | b"--threads" | b"--threads-show" => threads_mode = true,
            b"-i" | b"--idle-toggle" => idle_hide = !idle_hide,
            b"-S" | b"--accum-time-toggle" => accum_time = !accum_time,
            b"-1" | b"--single-cpu-toggle" => single_cpu = !single_cpu,
            b"-O" | b"--list-fields" => {
                let fields = b"PID\nUSER\nPR\nNI\nVIRT\nRES\nSHR\nS\n%CPU\n%MEM\nTIME+\nCOMMAND\n";
                return match write_stdout_checked(sys, prog, fields, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            b"-d" | b"--delay" => {
                i += 1;
                if i < args.len() {
                    if let Some(d) = parse_delay_secs_nsecs(args[i]) {
                        delay = d;
                    }
                }
            }
            b"-n" | b"--iterations" => {
                i += 1;
                if i < args.len() {
                    iterations = parse_u64_ascii(args[i]);
                }
            }
            b"-E" | b"--scale-summary-mem" => {
                i += 1;
                if i < args.len() && !args[i].is_empty() {
                    sum_mem_scale = args[i][0].to_ascii_lowercase();
                }
            }
            b"-e" | b"--scale-task-mem" => {
                i += 1;
                if i < args.len() && !args[i].is_empty() {
                    task_mem_scale = args[i][0].to_ascii_lowercase();
                }
            }
            b"-p" | b"--pid" => {
                i += 1;
                if i < args.len() {
                    parse_u32_list(args[i], &mut filter_pids);
                }
            }
            b"-u" | b"--filter-only-euser" => {
                i += 1;
                if i < args.len() {
                    let v = args[i];
                    if let Some(rest) = v.strip_prefix(b"!") {
                        euser_filter = Some((true, rest.to_vec()));
                    } else {
                        euser_filter = Some((false, v.to_vec()));
                    }
                }
            }
            b"-U" | b"--filter-any-user" => {
                i += 1;
                if i < args.len() {
                    let v = args[i];
                    if let Some(rest) = v.strip_prefix(b"!") {
                        any_user_filter = Some((true, rest.to_vec()));
                    } else {
                        any_user_filter = Some((false, v.to_vec()));
                    }
                }
            }
            b"-o" | b"--sort-override" => {
                i += 1;
                if i < args.len() {
                    if let Some((f, rev)) = parse_top_sort_field(args[i]) {
                        sort_field = f;
                        sort_desc = rev.unwrap_or(!matches!(
                            f,
                            TopSortField::User | TopSortField::Command | TopSortField::Pr | TopSortField::Ni
                        ));
                    } else {
                        emit_stderr(sys, b"top: unknown sort field\n");
                        return 1;
                    }
                }
            }
            b"-w" | b"--width" => {
                if i + 1 < args.len() && parse_u32_ascii(args[i + 1]).is_some() {
                    i += 1;
                    width_cols = parse_u32_ascii(args[i]).map(|v| v as usize);
                } else {
                    width_cols = Some(512);
                }
            }
            _ => {
                if let Some(rest) = a.strip_prefix(b"-n") {
                    iterations = parse_u64_ascii(rest);
                } else if let Some(rest) = a.strip_prefix(b"-d") {
                    if let Some(d) = parse_delay_secs_nsecs(rest) {
                        delay = d;
                    }
                } else if let Some(rest) = a.strip_prefix(b"-p") {
                    parse_u32_list(rest, &mut filter_pids);
                } else if let Some(rest) = a.strip_prefix(b"-o") {
                    if let Some((f, rev)) = parse_top_sort_field(rest) {
                        sort_field = f;
                        sort_desc = rev.unwrap_or(true);
                    }
                } else if let Some(rest) = a.strip_prefix(b"-u") {
                    if let Some(r) = rest.strip_prefix(b"!") {
                        euser_filter = Some((true, r.to_vec()));
                    } else {
                        euser_filter = Some((false, rest.to_vec()));
                    }
                } else if let Some(rest) = a.strip_prefix(b"-U") {
                    if let Some(r) = rest.strip_prefix(b"!") {
                        any_user_filter = Some((true, r.to_vec()));
                    } else {
                        any_user_filter = Some((false, rest.to_vec()));
                    }
                } else if let Some(rest) = a.strip_prefix(b"-w") {
                    width_cols = parse_u32_ascii(rest).map(|v| v as usize);
                } else if a.starts_with(b"-") && !a.starts_with(b"--") {
                    for &ch in &a[1..] {
                        match ch {
                            b'b' => batch = true,
                            b'c' => cmdline_toggle = !cmdline_toggle,
                            b'H' => threads_mode = true,
                            b'i' => idle_hide = !idle_hide,
                            b'S' => accum_time = !accum_time,
                            b'1' => single_cpu = !single_cpu,
                            b'A' | b's' => {}
                            _ => {}
                        }
                    }
                }
            }
        }
        i += 1;
    }

    let max_iters = match iterations {
        Some(n) => n,
        None => {
            if batch || !sys.is_tty(0) || !sys.is_tty(1) {
                1
            } else {
                u64::MAX
            }
        }
    };
    if max_iters == 0 {
        return 0;
    }

    let passwd = sys.read_file(b"/etc/passwd").unwrap_or_default();
    let euser_uid = euser_filter
        .as_ref()
        .map(|(neg, spec)| (*neg, resolve_user_spec(&passwd, spec)));
    let any_user_uid = any_user_filter
        .as_ref()
        .map(|(neg, spec)| (*neg, resolve_user_spec(&passwd, spec)));

    let page_kb = (sys.page_size().max(4096) / 1024) as u64;
    let hide_kernel = sys.env_var(b"LIBPROC_HIDE_KERNEL").is_some();
    let mut prev_gs: Option<GlobalProcStat> = None;
    let mut prev_proc_ticks: Vec<(u32, u64)> = Vec::new();

    for iter in 0..max_iters {
        let gs = read_global_proc_stat(sys);
        let meminfo = sys.read_file(b"/proc/meminfo").unwrap_or_default();
        let mem_total = parse_meminfo_kb(&meminfo, b"MemTotal:");
        let mem_free = parse_meminfo_kb(&meminfo, b"MemFree:");
        let mem_avail = parse_meminfo_kb(&meminfo, b"MemAvailable:");
        let mem_buffers = parse_meminfo_kb(&meminfo, b"Buffers:");
        let mem_cached = parse_meminfo_kb(&meminfo, b"Cached:") + parse_meminfo_kb(&meminfo, b"SReclaimable:");
        let mem_buff_cache = mem_buffers + mem_cached;
        let mem_used = mem_total.saturating_sub(mem_free + mem_buff_cache);
        let sw_total = parse_meminfo_kb(&meminfo, b"SwapTotal:");
        let sw_free = parse_meminfo_kb(&meminfo, b"SwapFree:");
        let sw_used = sw_total.saturating_sub(sw_free);

        let total_cpu_delta = if let Some(ref pgs) = prev_gs {
            gs.total_cpu.delta(&pgs.total_cpu).total_all()
        } else {
            0
        };

        let mut total_tasks = 0u32;
        let mut running_tasks = 0u32;
        let mut sleeping_tasks = 0u32;
        let mut stopped_tasks = 0u32;
        let mut zombie_tasks = 0u32;
        let mut cur_proc_ticks: Vec<(u32, u64)> = Vec::new();
        let mut rows: Vec<TopTaskRow> = Vec::new();

        for pid in read_proc_pids(sys) {
            if !filter_pids.is_empty() && !filter_pids.contains(&pid) {
                continue;
            }
            let tids = if threads_mode {
                read_proc_threads(sys, pid)
            } else {
                alloc::vec![pid]
            };
            let ust = read_proc_status(sys, pid);
            let cmdline = if cmdline_toggle {
                read_proc_cmdline(sys, pid)
            } else {
                Vec::new()
            };
            let statm = read_proc_statm(sys, pid);

            for tid in tids {
                let Some(st) = (if tid == pid {
                    read_proc_stat(sys, pid)
                } else {
                    read_proc_task_stat(sys, pid, tid)
                }) else {
                    continue;
                };
                if hide_kernel && (st.ppid == 2 || st.pid == 2) {
                    continue;
                }
                if let Some((neg, uid_opt)) = &euser_uid {
                    if let Some(target_uid) = uid_opt {
                        let matches = ust.as_ref().is_some_and(|u| u.euid == *target_uid);
                        if (*neg && matches) || (!*neg && !matches) {
                            continue;
                        }
                    } else if !*neg {
                        continue;
                    }
                }
                if let Some((neg, uid_opt)) = &any_user_uid {
                    if let Some(target_uid) = uid_opt {
                        let matches = ust.as_ref().is_some_and(|u| {
                            u.ruid == *target_uid
                                || u.euid == *target_uid
                                || u.suid == *target_uid
                                || u.fsuid == *target_uid
                        });
                        if (*neg && matches) || (!*neg && !matches) {
                            continue;
                        }
                    } else if !*neg {
                        continue;
                    }
                }

                total_tasks += 1;
                match st.state {
                    b'R' => running_tasks += 1,
                    b'T' | b't' => stopped_tasks += 1,
                    b'Z' => zombie_tasks += 1,
                    _ => sleeping_tasks += 1,
                }

                let proc_ticks = st.utime + st.stime;
                cur_proc_ticks.push((st.pid, proc_ticks));
                let delta_ticks = prev_proc_ticks
                    .iter()
                    .find(|(p, _)| *p == st.pid)
                    .map(|(_, prev)| proc_ticks.saturating_sub(*prev))
                    .unwrap_or(0);
                let cpu_tenths = if total_cpu_delta > 0 {
                    (delta_ticks.saturating_mul(1000)) / total_cpu_delta
                } else {
                    0
                };

                if idle_hide && st.state != b'R' && cpu_tenths == 0 {
                    continue;
                }

                let uid = ust.as_ref().map(|u| u.euid).unwrap_or(0);
                let user = resolve_uid_name(&passwd, uid);
                let (virt_kb, res_kb, shr_kb) = if let Some(ref sm) = statm {
                    (sm.size_pages * page_kb, sm.resident_pages * page_kb, sm.shared_pages * page_kb)
                } else {
                    (st.vsize / 1024, st.rss_pages * page_kb, 0)
                };
                let mem_tenths = if mem_total > 0 {
                    (res_kb.saturating_mul(1000)) / mem_total
                } else {
                    0
                };
                let time_ticks = proc_ticks + if accum_time { st.cutime + st.cstime } else { 0 };
                let command = if cmdline_toggle && !cmdline.is_empty() {
                    cmdline.clone()
                } else {
                    st.comm
                };
                rows.push(TopTaskRow {
                    pid: st.pid,
                    user,
                    pr: st.priority,
                    ni: st.nice,
                    virt_kb,
                    res_kb,
                    shr_kb,
                    state: st.state,
                    cpu_tenths,
                    mem_tenths,
                    time_ticks,
                    command,
                });
            }
        }

        rows.sort_by(|a, b| {
            let ord = match sort_field {
                TopSortField::Pid => a.pid.cmp(&b.pid),
                TopSortField::User => a.user.cmp(&b.user),
                TopSortField::Pr => a.pr.cmp(&b.pr),
                TopSortField::Ni => a.ni.cmp(&b.ni),
                TopSortField::Virt => a.virt_kb.cmp(&b.virt_kb),
                TopSortField::Res => a.res_kb.cmp(&b.res_kb),
                TopSortField::Shr => a.shr_kb.cmp(&b.shr_kb),
                TopSortField::State => a.state.cmp(&b.state),
                TopSortField::Cpu => a.cpu_tenths.cmp(&b.cpu_tenths),
                TopSortField::Mem => a.mem_tenths.cmp(&b.mem_tenths),
                TopSortField::Time => a.time_ticks.cmp(&b.time_ticks),
                TopSortField::Command => a.command.cmp(&b.command),
            };
            let ordered = if sort_desc { ord.reverse() } else { ord };
            if ordered == Ordering::Equal {
                a.pid.cmp(&b.pid)
            } else {
                ordered
            }
        });

        let mut out = Vec::new();
        let users = count_active_users(sys);
        out.extend_from_slice(&format_uptime_line(sys, b"top -", users));

        let task_lbl = if threads_mode { "Threads" } else { "Tasks" };
        out.extend_from_slice(
            format!(
                "{task_lbl}: {total_tasks:>3} total, {running_tasks:>3} running, {sleeping_tasks:>3} sleeping, {stopped_tasks:>3} stopped, {zombie_tasks:>3} zombie\n"
            )
            .as_bytes(),
        );

        if single_cpu && !gs.per_cpu.is_empty() {
            for (idx, (name, ticks)) in gs.per_cpu.iter().enumerate() {
                let diff = if let Some(ref pgs) = prev_gs {
                    pgs.per_cpu
                        .get(idx)
                        .map(|(_, pt)| ticks.delta(pt))
                        .unwrap_or_else(|| ticks.clone())
                } else {
                    ticks.clone()
                };
                let mut lbl = b"%Cpu".to_vec();
                lbl.extend_from_slice(&name[3..]);
                lbl.push(b':');
                out.extend_from_slice(&format_cpu_line(&lbl, &diff));
            }
        } else {
            let diff = if let Some(ref pgs) = prev_gs {
                gs.total_cpu.delta(&pgs.total_cpu)
            } else {
                gs.total_cpu.clone()
            };
            out.extend_from_slice(&format_cpu_line(b"%Cpu(s):", &diff));
        }

        let (sum_div, sum_lbl) = top_mem_scale_div_label(sum_mem_scale);
        let fmt_m = |kb: u64| -> Vec<u8> { format_top_mem_summary(kb, sum_div) };
        let mt = fmt_m(mem_total);
        let mf = fmt_m(mem_free);
        let mu = fmt_m(mem_used);
        let mb = fmt_m(mem_buff_cache);
        out.extend_from_slice(format!("{sum_lbl} Mem : ").as_bytes());
        append_padded_bytes(&mut out, &mt, 8, true);
        out.extend_from_slice(b" total, ");
        append_padded_bytes(&mut out, &mf, 8, true);
        out.extend_from_slice(b" free, ");
        append_padded_bytes(&mut out, &mu, 8, true);
        out.extend_from_slice(b" used, ");
        append_padded_bytes(&mut out, &mb, 8, true);
        out.extend_from_slice(b" buff/cache\n");

        let st_s = fmt_m(sw_total);
        let sf_s = fmt_m(sw_free);
        let su_s = fmt_m(sw_used);
        let av_s = fmt_m(mem_avail);
        out.extend_from_slice(format!("{sum_lbl} Swap: ").as_bytes());
        append_padded_bytes(&mut out, &st_s, 8, true);
        out.extend_from_slice(b" total, ");
        append_padded_bytes(&mut out, &sf_s, 8, true);
        out.extend_from_slice(b" free, ");
        append_padded_bytes(&mut out, &su_s, 8, true);
        out.extend_from_slice(b" used. ");
        append_padded_bytes(&mut out, &av_s, 8, true);
        out.extend_from_slice(b" avail Mem \n\n");

        out.extend_from_slice(b"    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n");

        for row in rows {
            let mut line = Vec::new();
            line.extend_from_slice(format!("{:>7} ", row.pid).as_bytes());
            let user_trunc = &row.user[..row.user.len().min(9)];
            append_padded_bytes(&mut line, user_trunc, 9, false);
            line.push(b' ');
            if row.pr <= -100 {
                line.extend_from_slice(b" rt");
            } else {
                line.extend_from_slice(format!("{:>3}", row.pr).as_bytes());
            }
            line.extend_from_slice(format!(" {:>3} ", row.ni).as_bytes());
            append_padded_bytes(&mut line, &format_top_task_mem(row.virt_kb, task_mem_scale), 7, true);
            line.push(b' ');
            append_padded_bytes(&mut line, &format_top_task_mem(row.res_kb, task_mem_scale), 6, true);
            line.push(b' ');
            append_padded_bytes(&mut line, &format_top_task_mem(row.shr_kb, task_mem_scale), 6, true);
            let mins = row.time_ticks / 6000;
            let secs = (row.time_ticks / 100) % 60;
            let cs = row.time_ticks % 100;
            line.extend_from_slice(
                format!(
                    " {} {:>3}.{} {:>3}.{} {:>3}:{secs:02}.{cs:02} ",
                    row.state as char,
                    row.cpu_tenths / 10,
                    row.cpu_tenths % 10,
                    row.mem_tenths / 10,
                    row.mem_tenths % 10,
                    mins
                )
                .as_bytes(),
            );
            line.extend_from_slice(&row.command);
            if let Some(w) = width_cols {
                if line.len() > w {
                    line.truncate(w);
                }
            }
            line.push(b'\n');
            out.extend_from_slice(&line);
        }

        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }

        prev_gs = Some(gs);
        prev_proc_ticks = cur_proc_ticks;
        if iter + 1 >= max_iters {
            break;
        }
        let _ = sys.nanosleep(delay.0, delay.1);
        if check_interactive_quit(sys) {
            break;
        }
    }
    0
}

// ============================================================================
// slabtop
// ============================================================================

fn format_slab_size(kb: u64, human: bool) -> Vec<u8> {
    if human {
        format_human_bytes(kb.saturating_mul(1024), false)
    } else {
        format!("{kb}").into_bytes()
    }
}

fn format_slab_obj_kb(bytes: u64) -> Vec<u8> {
    let hundredths = ((bytes as u128) * 100 + 512) / 1024;
    format!("{}.{:02}K", hundredths / 100, hundredths % 100).into_bytes()
}

fn run_slabtop(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut once = false;
    let mut saw_delay = false;
    let mut human = false;
    let mut delay: (u64, u32) = (3, 0);
    let mut sort_key: u8 = b'o';

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        match a {
            b"-o" | b"--once" => {
                if saw_delay {
                    emit_stderr(sys, b"slabtop: Cannot combine -d and -o options\n");
                    return 1;
                }
                once = true;
            }
            b"--human" => human = true,
            b"-d" | b"--delay" => {
                if once {
                    emit_stderr(sys, b"slabtop: Cannot combine -d and -o options\n");
                    return 1;
                }
                i += 1;
                if i >= args.len() {
                    emit_stderr(sys, b"slabtop: option requires an argument -- 'd'\n");
                    return 1;
                }
                let raw_d = args[i];
                let Some(d) = parse_i64_ascii(raw_d) else {
                    let mut msg = b"slabtop: illegal delay: '".to_vec();
                    msg.extend_from_slice(raw_d);
                    msg.extend_from_slice(b"'\n");
                    emit_stderr(sys, &msg);
                    return 1;
                };
                if d < 1 {
                    emit_stderr(sys, b"slabtop: delay must be positive integer\n");
                    return 1;
                }
                delay = (d as u64, 0);
                saw_delay = true;
            }
            b"-s" | b"--sort" => {
                i += 1;
                if i >= args.len() || args[i].is_empty() {
                    emit_stderr(sys, b"slabtop: option requires an argument -- 's'\n");
                    return 1;
                }
                sort_key = args[i][0];
            }
            _ if a.starts_with(b"--delay=") || (a.starts_with(b"-d") && a.len() >= 3) => {
                if once {
                    emit_stderr(sys, b"slabtop: Cannot combine -d and -o options\n");
                    return 1;
                }
                let raw_d = a.strip_prefix(b"--delay=").unwrap_or(&a[2..]);
                let Some(d) = parse_i64_ascii(raw_d) else {
                    let mut msg = b"slabtop: illegal delay: '".to_vec();
                    msg.extend_from_slice(raw_d);
                    msg.extend_from_slice(b"'\n");
                    emit_stderr(sys, &msg);
                    return 1;
                };
                if d < 1 {
                    emit_stderr(sys, b"slabtop: delay must be positive integer\n");
                    return 1;
                }
                delay = (d as u64, 0);
                saw_delay = true;
            }
            _ if a.starts_with(b"--sort=") => {
                if let Some(&ch) = a[7..].first() {
                    sort_key = ch;
                }
            }
            _ if a.starts_with(b"-s") && a.len() >= 3 => {
                sort_key = a[2];
            }
            _ => {}
        }
        i += 1;
    }

    if !matches!(sort_key, b'a' | b'b' | b'c' | b'l' | b'v' | b'n' | b'o' | b'p' | b's' | b'u') {
        let msg = format!("slabtop: invalid sort criteria: {}\n", sort_key as char);
        emit_stderr(sys, msg.as_bytes());
        return 1;
    }

    let page_size = sys.page_size().max(4096) as u64;
    let max_iters = if once || !sys.is_tty(1) { 1 } else { u64::MAX };

    for iter in 0..max_iters {
        let Ok(raw) = sys.read_file(b"/proc/slabinfo") else {
            emit_stderr(sys, b"slabtop: unable to read /proc/slabinfo\n");
            return 1;
        };
        let mut slabs = parse_slabinfo(&raw, page_size);
        let mut act_objs = 0u64;
        let mut tot_objs = 0u64;
        let mut act_slabs = 0u64;
        let mut tot_slabs = 0u64;
        let mut act_caches = 0u64;
        let tot_caches = slabs.len() as u64;
        let mut act_size_kb = 0u64;
        let mut tot_size_kb = 0u64;
        let mut min_obj = u64::MAX;
        let mut max_obj = 0u64;
        let mut sum_obj_bytes = 0u64;

        for s in &slabs {
            act_objs += s.active_objs;
            tot_objs += s.num_objs;
            act_slabs += s.active_slabs;
            tot_slabs += s.num_slabs;
            if s.active_objs > 0 {
                act_caches += 1;
            }
            let act_kb = (s.active_objs * s.objsize) / 1024;
            act_size_kb += act_kb;
            tot_size_kb += s.cache_size_kb;
            if s.objsize < min_obj {
                min_obj = s.objsize;
            }
            if s.objsize > max_obj {
                max_obj = s.objsize;
            }
            sum_obj_bytes += s.num_objs * s.objsize;
        }
        if min_obj == u64::MAX {
            min_obj = 0;
        }
        let avg_obj = if tot_objs > 0 { sum_obj_bytes / tot_objs } else { 0 };

        slabs.sort_by(|a, b| {
            let ord = match sort_key {
                b'a' => b.active_objs.cmp(&a.active_objs),
                b'b' => b.objperslab.cmp(&a.objperslab),
                b'c' => b.cache_size_kb.cmp(&a.cache_size_kb),
                b'l' => b.num_slabs.cmp(&a.num_slabs),
                b'v' => b.active_slabs.cmp(&a.active_slabs),
                b'n' => a.name.cmp(&b.name),
                b'p' => b.pagesperslab.cmp(&a.pagesperslab),
                b's' => b.objsize.cmp(&a.objsize),
                b'u' => b.use_pct.cmp(&a.use_pct),
                _ => b.num_objs.cmp(&a.num_objs),
            };
            if ord == Ordering::Equal {
                a.name.cmp(&b.name)
            } else {
                ord
            }
        });

        let (op_w, op_t) = format_tenths(act_objs, tot_objs);
        let (sp_w, sp_t) = format_tenths(act_slabs, tot_slabs);
        let (cp_w, cp_t) = format_tenths(act_caches, tot_caches);
        let (zp_w, zp_t) = format_tenths(act_size_kb, tot_size_kb);
        let act_sz_s = format_slab_size(act_size_kb, human);
        let tot_sz_s = format_slab_size(tot_size_kb, human);
        let act_sz_str = core::str::from_utf8(&act_sz_s).unwrap_or("0");
        let tot_sz_str = core::str::from_utf8(&tot_sz_s).unwrap_or("0");
        let min_obj_s = format_slab_obj_kb(min_obj);
        let avg_obj_s = format_slab_obj_kb(avg_obj);
        let max_obj_s = format_slab_obj_kb(max_obj);
        let min_obj_str = core::str::from_utf8(&min_obj_s).unwrap_or("0.00K");
        let avg_obj_str = core::str::from_utf8(&avg_obj_s).unwrap_or("0.00K");
        let max_obj_str = core::str::from_utf8(&max_obj_s).unwrap_or("0.00K");

        let mut out = format!(
            " Active / Total Objects (% used)    : {act_objs} / {tot_objs} ({op_w}.{op_t}%)\n\
             Active / Total Slabs (% used)      : {act_slabs} / {tot_slabs} ({sp_w}.{sp_t}%)\n\
             Active / Total Caches (% used)     : {act_caches} / {tot_caches} ({cp_w}.{cp_t}%)\n\
             Active / Total Size (% used)       : {act_sz_str} / {tot_sz_str} ({zp_w}.{zp_t}%)\n\
             Minimum / Average / Maximum Object : {min_obj_str} / {avg_obj_str} / {max_obj_str}\n\n\
             \x20 OBJS ACTIVE  USE OBJ SIZE  SLABS OBJ/SLAB CACHE SIZE NAME\n"
        )
        .into_bytes();

        for s in slabs {
            let obj_sz = if human {
                format_human_bytes(s.objsize, false)
            } else {
                format_slab_obj_kb(s.objsize)
            };
            let cache_sz = format_slab_size(s.cache_size_kb, human);
            out.extend_from_slice(
                format!("{:>6} {:>6} {:>3}% ", s.num_objs, s.active_objs, s.use_pct).as_bytes(),
            );
            append_padded_bytes(&mut out, &obj_sz, 8, true);
            out.extend_from_slice(format!(" {:>6} {:>8} ", s.num_slabs, s.objperslab).as_bytes());
            append_padded_bytes(&mut out, &cache_sz, 10, true);
            out.push(b' ');
            out.extend_from_slice(&s.name);
            out.push(b'\n');
        }

        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }
        if iter + 1 >= max_iters {
            break;
        }
        let _ = sys.nanosleep(delay.0, delay.1);
        if check_interactive_quit(sys) {
            break;
        }
    }
    0
}

// ============================================================================
// hugetop
// ============================================================================

struct HugePool {
    size_kb: u64,
    total: u64,
    free: u64,
    rsvd: u64,
    surp: u64,
    overcommit: u64,
}

fn read_sysfs_u64(sys: &dyn Sys, path: &[u8]) -> u64 {
    sys.read_file(path)
        .ok()
        .and_then(|d| parse_u64_ascii(trim_ascii(&d)))
        .unwrap_or(0)
}

fn read_hugepage_pools(sys: &dyn Sys, meminfo: &[u8]) -> Vec<HugePool> {
    let mut pools = Vec::new();
    if let Ok(entries) = sys.read_dir(b"/sys/kernel/mm/hugepages") {
        for (name, _) in entries {
            if let Some(rest) = name.strip_prefix(b"hugepages-") {
                if let Some(kb_s) = rest.strip_suffix(b"kB") {
                    if let Some(size_kb) = parse_u64_ascii(kb_s) {
                        let base = core::str::from_utf8(&name).unwrap_or("");
                        pools.push(HugePool {
                            size_kb,
                            total: read_sysfs_u64(sys, format!("/sys/kernel/mm/hugepages/{base}/nr_hugepages").as_bytes()),
                            free: read_sysfs_u64(sys, format!("/sys/kernel/mm/hugepages/{base}/free_hugepages").as_bytes()),
                            rsvd: read_sysfs_u64(sys, format!("/sys/kernel/mm/hugepages/{base}/resv_hugepages").as_bytes()),
                            surp: read_sysfs_u64(sys, format!("/sys/kernel/mm/hugepages/{base}/surplus_hugepages").as_bytes()),
                            overcommit: read_sysfs_u64(sys, format!("/sys/kernel/mm/hugepages/{base}/nr_overcommit_hugepages").as_bytes()),
                        });
                    }
                }
            }
        }
    }
    if pools.is_empty() {
        let size_kb = parse_meminfo_kb(meminfo, b"Hugepagesize:");
        let total = parse_meminfo_kb(meminfo, b"HugePages_Total:");
        let free = parse_meminfo_kb(meminfo, b"HugePages_Free:");
        let rsvd = parse_meminfo_kb(meminfo, b"HugePages_Rsvd:");
        let surp = parse_meminfo_kb(meminfo, b"HugePages_Surp:");
        if size_kb > 0 || total > 0 {
            pools.push(HugePool {
                size_kb: size_kb.max(2048),
                total,
                free,
                rsvd,
                surp,
                overcommit: 0,
            });
        }
    }
    pools.sort_by_key(|p| p.size_kb);
    pools
}

fn read_proc_hugepages_kb(sys: &dyn Sys, pid: u32, default_hp_kb: u64) -> (u64, u64) {
    let mut hugetlb_kb = 0u64;
    let mut thp_kb = 0u64;
    let smaps_rollup = format!("/proc/{pid}/smaps_rollup");
    if let Ok(raw) = sys.read_file(smaps_rollup.as_bytes()) {
        let h_shared = parse_meminfo_kb(&raw, b"Shared_Hugetlb:");
        let h_priv = parse_meminfo_kb(&raw, b"Private_Hugetlb:");
        let h_pages = parse_meminfo_kb(&raw, b"HugetlbPages:");
        hugetlb_kb = (h_shared + h_priv).max(h_pages);
        thp_kb = parse_meminfo_kb(&raw, b"AnonHugePages:") + parse_meminfo_kb(&raw, b"ShmemPmdMapped:");
    }
    if hugetlb_kb == 0 {
        let numa_path = format!("/proc/{pid}/numa_maps");
        if let Ok(raw) = sys.read_file(numa_path.as_bytes()) {
            let mut hp_pages = 0u64;
            for line in raw.split(|&b| b == b'\n') {
                if line.windows(5).any(|w| w == b" huge") {
                    for tok in line.split(|&b| b == b' ') {
                        if let Some(eq) = tok.iter().position(|&b| b == b'=') {
                            let k = &tok[..eq];
                            if k.starts_with(b"N") && k[1..].iter().all(|b| b.is_ascii_digit()) {
                                hp_pages += parse_u64_ascii(&tok[eq + 1..]).unwrap_or(0);
                            }
                        }
                    }
                }
            }
            hugetlb_kb = hp_pages * default_hp_kb;
        }
    }
    (hugetlb_kb, thp_kb)
}

fn run_hugetop(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut once = false;
    let mut human = false;
    let mut numa = false;
    let mut delay: (u64, u32) = (3, 0);

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        match a {
            b"-o" | b"--once" => once = true,
            b"-H" | b"--human" => human = true,
            b"-n" | b"--numa" => numa = true,
            b"-l" => {}
            b"-d" | b"--delay" => {
                i += 1;
                if i >= args.len() {
                    emit_stderr(sys, b"hugetop: option requires an argument -- 'd'\n");
                    return 1;
                }
                let raw_d = args[i];
                let Some(d) = parse_i64_ascii(raw_d) else {
                    let mut msg = b"hugetop: illegal delay: '".to_vec();
                    msg.extend_from_slice(raw_d);
                    msg.extend_from_slice(b"'\n");
                    emit_stderr(sys, &msg);
                    return 1;
                };
                if d < 1 {
                    emit_stderr(sys, b"hugetop: delay must be positive integer\n");
                    return 1;
                }
                delay = (d as u64, 0);
            }
            _ if a.starts_with(b"--delay=") || (a.starts_with(b"-d") && a.len() > 2) => {
                let raw_d = a.strip_prefix(b"--delay=").unwrap_or(&a[2..]);
                let Some(d) = parse_i64_ascii(raw_d) else {
                    let mut msg = b"hugetop: illegal delay: '".to_vec();
                    msg.extend_from_slice(raw_d);
                    msg.extend_from_slice(b"'\n");
                    emit_stderr(sys, &msg);
                    return 1;
                };
                if d < 1 {
                    emit_stderr(sys, b"hugetop: delay must be positive integer\n");
                    return 1;
                }
                delay = (d as u64, 0);
            }
            _ => {}
        }
        i += 1;
    }

    let max_iters = if once || !sys.is_tty(1) { 1 } else { u64::MAX };

    for iter in 0..max_iters {
        let meminfo = sys.read_file(b"/proc/meminfo").unwrap_or_default();
        let pools = read_hugepage_pools(sys, &meminfo);
        let default_hp_kb = pools.first().map(|p| p.size_kb).unwrap_or(2048);
        let hugetlb_total_kb = parse_meminfo_kb(&meminfo, b"Hugetlb:");
        let anon_huge_kb = parse_meminfo_kb(&meminfo, b"AnonHugePages:");
        let shmem_huge_kb = parse_meminfo_kb(&meminfo, b"ShmemHugePages:");

        let fmt_sz = |kb: u64| -> Vec<u8> {
            if human {
                format_human_bytes(kb.saturating_mul(1024), false)
            } else {
                format!("{kb}kB").into_bytes()
            }
        };

        let mut out = Vec::new();
        out.extend_from_slice(b"HugePages Summary\n");
        let htot_s = fmt_sz(hugetlb_total_kb);
        let anon_s = fmt_sz(anon_huge_kb);
        let shm_s = fmt_sz(shmem_huge_kb);
        out.extend_from_slice(
            format!(
                "Hugetlb: {}  AnonHugePages: {}  ShmemHugePages: {}\n",
                core::str::from_utf8(&htot_s).unwrap_or("0kB"),
                core::str::from_utf8(&anon_s).unwrap_or("0kB"),
                core::str::from_utf8(&shm_s).unwrap_or("0kB"),
            )
            .as_bytes(),
        );
        out.extend_from_slice(b"    SIZE    TOTAL     FREE     USED     RSVD     SURP  OVERCOMMIT\n");
        for p in &pools {
            let sz_s = fmt_sz(p.size_kb);
            append_padded_bytes(&mut out, &sz_s, 8, true);
            let used = p.total.saturating_sub(p.free);
            out.extend_from_slice(
                format!(
                    " {:>8} {:>8} {:>8} {:>8} {:>8} {:>11}\n",
                    p.total, p.free, used, p.rsvd, p.surp, p.overcommit
                )
                .as_bytes(),
            );
        }

        if numa {
            if let Ok(nodes) = sys.read_dir(b"/sys/devices/system/node") {
                for (nname, _) in nodes {
                    if nname.starts_with(b"node") && nname[4..].iter().all(|b| b.is_ascii_digit()) {
                        let node_str = core::str::from_utf8(&nname).unwrap_or("");
                        let hp_dir = format!("/sys/devices/system/node/{node_str}/hugepages");
                        if let Ok(hps) = sys.read_dir(hp_dir.as_bytes()) {
                            for (hp_name, _) in hps {
                                let hp_s = core::str::from_utf8(&hp_name).unwrap_or("");
                                let nr = read_sysfs_u64(sys, format!("{hp_dir}/{hp_s}/nr_hugepages").as_bytes());
                                let free = read_sysfs_u64(sys, format!("{hp_dir}/{hp_s}/free_hugepages").as_bytes());
                                out.extend_from_slice(
                                    format!("  {node_str} {hp_s}: total={nr} free={free}\n").as_bytes(),
                                );
                            }
                        }
                    }
                }
            }
        }

        out.extend_from_slice(b"\n    PID    HUGETLB        THP COMMAND\n");
        for pid in read_proc_pids(sys) {
            let (hl_kb, thp_kb) = read_proc_hugepages_kb(sys, pid, default_hp_kb);
            if hl_kb == 0 && thp_kb == 0 {
                continue;
            }
            let name = {
                let c = read_proc_cmdline(sys, pid);
                if c.is_empty() {
                    read_proc_stat(sys, pid).map(|s| s.comm).unwrap_or_default()
                } else {
                    c
                }
            };
            out.extend_from_slice(format!("{pid:>7} ").as_bytes());
            append_padded_bytes(&mut out, &fmt_sz(hl_kb), 10, true);
            out.push(b' ');
            append_padded_bytes(&mut out, &fmt_sz(thp_kb), 10, true);
            out.push(b' ');
            out.extend_from_slice(&name);
            out.push(b'\n');
        }

        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }
        if iter + 1 >= max_iters {
            break;
        }
        let _ = sys.nanosleep(delay.0, delay.1);
        if check_interactive_quit(sys) {
            break;
        }
    }
    0
}

// ============================================================================
// tload
// ============================================================================

fn run_tload(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut scale: Option<u32> = None;
    let mut delay: (u64, u32) = (5, 0);
    let mut max_samples: Option<u64> = None;
    let mut tty_path: Option<&[u8]> = None;

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if a == b"--" {
            if let Some(&t) = args.get(i + 1) {
                tty_path = Some(t);
            }
            break;
        }
        match a {
            b"-s" | b"--scale" => {
                i += 1;
                if i >= args.len() {
                    emit_stderr(sys, b"tload: option requires an argument -- 's'\n");
                    return 1;
                }
                scale = parse_u32_ascii(args[i]);
                if scale == Some(0) || scale.is_none() {
                    emit_stderr(sys, b"tload: scale must be a positive integer\n");
                    return 1;
                }
            }
            b"-d" | b"--delay" => {
                i += 1;
                if i >= args.len() {
                    emit_stderr(sys, b"tload: option requires an argument -- 'd'\n");
                    return 1;
                }
                let Some(d) = parse_delay_secs_nsecs(args[i]) else {
                    emit_stderr(sys, b"tload: invalid delay\n");
                    return 1;
                };
                delay = d;
            }
            b"-n" => {
                i += 1;
                if i < args.len() {
                    max_samples = parse_u64_ascii(args[i]);
                }
            }
            _ if !a.starts_with(b"-") => {
                tty_path = Some(a);
            }
            _ => {}
        }
        i += 1;
    }

    let target_fd = if let Some(tp) = tty_path {
        match sys.open_write_target(tp, true) {
            Ok(fd) => Some(fd),
            Err(e) => {
                let mut msg = b"tload: can't open ".to_vec();
                msg.extend_from_slice(tp);
                msg.extend_from_slice(b": ");
                append_strerror(&mut msg, e);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
                return 1;
            }
        }
    } else {
        None
    };

    let iters = match max_samples {
        Some(n) => n,
        None => if sys.is_tty(1) && target_fd.is_none() { u64::MAX } else { 1 },
    };
    let rows = sys.tiocgwinsz_fd(1).map(|(r, _)| r as usize).unwrap_or(24).clamp(6, 40);
    let cols = sys.tiocgwinsz_fd(1).map(|(_, c)| c as usize).unwrap_or(80).clamp(20, 160);

    for iter in 0..iters {
        let load_raw = sys.read_file(b"/proc/loadavg").unwrap_or_default();
        let avgs = parse_proc_loadavg(&load_raw).unwrap_or([0, 0, 0]);
        let load_x100 = avgs[0];
        let effective_scale = scale.unwrap_or_else(|| ((load_x100 / 100) + 1).max(1));
        let max_bar = cols.saturating_sub(18).max(10);
        let bar_len = (((load_x100 as usize) * rows) / ((effective_scale as usize).max(1) * 100)).min(max_bar);

        let mut out = format!("{}.{:02} |", load_x100 / 100, load_x100 % 100).into_bytes();
        for _ in 0..bar_len {
            out.push(b'*');
        }
        out.push(b'\n');

        if let Some(fd) = target_fd {
            if sys.write_fd(fd, &out).is_err() {
                let _ = sys.close_fd(fd);
                return 1;
            }
        } else if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }

        if iter + 1 >= iters {
            break;
        }
        let _ = sys.nanosleep(delay.0, delay.1);
        if check_interactive_quit(sys) {
            break;
        }
    }
    if let Some(fd) = target_fd {
        let _ = sys.close_fd(fd);
    }
    0
}

// ============================================================================
// skill & snice
// ============================================================================

enum SkillExpr {
    Pid(u32),
    User(Vec<u8>),
    Tty(Vec<u8>),
    Command(Vec<u8>),
    Auto(Vec<u8>),
}

fn run_skill_snice(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let is_snice = prog == b"snice";
    let mut sig: i32 = 15;
    let mut prio: i32 = 4;
    let mut list_mode = false;
    let mut table_mode = false;
    let mut no_action = false;
    let mut verbose = false;
    let mut interactive = false;
    let mut ns_pid: Option<u32> = None;
    let mut ns_list: Vec<Vec<u8>> = alloc::vec![
        b"ipc".to_vec(),
        b"mnt".to_vec(),
        b"net".to_vec(),
        b"pid".to_vec(),
        b"user".to_vec(),
        b"uts".to_vec(),
    ];
    let mut exprs: Vec<SkillExpr> = Vec::new();
    let mut list_operands: Vec<&[u8]> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if a == b"--" {
            for &op in &args[i + 1..] {
                exprs.push(SkillExpr::Auto(op.to_vec()));
            }
            break;
        }
        if a == b"-l" || a == b"--list" {
            list_mode = true;
        } else if a == b"-L" || a == b"--table" {
            list_mode = true;
            table_mode = true;
        } else if a == b"-n" || a == b"--no-action" {
            no_action = true;
        } else if a == b"-v" || a == b"--verbose" {
            verbose = true;
        } else if a == b"-i" || a == b"--interactive" {
            interactive = true;
        } else if a == b"-f" || a == b"--fast" || a == b"-w" || a == b"--warnings" {
            // Documented no-ops in procps-ng
        } else if a == b"-c" || a == b"--command" {
            i += 1;
            if i >= args.len() {
                emit_stderr(sys, b"option requires an argument -- 'c'\n");
                return 1;
            }
            exprs.push(SkillExpr::Command(args[i].to_vec()));
        } else if a == b"-p" || a == b"--pid" {
            i += 1;
            if i >= args.len() {
                emit_stderr(sys, b"option requires an argument -- 'p'\n");
                return 1;
            }
            let Some(p) = parse_u32_ascii(args[i]) else {
                emit_stderr(sys, b"invalid process id\n");
                return 1;
            };
            exprs.push(SkillExpr::Pid(p));
        } else if a == b"-t" || a == b"--tty" {
            i += 1;
            if i >= args.len() {
                emit_stderr(sys, b"option requires an argument -- 't'\n");
                return 1;
            }
            exprs.push(SkillExpr::Tty(args[i].to_vec()));
        } else if a == b"-u" || a == b"--user" {
            i += 1;
            if i >= args.len() {
                emit_stderr(sys, b"option requires an argument -- 'u'\n");
                return 1;
            }
            exprs.push(SkillExpr::User(args[i].to_vec()));
        } else if a == b"--ns" {
            i += 1;
            if i >= args.len() {
                emit_stderr(sys, b"option '--ns' requires an argument\n");
                return 1;
            }
            let Some(pid_v) = parse_u32_ascii(args[i]) else {
                emit_stderr(sys, b"invalid namespace pid\n");
                return 1;
            };
            ns_pid = Some(pid_v);
        } else if a == b"--nslist" {
            i += 1;
            if i >= args.len() {
                emit_stderr(sys, b"option '--nslist' requires an argument\n");
                return 1;
            }
            let mut parsed_ns = Vec::new();
            for tok in args[i].split(|&b| b == b',').filter(|s| !s.is_empty()) {
                if !matches!(
                    tok,
                    b"ipc" | b"mnt" | b"net" | b"pid" | b"user" | b"uts" | b"cgroup" | b"time"
                ) {
                    emit_stderr(sys, b"invalid namespace name in --nslist\n");
                    return 1;
                }
                parsed_ns.push(tok.to_vec());
            }
            if parsed_ns.is_empty() {
                emit_stderr(sys, b"empty --nslist\n");
                return 1;
            }
            ns_list = parsed_ns;
        } else if is_snice
            && (a.starts_with(b"+") || a.starts_with(b"-"))
            && a.len() > 1
            && a[1..].iter().all(|b| b.is_ascii_digit())
        {
            if let Some(p) = parse_i32_ascii(a) {
                prio = p.clamp(-20, 20);
            }
        } else if !is_snice && a.starts_with(b"-") && a.len() > 1 && exprs.is_empty() && !list_mode {
            if let Some(n) = operand2sig(&a[1..]) {
                sig = n;
            } else {
                let mut msg = b"skill: unknown signal: ".to_vec();
                msg.extend_from_slice(&a[1..]);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
                return 1;
            }
        } else if !a.starts_with(b"-") {
            if list_mode {
                list_operands.push(a);
            } else {
                exprs.push(SkillExpr::Auto(a.to_vec()));
            }
        }
        i += 1;
    }

    if list_mode {
        return emit_signal_list(sys, prog, table_mode, &list_operands);
    }

    if exprs.is_empty() && ns_pid.is_none() {
        let mut msg = Vec::new();
        msg.extend_from_slice(prog);
        msg.extend_from_slice(b": no process selection criteria\n");
        emit_stderr(sys, &msg);
        return 1;
    }

    let passwd = sys.read_file(b"/etc/passwd").unwrap_or_default();
    let ns_targets: Vec<(Vec<u8>, Vec<u8>)> = if let Some(npid) = ns_pid {
        let targets: Vec<(Vec<u8>, Vec<u8>)> = ns_list
            .iter()
            .filter_map(|ns| {
                let ns_s = core::str::from_utf8(ns).ok()?;
                let p = format!("/proc/{npid}/ns/{ns_s}");
                sys.readlink(p.as_bytes()).ok().map(|t| (ns.clone(), t))
            })
            .collect();
        if targets.is_empty() {
            let mut msg = Vec::new();
            msg.extend_from_slice(prog);
            msg.extend_from_slice(b": cannot read namespaces for specified PID\n");
            emit_stderr(sys, &msg);
            return 1;
        }
        targets
    } else {
        Vec::new()
    };

    let self_pid = sys.getpid() as u32;
    let mut out = Vec::new();
    let mut rc = 0;

    for pid in read_proc_pids(sys) {
        if pid == self_pid {
            continue;
        }
        let Some(st) = read_proc_stat(sys, pid) else {
            continue;
        };
        let Some(ust) = read_proc_status(sys, pid) else {
            continue;
        };
        let uid = ust.euid;
        let ruid = ust.ruid;

        let mut matched = !exprs.is_empty() || ns_pid.is_some();
        if !ns_targets.is_empty() {
            let ns_ok = ns_targets.iter().all(|(ns, tgt)| {
                let ns_s = core::str::from_utf8(ns).unwrap_or("");
                let p = format!("/proc/{pid}/ns/{ns_s}");
                sys.readlink(p.as_bytes()).ok().as_ref() == Some(tgt)
            });
            matched &= ns_ok;
        }

        if !exprs.is_empty() {
            let expr_match = exprs.iter().any(|expr| match expr {
                SkillExpr::Pid(p) => st.pid == *p,
                SkillExpr::Command(c) => st.comm.as_slice() == c.as_slice(),
                SkillExpr::Tty(t) => tty_name_matches_nr(t, st.tty_nr, sys),
                SkillExpr::User(u) => {
                    if let Some(target_uid) = resolve_user_spec(&passwd, u) {
                        uid == target_uid || ruid == target_uid
                    } else {
                        false
                    }
                }
                SkillExpr::Auto(val) => {
                    if let Some(p) = parse_u32_ascii(val) {
                        st.pid == p
                    } else if let Some(target_uid) = lookup_passwd_by_name(&passwd, val).map(|r| r.uid) {
                        uid == target_uid || ruid == target_uid
                    } else if (val.starts_with(b"/dev/") || val.starts_with(b"pts/") || val.starts_with(b"tty"))
                        && tty_name_matches_nr(val, st.tty_nr, sys)
                    {
                        true
                    } else {
                        st.comm.as_slice() == val.as_slice()
                    }
                }
            });
            matched &= expr_match;
        }

        if !matched {
            continue;
        }

        if interactive {
            let tty_s = tty_nr_to_name(st.tty_nr);
            let prompt = format!(
                "{} {} ({})? ",
                core::str::from_utf8(&tty_s).unwrap_or("?"),
                st.pid,
                core::str::from_utf8(&st.comm).unwrap_or("?")
            );
            emit_stderr(sys, prompt.as_bytes());
            if !read_yesno(sys) {
                continue;
            }
        }

        if no_action {
            let line = format!(
                "{} {} ({})\n",
                core::str::from_utf8(prog).unwrap_or("skill"),
                st.pid,
                core::str::from_utf8(&st.comm).unwrap_or("")
            );
            out.extend_from_slice(line.as_bytes());
            continue;
        }

        let res = if is_snice {
            sys.setpriority_who(PRIO_PROCESS, st.pid, prio)
        } else {
            sys.kill_signal(st.pid as i32, sig)
        };
        match res {
            Ok(()) => {
                if verbose {
                    let line = format!(
                        "{} {} ({})\n",
                        st.pid,
                        core::str::from_utf8(&st.comm).unwrap_or(""),
                        if is_snice { prio } else { sig }
                    );
                    out.extend_from_slice(line.as_bytes());
                }
            }
            Err(e) => {
                let mut msg = format!("{}: ({}): ", core::str::from_utf8(prog).unwrap_or("skill"), st.pid).into_bytes();
                append_strerror(&mut msg, e);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
                rc = 1;
            }
        }
    }

    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }
    }
    rc
}

// ============================================================================
// Dispatch
// ============================================================================

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = normalize_procps_name(program_name);
    match prog {
        b"kill" => run_kill(prog, args, sys),
        b"pgrep" | b"pkill" | b"pidwait" => run_pgrep_family(prog, args, sys),
        b"pidof" => run_pidof(prog, args, sys),
        b"pmap" => run_pmap(prog, args, sys),
        b"ps" => run_ps(prog, args, sys),
        b"pwdx" => run_pwdx(prog, args, sys),
        b"sysctl" => run_sysctl(prog, args, sys),
        b"uptime" => run_uptime(prog, args, sys),
        b"free" => run_free(prog, args, sys),
        b"watch" => run_watch(prog, args, sys),
        b"vmstat" => run_vmstat(prog, args, sys),
        b"w" => run_w(prog, args, sys),
        b"top" => run_top(prog, args, sys),
        b"slabtop" => run_slabtop(prog, args, sys),
        b"hugetop" => run_hugetop(prog, args, sys),
        b"tload" => run_tload(prog, args, sys),
        b"skill" | b"snice" => run_skill_snice(prog, args, sys),
        _ => 127,
    }
}

// ============================================================================
// Unit tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_core::utmp::UTMP_RECORD_SIZE;
    use rustbox_sys::FileStat;
    use rustbox_sys::mock::MockSys;

    fn make_utmp_record(ut_type: i16, pid: i32, line: &[u8], user: &[u8], host: &[u8], tv_sec: i32) -> Vec<u8> {
        let mut rec = alloc::vec![0u8; UTMP_RECORD_SIZE];
        rec[0..2].copy_from_slice(&ut_type.to_le_bytes());
        rec[4..8].copy_from_slice(&pid.to_le_bytes());
        let l_len = line.len().min(32);
        rec[8..8 + l_len].copy_from_slice(&line[..l_len]);
        let u_len = user.len().min(32);
        rec[44..44 + u_len].copy_from_slice(&user[..u_len]);
        let h_len = host.len().min(256);
        rec[76..76 + h_len].copy_from_slice(&host[..h_len]);
        rec[340..344].copy_from_slice(&tv_sec.to_le_bytes());
        rec
    }

    fn setup_proc_sys() -> MockSys {
        let mut sys = MockSys::default();
        sys.now_sec = 1_700_000_000;
        sys.dirs.push(b"/proc".to_vec());
        sys.dirs.push(b"/proc/100".to_vec());
        sys.dirs.push(b"/proc/100/task".to_vec());
        sys.dirs.push(b"/proc/100/task/100".to_vec());
        sys.dirs.push(b"/proc/200".to_vec());
        sys.dirs.push(b"/proc/200/task".to_vec());
        sys.dirs.push(b"/proc/200/task/200".to_vec());
        sys.dirs.push(b"/proc/200/task/201".to_vec());

        sys.files.insert(
            b"/etc/passwd".to_vec(),
            b"root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/sh\n".to_vec(),
        );
        sys.files.insert(b"/proc/uptime".to_vec(), b"3660.00 7200.00\n".to_vec());
        sys.files.insert(b"/proc/loadavg".to_vec(), b"0.42 0.35 0.28 1/120 200\n".to_vec());
        sys.files.insert(
            b"/proc/stat".to_vec(),
            b"cpu  1000 100 500 8000 200 50 50 100 0 0\n\
              cpu0 600 50 300 4000 100 25 25 50 0 0\n\
              cpu1 400 50 200 4000 100 25 25 50 0 0\n\
              intr 54321 0 0\n\
              ctxt 98765\n\
              btime 1699996340\n\
              processes 1234\n\
              procs_running 2\n\
              procs_blocked 1\n"
                .to_vec(),
        );
        sys.files.insert(
            b"/proc/meminfo".to_vec(),
            b"MemTotal:        8192000 kB\n\
              MemFree:         2048000 kB\n\
              MemAvailable:    4096000 kB\n\
              Buffers:          512000 kB\n\
              Cached:          1024000 kB\n\
              Active:          3072000 kB\n\
              Inactive:        1024000 kB\n\
              SReclaimable:     256000 kB\n\
              Shmem:             64000 kB\n\
              SwapTotal:       2048000 kB\n\
              SwapFree:        1536000 kB\n\
              HugePages_Total:       4\n\
              HugePages_Free:        2\n\
              HugePages_Rsvd:        1\n\
              HugePages_Surp:        0\n\
              Hugepagesize:       2048 kB\n\
              Hugetlb:            8192 kB\n"
                .to_vec(),
        );
        sys.files.insert(
            b"/proc/vmstat".to_vec(),
            b"pswpin 100\npswpout 200\npgpgin 3660\npgpgout 7320\n".to_vec(),
        );
        sys.files.insert(
            b"/proc/slabinfo".to_vec(),
            b"slabinfo - version: 2.1\n\
              # name            <active_objs> <num_objs> <objsize> <objperslab> <pagesperslab> : tunables <limit> <batchcount> <sharedfactor> : slabdata <active_slabs> <num_slabs> <sharedavail>\n\
              dentry               200    256    192   21    1 : tunables    0    0    0 : slabdata     12     13      0\n\
              ext4_inode_cache     100    120   1088   15    4 : tunables    0    0    0 : slabdata      8      8      0\n"
                .to_vec(),
        );
        sys.files.insert(
            b"/proc/diskstats".to_vec(),
            b"   8       0 sda 100 10 2000 50 40 5 800 20 0 70 70\n\
                 8       1 sda1 80 8 1600 40 30 4 600 15 0 55 55\n"
                .to_vec(),
        );

        // tty pts/0 => major 136, minor 0 => tty_nr = 136 << 8 = 34816
        sys.files.insert(
            b"/proc/100/stat".to_vec(),
            b"100 (bash) S 1 100 100 34816 200 4194304 10 0 0 0 150 50 0 0 20 0 1 0 100 10485760 512 18446744073709551615\n".to_vec(),
        );
        sys.files.insert(b"/proc/100/statm".to_vec(), b"2560 512 128 0 0 0 0\n".to_vec());
        sys.files.insert(b"/proc/100/status".to_vec(), b"Name:\tbash\nTgid:\t100\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n".to_vec());
        sys.files.insert(b"/proc/100/cmdline".to_vec(), b"/bin/bash\0-i\0".to_vec());

        sys.files.insert(
            b"/proc/200/stat".to_vec(),
            b"200 (worker) R 100 200 100 34816 200 4194304 20 0 0 0 500 100 0 0 20 0 2 0 200 20971520 1024 18446744073709551615\n".to_vec(),
        );
        sys.files.insert(b"/proc/200/task/200/stat".to_vec(), sys.files[b"/proc/200/stat".as_slice()].clone());
        sys.files.insert(
            b"/proc/200/task/201/stat".to_vec(),
            b"201 (worker-t2) S 100 200 100 34816 200 4194304 0 0 0 0 120 30 0 0 20 0 2 0 210 20971520 1024 18446744073709551615\n".to_vec(),
        );
        sys.files.insert(b"/proc/200/statm".to_vec(), b"5120 1024 256 0 0 0 0\n".to_vec());
        sys.files.insert(b"/proc/200/status".to_vec(), b"Name:\tworker\nTgid:\t200\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n".to_vec());
        sys.files.insert(b"/proc/200/cmdline".to_vec(), b"/usr/bin/worker\0--run\0".to_vec());
        sys.files.insert(
            b"/proc/200/smaps_rollup".to_vec(),
            b"00000000-ffffffff ---p 00000000 00:00 0\nRss:                4096 kB\nShared_Hugetlb:     2048 kB\nPrivate_Hugetlb:    2048 kB\nAnonHugePages:      2048 kB\n".to_vec(),
        );

        sys
    }

    #[test]
    fn test_vmstat_variants() {
        let mut sys = setup_proc_sys();
        assert_eq!(run(b"vmstat", &[], &mut sys), 0);
        let out = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out.contains("swpd   free   buff  cache"));
        assert!(out.contains("512000")); // swpd = 2048000 - 1536000
        assert!(out.contains("2048000")); // free

        let mut sys = setup_proc_sys();
        assert_eq!(run(b"vmstat", &[b"-a", b"-t", b"-w"], &mut sys), 0);
        let out = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out.contains("inact"));
        assert!(out.contains("active"));
        assert!(out.contains("timestamp"));

        let mut sys = setup_proc_sys();
        assert_eq!(run(b"vmstat", &[b"-f"], &mut sys), 0);
        assert!(core::str::from_utf8(&sys.stdout).unwrap().contains("1234 forks"));

        let mut sys = setup_proc_sys();
        assert_eq!(run(b"vmstat", &[b"-s"], &mut sys), 0);
        let out = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out.contains("total memory"));
        assert!(out.contains("forks"));

        let mut sys = setup_proc_sys();
        assert_eq!(run(b"vmstat", &[b"-m"], &mut sys), 0);
        assert!(core::str::from_utf8(&sys.stdout).unwrap().contains("ext4_inode_cache"));

        let mut sys = setup_proc_sys();
        assert_eq!(run(b"vmstat", &[b"-d"], &mut sys), 0);
        assert!(core::str::from_utf8(&sys.stdout).unwrap().contains("sda"));

        let mut sys = setup_proc_sys();
        assert_eq!(run(b"vmstat", &[b"-D"], &mut sys), 0);
        assert!(core::str::from_utf8(&sys.stdout).unwrap().contains("1 disks"));

        let mut sys = setup_proc_sys();
        assert_eq!(run(b"vmstat", &[b"-p", b"sda1"], &mut sys), 0);
        assert!(core::str::from_utf8(&sys.stdout).unwrap().contains("sda1"));
    }

    #[test]
    fn test_w_output_and_flags() {
        let mut sys = setup_proc_sys();
        let utmp = make_utmp_record(UTMP_USER_PROCESS as i16, 100, b"pts/0", b"alice", b"10.0.0.5", 1_699_999_000);
        sys.files.insert(b"/var/run/utmp".to_vec(), utmp);
        sys.stats.insert(
            b"/dev/pts/0".to_vec(),
            FileStat {
                rdev: 34816,
                mtime_sec: 1_699_999_950,
                ..Default::default()
            },
        );
        assert_eq!(run(b"w", &[b"-f", b"-p"], &mut sys), 0);
        let out = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out.contains("USER"));
        assert!(out.contains("FROM"));
        assert!(out.contains("WHAT"));
        assert!(out.contains("alice"));
        assert!(out.contains("pts/0"));
        assert!(out.contains("10.0.0.5"));
        assert!(out.contains("200//usr/bin/worker --run"));

        let mut sys2 = setup_proc_sys();
        sys2.files.insert(b"/run/utmp".to_vec(), sys.files[b"/var/run/utmp".as_slice()].clone());
        assert_eq!(run(b"w", &[b"-h", b"-s", b"alice"], &mut sys2), 0);
        let out2 = core::str::from_utf8(&sys2.stdout).unwrap();
        assert!(!out2.contains("USER"));
        assert!(out2.contains("alice"));
    }

    #[test]
    fn test_top_batch_and_options() {
        let mut sys = setup_proc_sys();
        assert_eq!(run(b"top", &[b"-b", b"-n1", b"-o", b"RES"], &mut sys), 0);
        let out = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out.contains("top -"));
        assert!(out.contains("Tasks:   2 total"));
        assert!(out.contains("%Cpu(s):"));
        assert!(out.contains("MiB Mem :"));
        assert!(out.contains("MiB Swap:"));
        assert!(out.contains("PID USER"));
        assert!(out.contains("worker"));
        assert!(out.contains("bash"));

        let mut sys_h = setup_proc_sys();
        assert_eq!(run(b"top", &[b"-b", b"-n", b"1", b"-H", b"-1"], &mut sys_h), 0);
        let out_h = core::str::from_utf8(&sys_h.stdout).unwrap();
        assert!(out_h.contains("Threads:   3 total"));
        assert!(out_h.contains("%Cpu0:"));
        assert!(out_h.contains("worker-t2"));
    }

    #[test]
    fn test_slabtop_once_and_sort() {
        let mut sys = setup_proc_sys();
        assert_eq!(run(b"slabtop", &[b"-o", b"-s", b"s"], &mut sys), 0);
        let out = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out.contains("Active / Total Objects"));
        assert!(out.contains("Active / Total Slabs"));
        assert!(out.contains("Active / Total Caches"));
        assert!(out.contains("Active / Total Size"));
        assert!(out.contains("Minimum / Average / Maximum Object"));
        assert!(out.contains("ext4_inode_cache"));
        assert!(out.contains("dentry"));
    }

    #[test]
    fn test_hugetop_once() {
        let mut sys = setup_proc_sys();
        sys.dirs.push(b"/sys".to_vec());
        sys.dirs.push(b"/sys/kernel".to_vec());
        sys.dirs.push(b"/sys/kernel/mm".to_vec());
        sys.dirs.push(b"/sys/kernel/mm/hugepages".to_vec());
        sys.dirs.push(b"/sys/kernel/mm/hugepages/hugepages-2048kB".to_vec());
        sys.files.insert(b"/sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages".to_vec(), b"6\n".to_vec());
        sys.files.insert(b"/sys/kernel/mm/hugepages/hugepages-2048kB/free_hugepages".to_vec(), b"4\n".to_vec());
        sys.files.insert(b"/sys/kernel/mm/hugepages/hugepages-2048kB/resv_hugepages".to_vec(), b"1\n".to_vec());
        sys.files.insert(b"/sys/kernel/mm/hugepages/hugepages-2048kB/surplus_hugepages".to_vec(), b"0\n".to_vec());
        sys.files.insert(b"/sys/kernel/mm/hugepages/hugepages-2048kB/nr_overcommit_hugepages".to_vec(), b"2\n".to_vec());

        assert_eq!(run(b"hugetop", &[b"-o", b"-H"], &mut sys), 0);
        let out = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out.contains("HugePages Summary"));
        assert!(out.contains("2Mi"));
        assert!(out.contains("200"));
        assert!(out.contains("/usr/bin/worker --run"));
    }

    #[test]
    fn test_tload_single_sample() {
        let mut sys = setup_proc_sys();
        assert_eq!(run(b"tload", &[b"-s", b"1", b"-d", b"1"], &mut sys), 0);
        let out = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out.contains("0.42 |"));
        assert!(out.contains("*"));
    }

    #[test]
    fn test_skill_and_snice() {
        let mut sys = setup_proc_sys();
        assert_eq!(run(b"skill", &[b"-l"], &mut sys), 0);
        let out = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out.contains("HUP"));
        assert!(out.contains("TERM"));

        let mut sys = setup_proc_sys();
        assert_eq!(run(b"skill", &[b"-n", b"-KILL", b"worker"], &mut sys), 0);
        assert!(core::str::from_utf8(&sys.stdout).unwrap().contains("200 (worker)"));

        let mut sys = setup_proc_sys();
        assert_eq!(run(b"snice", &[b"-n", b"+5", b"-u", b"alice"], &mut sys), 0);
        let out = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out.contains("100 (bash)"));
        assert!(out.contains("200 (worker)"));

        let mut sys = setup_proc_sys();
        assert_eq!(run(b"snice", &[b"+7", b"-p", b"200"], &mut sys), 0);
        assert_eq!(sys.niceness, 7);
    }

    #[test]
    fn test_pmap_extended_formats() {
        let mut sys = setup_proc_sys();
        sys.files.insert(
            b"/proc/200/smaps".to_vec(),
            b"0000555555554000-0000555555558000 r-xp 00000000 08:01 12345 /usr/bin/worker\n\
              Size:                 16 kB\n\
              Rss:                  12 kB\n\
              Shared_Dirty:          0 kB\n\
              Private_Dirty:         4 kB\n"
                .to_vec(),
        );
        assert_eq!(run(b"pmap", &[b"-x", b"200"], &mut sys), 0);
        let out_x = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out_x.contains("Address           Kbytes     RSS   Dirty Mode  Mapping"));
        assert!(out_x.contains("total kB              16      12       4"));

        let mut sys2 = setup_proc_sys();
        sys2.files.insert(b"/proc/200/smaps".to_vec(), sys.files[b"/proc/200/smaps".as_slice()].clone());
        assert_eq!(run(b"pmap", &[b"-X", b"200"], &mut sys2), 0);
        let out_xx = core::str::from_utf8(&sys2.stdout).unwrap();
        assert!(out_xx.contains("Address Perm   Offset Device   Inode"));
        assert!(out_xx.contains("Private_Dirty"));
    }

    #[test]
    fn test_pmap_fixes() {
        let mut sys = setup_proc_sys();
        assert_eq!(run(b"pmap", &[], &mut sys), 1);
        let err = core::str::from_utf8(&sys.stderr).unwrap();
        assert!(err.contains("Usage:"));
        assert!(err.contains("pmap [options] PID"));

        let mut sys = setup_proc_sys();
        let maps = b"0000555555554000-0000555555558000 r-xp 00000000 08:01 12345 /usr/bin/worker\n\
                     0000758d5a4f2000-0000758d5a4f3000 rw-s 00000000 00:05 99999 /SYSV00000000 (deleted)\n\
                     00007ffffffde000-00007ffffffff000 rw-p 00000000 00:00 0 [stack]\n";
        sys.files.insert(b"/proc/200/maps".to_vec(), maps.to_vec());
        sys.files.insert(
            b"/proc/200/smaps".to_vec(),
            b"0000555555554000-0000555555558000 r-xp 00000000 08:01 12345 /usr/bin/worker\n\
              Size:                 16 kB\nRss:                  12 kB\n\
              Shared_Dirty:          0 kB\nPrivate_Dirty:         0 kB\n\
              0000758d5a4f2000-0000758d5a4f3000 rw-s 00000000 00:05 99999 /SYSV00000000 (deleted)\n\
              Size:                  4 kB\nRss:                   4 kB\n\
              Shared_Dirty:          0 kB\nPrivate_Dirty:         0 kB\n\
              00007ffffffde000-00007ffffffff000 rw-p 00000000 00:00 0 [stack]\n\
              Size:                132 kB\nRss:                   8 kB\n\
              Shared_Dirty:          0 kB\nPrivate_Dirty:         8 kB\n"
                .to_vec(),
        );

        assert_eq!(run(b"pmap", &[b"-q", b"200"], &mut sys), 0);
        let out_q = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out_q.starts_with("200:   /usr/bin/worker --run\n"));
        assert!(!out_q.contains("total"));

        let mut sys = setup_proc_sys();
        sys.files.insert(b"/proc/200/maps".to_vec(), maps.to_vec());
        assert_eq!(run(b"pmap", &[b"-d", b"200"], &mut sys), 0);
        let out_d = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out_d.contains("Address           Kbytes Mode  Offset           Device    Mapping"));
        assert!(out_d.contains("008:00001"));
        assert!(out_d.contains("mapped:"));

        for combo in [b"-dq".as_slice(), b"-qd".as_slice()] {
            let mut sys = setup_proc_sys();
            sys.files.insert(b"/proc/200/maps".to_vec(), maps.to_vec());
            assert_eq!(run(b"pmap", &[combo, b"200"], &mut sys), 0);
            let out_dq = core::str::from_utf8(&sys.stdout).unwrap();
            assert!(out_dq.starts_with("200:   /usr/bin/worker --run\n"));
            assert!(!out_dq.contains("Address           Kbytes"));
            assert!(out_dq.contains("008:00001"));
            assert!(!out_dq.contains("mapped:"));
        }

        let mut sys = setup_proc_sys();
        sys.files.insert(b"/proc/200/maps".to_vec(), maps.to_vec());
        assert_eq!(run(b"pmap", &[b"-A", b"758d5a4f2000", b"200"], &mut sys), 0);
        let out_a = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out_a.contains("[ shmid=0x1869f ]"));
        assert!(!out_a.contains("worker\n"));
        assert!(!out_a.contains("[stack]"));

        let mut sys = setup_proc_sys();
        sys.files.insert(b"/proc/200/smaps".to_vec(), sys.files.get(b"/proc/200/smaps".as_slice()).cloned().unwrap_or_else(|| {
            b"0000758d5a4f2000-0000758d5a4f3000 rw-s 00000000 00:05 99999 /SYSV00000000 (deleted)\n\
              Size: 4 kB\nRss: 4 kB\nShared_Dirty: 0 kB\nPrivate_Dirty: 0 kB\n".to_vec()
        }));
        assert_eq!(run(b"pmap", &[b"-x", b"-A", b"758d5a4f2000", b"200"], &mut sys), 0);
        let out_xa = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out_xa.contains("[ shmid=0x1869f ]"));
        assert!(out_xa.contains("total kB"));
    }

    #[test]
    fn test_slabtop_fixes() {
        for pair in [[b"-o".as_slice(), b"-d", b"10"], [b"-d", b"10", b"-o"]] {
            let mut sys = setup_proc_sys();
            assert_eq!(run(b"slabtop", &pair, &mut sys), 1);
            assert!(core::str::from_utf8(&sys.stderr)
                .unwrap()
                .contains("Cannot combine -d and -o options"));
        }

        for flag in [b"a", b"b", b"c", b"l", b"n", b"o", b"s", b"u"] {
            let mut sys = setup_proc_sys();
            assert_eq!(run(b"slabtop", &[b"-o", b"-s", flag], &mut sys), 0);
            let out = core::str::from_utf8(&sys.stdout).unwrap();
            assert!(out.contains("Minimum / Average / Maximum Object : 0.19K / "));
            assert!(out.contains("0.19K"));
            assert!(!out.contains("192B"));
            assert!(!out.contains("Active / Total Size (% used)       : 32K"));
        }
    }

    #[test]
    fn test_hugetop_delay_validation() {
        let mut sys = setup_proc_sys();
        assert_eq!(run(b"hugetop", &[b"-d", b"0"], &mut sys), 1);
        assert!(core::str::from_utf8(&sys.stderr)
            .unwrap()
            .contains("hugetop: delay must be positive integer"));

        let mut sys = setup_proc_sys();
        assert_eq!(run(b"hugetop", &[b"-d", b"a"], &mut sys), 1);
        assert!(core::str::from_utf8(&sys.stderr)
            .unwrap()
            .contains("hugetop: illegal delay: 'a'"));
    }

    #[test]
    fn test_sysctl_fixes() {
        let mut sys = setup_proc_sys();
        assert_eq!(run(b"sysctl", &[], &mut sys), 1);
        assert!(core::str::from_utf8(&sys.stderr)
            .unwrap()
            .contains("Usage:\n sysctl [options] [variable[=value] ...]"));

        let mut sys = setup_proc_sys();
        sys.files.insert(b"/etc/passwd".to_vec(), b"root:x:0:0::/root:/bin/sh\n".to_vec());
        assert_eq!(run(b"sysctl", &[b"/../../etc/passwd"], &mut sys), 1);
        assert!(core::str::from_utf8(&sys.stderr)
            .unwrap()
            .contains("sysctl: Path is not under /proc/sys/: /proc/sys//../../etc/passwd"));

        let mut sys = setup_proc_sys();
        sys.files.insert(b"/proc/sys/kernel/hostname".to_vec(), b"rustbox\n".to_vec());
        assert_eq!(run(b"sysctl", &[b"kernel/hostname"], &mut sys), 0);
        assert_eq!(core::str::from_utf8(&sys.stdout).unwrap(), "kernel.hostname = rustbox\n");
    }

    #[test]
    fn test_kill_and_pwdx_fixes() {
        let mut sys = setup_proc_sys();
        assert_eq!(run(b"kill", &[], &mut sys), 1);
        assert!(core::str::from_utf8(&sys.stderr)
            .unwrap()
            .contains("Usage:\n kill [options] <pid>"));

        let mut sys = setup_proc_sys();
        assert_eq!(run(b"kill", &[b"-lHUP"], &mut sys), 0);
        assert_eq!(core::str::from_utf8(&sys.stdout).unwrap(), "1\n");

        let mut sys = setup_proc_sys();
        assert_eq!(run(b"kill", &[b"-lSIGHUP"], &mut sys), 0);
        assert_eq!(core::str::from_utf8(&sys.stdout).unwrap(), "1\n");

        let mut sys = setup_proc_sys();
        assert_eq!(run(b"kill", &[b"-l1"], &mut sys), 0);
        assert_eq!(core::str::from_utf8(&sys.stdout).unwrap(), "HUP\n");

        let mut sys = setup_proc_sys();
        assert_eq!(run(b"pwdx", &[], &mut sys), 1);
        assert!(core::str::from_utf8(&sys.stderr)
            .unwrap()
            .contains("Usage:\n pwdx [options] pid..."));

        let mut sys = setup_proc_sys();
        assert_eq!(run(b"pwdx", &[b"0"], &mut sys), 1);
        assert!(core::str::from_utf8(&sys.stderr)
            .unwrap()
            .contains("pwdx: invalid process id: 0"));
    }

    #[test]
    fn test_free_fixes() {
        let mut sys = setup_proc_sys();
        assert_eq!(run(b"free", &[b"-c", b"-2"], &mut sys), 1);
        assert!(core::str::from_utf8(&sys.stderr)
            .unwrap()
            .contains("free: failed to parse count argument: '-2': Numerical result out of range"));

        let mut sys = setup_proc_sys();
        assert_eq!(run(b"free", &[b"-c", b"0"], &mut sys), 1);
        assert!(core::str::from_utf8(&sys.stderr)
            .unwrap()
            .contains("free: failed to parse count argument: '0': Numerical result out of range"));

        let mut sys = setup_proc_sys();
        assert_eq!(run(b"free", &[b"-L"], &mut sys), 0);
        let out = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out.starts_with("SwapUse "));
        assert!(out.contains("CachUse "));
        assert!(out.contains("MemUse "));
        assert!(out.contains("MemFree "));
        assert_eq!(out.lines().count(), 1);
    }

    #[test]
    fn test_pgrep_pkill_fixes() {
        let mut sys = setup_proc_sys();
        assert_eq!(run(b"pgrep", &[b"-af", b"^/usr/bin/worker --run$"], &mut sys), 0);
        assert_eq!(core::str::from_utf8(&sys.stdout).unwrap(), "200 /usr/bin/worker --run\n");

        let mut sys = setup_proc_sys();
        assert_eq!(run(b"pgrep", &[b"-p", b"42", b"-F", b"/dev/null"], &mut sys), 1);
        assert!(core::str::from_utf8(&sys.stderr)
            .unwrap()
            .contains("pgrep: Cannot use pidfile and pid option together"));

        let mut sys = setup_proc_sys();
        assert_eq!(run(b"pgrep", &[b"-U", b","], &mut sys), 2);
        assert!(core::str::from_utf8(&sys.stderr)
            .unwrap()
            .contains("pgrep: invalid empty list"));

        let mut sys = setup_proc_sys();
        sys.files.insert(b"/proc/100/environ".to_vec(), b"PGREP_ENV_MATCH_SUFFIX=one\0".to_vec());
        sys.files.insert(b"/proc/200/environ".to_vec(), b"PGREP_ENV_MATCH=one\0".to_vec());
        assert_eq!(run(b"pgrep", &[b"--env", b"PGREP_ENV_MATCH"], &mut sys), 0);
        assert_eq!(core::str::from_utf8(&sys.stdout).unwrap(), "200\n");

        let mut sys = setup_proc_sys();
        sys.files.insert(b"/proc/100/environ".to_vec(), b"PGREP_ENV_MATCH=two\0".to_vec());
        sys.files.insert(b"/proc/200/environ".to_vec(), b"PGREP_ENV_MATCH=one\0".to_vec());
        assert_eq!(run(b"pgrep", &[b"--env", b"PGREP_ENV_MATCH=one"], &mut sys), 0);
        assert_eq!(core::str::from_utf8(&sys.stdout).unwrap(), "200\n");

        let mut sys = setup_proc_sys();
        sys.dirs.push(b"/proc/300".to_vec());
        sys.files.insert(b"/proc/300/stat".to_vec(), b"300 (foo bar) S 1 300 300 0 0 0 0 0 0 0 0 0 0 0 20 0 1 0 300 100 10 0\n".to_vec());
        sys.dirs.push(b"/proc/301".to_vec());
        sys.files.insert(b"/proc/301/stat".to_vec(), b"301 (foobar) S 1 301 301 0 0 0 0 0 0 0 0 0 0 0 20 0 1 0 301 100 10 0\n".to_vec());
        sys.dirs.push(b"/proc/302".to_vec());
        sys.files.insert(b"/proc/302/stat".to_vec(), b"302 () S 1 302 302 0 0 0 0 0 0 0 0 0 0 0 20 0 1 0 302 100 10 0\n".to_vec());
        sys.files.insert(b"/tmp/p302".to_vec(), b"302\n".to_vec());

        assert_eq!(run(b"pgrep", &[b"-Ql", b"foo bar"], &mut sys), 0);
        assert_eq!(core::str::from_utf8(&sys.stdout).unwrap(), "300 'foo bar'\n");

        let mut sys2 = setup_proc_sys();
        sys2.dirs = sys.dirs.clone();
        sys2.files = sys.files.clone();
        assert_eq!(run(b"pgrep", &[b"-Ql", b"foobar"], &mut sys2), 0);
        assert_eq!(core::str::from_utf8(&sys2.stdout).unwrap(), "301 foobar\n");

        let mut sys3 = setup_proc_sys();
        sys3.dirs = sys.dirs.clone();
        sys3.files = sys.files.clone();
        assert_eq!(run(b"pgrep", &[b"-QlF", b"/tmp/p302"], &mut sys3), 0);
        assert_eq!(core::str::from_utf8(&sys3.stdout).unwrap(), "302 ''\n");

        let mut sys = setup_proc_sys();
        assert_eq!(run(b"pkill", &[b"-0garbage", b"worker"], &mut sys), 2);
        assert!(core::str::from_utf8(&sys.stderr)
            .unwrap()
            .contains("invalid option -- '0'"));

        for flag_args in [&[&b"-H"[..], &b"worker"[..]][..], &[&b"-m"[..], &b"worker"[..]][..], &[&b"-q"[..], &b"1"[..], &b"worker"[..]][..]] {
            let mut sp = setup_proc_sys();
            let _ = run(b"pgrep", flag_args, &mut sp);
            assert!(
                !core::str::from_utf8(&sp.stderr)
                    .unwrap_or("")
                    .contains("invalid option"),
                "unexpected invalid option for pgrep {:?}",
                flag_args
            );
        }
    }

    #[test]
    fn test_ps_fixes() {
        let mut sys = setup_proc_sys();
        sys.euid = 1000;
        sys.files.insert(
            b"/etc/group".to_vec(),
            b"root:x:0:\nstaff:x:1000:\n".to_vec(),
        );
        sys.files.insert(
            b"/proc/100/status".to_vec(),
            b"Name:\tbash\nTgid:\t100\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nSigBlk:\t0000000000010000\nSigCgt:\t0000000000000002\n".to_vec(),
        );
        sys.dirs.push(b"/proc/200/fd".to_vec());
        sys.files.insert(b"/proc/200/fd/0".to_vec(), Vec::new());
        sys.files.insert(b"/proc/200/fd/1".to_vec(), Vec::new());
        sys.files.insert(b"/proc/200/fd/2".to_vec(), Vec::new());
        // Process 202 with SCHED_BATCH (policy 3) and nice 18
        sys.dirs.push(b"/proc/202".to_vec());
        sys.files.insert(
            b"/proc/202/stat".to_vec(),
            b"202 (test-schedbatch) R 100 202 100 0 0 0 0 0 0 0 10 5 0 0 38 18 1 0 300 102400 100 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 3\n".to_vec(),
        );
        sys.files.insert(
            b"/proc/202/status".to_vec(),
            b"Name:\ttest-schedbatch\nTgid:\t202\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n".to_vec(),
        );

        // Output columns
        let mut s = setup_proc_sys();
        s.files = sys.files.clone();
        s.dirs = sys.dirs.clone();
        s.euid = 1000;
        assert_eq!(run(b"ps", &[b"-o", b"%cpu,pcpu,%mem,pmem", b"200"], &mut s), 0);
        let out = core::str::from_utf8(&s.stdout).unwrap();
        assert!(out.contains("%CPU %CPU %MEM %MEM"));

        let mut s = setup_proc_sys();
        s.files = sys.files.clone();
        s.dirs = sys.dirs.clone();
        assert_eq!(
            run(b"ps", &[b"-o", b"blocked,sig_block,sigmask,caught,sigcatch,sig_catch", b"100"], &mut s),
            0
        );
        let out = core::str::from_utf8(&s.stdout).unwrap();
        assert!(out.contains("BLOCKED   BLOCKED   BLOCKED   CAUGHT    CAUGHT    CATCHED"));
        assert!(out.contains("00010000"));
        assert!(out.contains("00000002"));

        let mut s = setup_proc_sys();
        s.files = sys.files.clone();
        s.dirs = sys.dirs.clone();
        s.now_sec = 1_700_000_000;
        assert_eq!(run(b"ps", &[b"-o", b"bsdstart,start,lstart", b"200"], &mut s), 0);
        let out = core::str::from_utf8(&s.stdout).unwrap();
        assert!(out.contains("START"));
        assert!(out.contains("STARTED"));
        assert!(out.contains("2023"));

        let mut s = setup_proc_sys();
        s.files = sys.files.clone();
        s.dirs = sys.dirs.clone();
        assert_eq!(run(b"ps", &[b"-o", b"bsdtime,cputime,etime,etimes", b"200"], &mut s), 0);
        let out = core::str::from_utf8(&s.stdout).unwrap();
        assert!(out.contains("TIME"));
        assert!(out.contains("ELAPSED"));
        assert!(out.contains("00:00:06"));
        assert!(out.contains("3658"));

        let mut s = setup_proc_sys();
        s.files = sys.files.clone();
        s.dirs = sys.dirs.clone();
        assert_eq!(run(b"ps", &[b"-o", b"user,ruser,group,rgroup,uid,ruid,gid,rgid", b"200"], &mut s), 0);
        let out = core::str::from_utf8(&s.stdout).unwrap();
        assert!(out.contains("USER     RUSER    GROUP    RGROUP"));
        assert!(out.contains("alice    alice    staff    staff"));

        let mut s = setup_proc_sys();
        s.files = sys.files.clone();
        s.dirs = sys.dirs.clone();
        assert_eq!(run(b"ps", &[b"-o", b"cputimes,times", b"200"], &mut s), 0);
        let out = core::str::from_utf8(&s.stdout).unwrap();
        assert!(out.contains("TIME     TIME"));
        assert!(out.contains("6"));

        // AIX format tests
        let mut s = setup_proc_sys();
        assert_eq!(run(b"ps", &[b"-o", b"%p", b"200"], &mut s), 0);
        assert!(core::str::from_utf8(&s.stdout).unwrap().contains("PID"));

        for (spec, expected_err) in [
            (b"%p %%a".as_slice(), "error: missing AIX field descriptor"),
            (b"%p %Z", "error: unknown AIX field descriptor"),
            (b"a%a", "error: improper AIX field descriptor"),
        ] {
            let mut s = setup_proc_sys();
            assert_eq!(run(b"ps", &[b"-o", spec], &mut s), 1);
            assert!(core::str::from_utf8(&s.stderr).unwrap().contains(expected_err));
        }

        let mut s = setup_proc_sys();
        assert_eq!(run(b"ps", &[b"-o", b"%cpu,c", b"200"], &mut s), 0);
        assert!(core::str::from_utf8(&s.stdout).unwrap().contains("%CPU  C"));

        let mut s = setup_proc_sys();
        assert_eq!(run(b"ps", &[b"-o", b"%cpu c", b"200"], &mut s), 0);
        assert!(core::str::from_utf8(&s.stdout).unwrap().contains("%CPU  C"));

        let mut s = setup_proc_sys();
        assert_eq!(run(b"ps", &[b"-o", b"%cpuc", b"200"], &mut s), 0);
        let out = core::str::from_utf8(&s.stdout).unwrap();
        assert!(out.contains("COMMAND puc"));
        assert!(out.contains("worker puc"));

        // Conflicts and session leaders
        let mut s = setup_proc_sys();
        assert_eq!(run(b"ps", &[b"-a", b"g"], &mut s), 1);
        assert!(core::str::from_utf8(&s.stderr)
            .unwrap()
            .contains("error: process selection options conflict"));

        for flag in [b"-a".as_slice(), b"-d", b"-ad"] {
            let mut s = setup_proc_sys();
            s.files = sys.files.clone();
            s.dirs = sys.dirs.clone();
            assert_eq!(run(b"ps", &[flag, b"-o", b"pid,sid"], &mut s), 0);
            let out = core::str::from_utf8(&s.stdout).unwrap();
            assert!(!out.contains("100     100")); // 100 is session leader
            assert!(out.contains("200     100"));
        }

        // c option, fds, --delimiter
        let mut s = setup_proc_sys();
        assert_eq!(run(b"ps", &[b"co", b"command", b"200"], &mut s), 0);
        assert_eq!(core::str::from_utf8(&s.stdout).unwrap(), "COMMAND\nworker\n");

        let mut s = setup_proc_sys();
        s.files = sys.files.clone();
        s.dirs = sys.dirs.clone();
        assert_eq!(run(b"ps", &[b"-o", b"fds", b"200"], &mut s), 0);
        assert_eq!(core::str::from_utf8(&s.stdout).unwrap(), "FDS\n  3\n");

        let mut s = setup_proc_sys();
        assert_eq!(run(b"ps", &[b"-o", b"pid,ucmd", b"--delimiter", b":", b"200"], &mut s), 0);
        assert_eq!(core::str::from_utf8(&s.stdout).unwrap(), "PID:CMD\n200:worker\n");

        // Personalities
        for (pers, expected_hdr) in [
            (b"bsd".as_slice(), "PID TTY      STAT     TIME COMMAND"),
            (b"old", "PID TTY      STAT     TIME COMMAND"),
            (b"linux", "PID TTY          TIME CMD"),
        ] {
            let mut s = setup_proc_sys();
            s.euid = 1000;
            s.env.push((b"PS_PERSONALITY".to_vec(), pers.to_vec()));
            // Make mock pid 1 match euid 1000 and tty 34816
            s.dirs.push(b"/proc/1".to_vec());
            s.files.insert(
                b"/proc/1/stat".to_vec(),
                b"1 (init) S 0 1 1 34816 1 0 0 0 0 0 10 0 0 0 20 0 1 0 1 100 10 0\n".to_vec(),
            );
            s.files.insert(
                b"/proc/1/status".to_vec(),
                b"Name:\tinit\nTgid:\t1\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n".to_vec(),
            );
            assert_eq!(run(b"ps", &[], &mut s), 0);
            assert!(core::str::from_utf8(&s.stdout).unwrap().contains(expected_hdr));
        }

        // SCHED_BATCH
        let mut s = setup_proc_sys();
        s.files = sys.files.clone();
        s.dirs = sys.dirs.clone();
        assert_eq!(run(b"ps", &[b"--no-header", b"-o", b"comm,cls,nice", b"-ax"], &mut s), 0);
        assert!(core::str::from_utf8(&s.stdout)
            .unwrap()
            .contains("test-schedbatch B    18"));
    }
}
