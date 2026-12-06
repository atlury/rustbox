// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    days_from_civil, format_ctime_utc, format_ul_try_help, format_ul_version, format_ul_warn,
    format_ul_warnx, fputs_careful_append, parse_ul_s32_or_err, utc_parts_from_unix,
};
use rustbox_core::utmp::{MONTH_ABBR, unix_to_ymd_hms_utc};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const UTMPX_SIZE: usize = 384;
const SHUTDOWN_TIME: i16 = 254;
const RUN_LVL: i16 = 1;
const BOOT_TIME: i16 = 2;
const NEW_TIME: i16 = 3;
const OLD_TIME: i16 = 4;
const USER_PROCESS: i16 = 7;
const DEAD_PROCESS: i16 = 8;

const R_CRASH: u8 = 1;
const R_DOWN: u8 = 2;
const R_NOW: u8 = 3;
const R_PHANTOM: u8 = 4;
const R_TIMECHANGE: u8 = 5;
const R_NORMAL: u8 = 6;
const R_REBOOT: u8 = 7;
const R_REBOOT_CRASH: u8 = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
enum TimeFmt {
    Notime,
    Short,
    Full,
    Iso,
}

fn trim_cstring(bytes: &[u8]) -> Vec<u8> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    bytes[..end].to_vec()
}

fn format_short_time(sec: i64) -> String {
    const WDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    let (_y, month, day, hh, mm, _ss, wday) = utc_parts_from_unix(sec);
    let w = WDAYS.get(wday).copied().unwrap_or("???");
    let m = core::str::from_utf8(
        MONTH_ABBR
            .get((month as usize).saturating_sub(1))
            .copied()
            .unwrap_or(b"???"),
    )
    .unwrap_or("???");
    format!("{w} {m} {day:2} {hh:02}:{mm:02}")
}

fn format_hm(sec: i64) -> String {
    let (_y, _m, _d, hh, mm, _) = unix_to_ymd_hms_utc(sec);
    format!("{hh:02}:{mm:02}")
}

fn format_iso_utc(sec: i64) -> String {
    let (y, m, d, hh, mm, ss) = unix_to_ymd_hms_utc(sec);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}+00:00")
}

fn parse_last_timestamp(arg: &[u8]) -> Option<i64> {
    let s = core::str::from_utf8(arg).ok()?.trim();
    if let Some(rest) = s.strip_prefix('@') {
        return rest.parse::<i64>().ok();
    }
    if s.len() == 14 && s.bytes().all(|b| b.is_ascii_digit()) {
        let y = s[0..4].parse::<i64>().ok()?;
        let m = s[4..6].parse::<u32>().ok()?;
        let d = s[6..8].parse::<u32>().ok()?;
        let hh = s[8..10].parse::<i64>().ok()?;
        let mm = s[10..12].parse::<i64>().ok()?;
        let ss = s[12..14].parse::<i64>().ok()?;
        return Some(days_from_civil(y, m, d) * 86400 + hh * 3600 + mm * 60 + ss);
    }
    let (date_s, time_s) = if let Some(pos) = s.find([' ', 'T']) {
        (&s[..pos], Some(&s[pos + 1..]))
    } else {
        (s, None)
    };
    let dp: Vec<&str> = date_s.split('-').collect();
    if dp.len() != 3 {
        return None;
    }
    let y = dp[0].parse::<i64>().ok()?;
    let m = dp[1].parse::<u32>().ok()?;
    let d = dp[2].parse::<u32>().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let mut hh = 0i64;
    let mut mm = 0i64;
    let mut ss = 0i64;
    if let Some(ts) = time_s {
        let ts_clean = ts.trim_end_matches('Z');
        let tp: Vec<&str> = ts_clean.split(':').collect();
        if tp.len() < 2 || tp.len() > 3 {
            return None;
        }
        hh = tp[0].parse::<i64>().ok()?;
        mm = tp[1].parse::<i64>().ok()?;
        if tp.len() == 3 {
            ss = tp[2].parse::<i64>().ok()?;
        }
    }
    Some(days_from_civil(y, m, d) * 86400 + hh * 3600 + mm * 60 + ss)
}

fn usage(program_name: &[u8], is_lastb: bool) -> Vec<u8> {
    let prog = core::str::from_utf8(short_program_name(program_name)).unwrap_or("last");
    let def_file = if is_lastb { "/var/log/btmp" } else { "/var/log/wtmp" };
    format!(
        concat!(
            "\nUsage:\n {prog} [options] [<username>...] [<tty>...]\n\n",
            "Show a listing of last logged in users.\n\n",
            "Options:\n",
            " -<number>            how many lines to show\n",
            " -a, --hostlast       display hostnames in the last column\n",
            " -d, --dns            translate the IP number back into a hostname\n",
            " -f, --file <file>    use a specific file instead of {def_file}\n",
            " -F, --fulltimes      print full login and logout times and dates\n",
            " -i, --ip             display IP numbers in numbers-and-dots notation\n",
            " -n, --limit <number> how many lines to show\n",
            " -p, --present <time> display who were present at the specified time\n",
            " -R, --nohostname     don't display the hostname field\n",
            " -s, --since <time>   display the lines since the specified time\n",
            " -t, --until <time>   display the lines until the specified time\n",
            " -T, --tab-separated  use tabs as delimiters\n",
            "     --time-format <format>  show timestamps in the specified <format>:\n",
            "                               notime|short|full|iso\n",
            " -w, --fullnames      display full user and domain names\n",
            " -x, --system         display system shutdown entries and run level changes\n\n",
            " -h, --help           display this help\n",
            " -V, --version        display version\n\n",
            "For more details see last(1).\n"
        ),
        prog = prog,
        def_file = def_file
    )
    .into_bytes()
}

#[derive(Clone)]
struct Utmpx {
    ut_type: i16,
    ut_pid: i32,
    ut_line: Vec<u8>,
    ut_user: Vec<u8>,
    ut_host: Vec<u8>,
    ut_addr_v6: [u32; 4],
    tv_sec: i64,
}

fn parse_utmpx(rec: &[u8]) -> Utmpx {
    let ut_type = i16::from_le_bytes([rec[0], rec[1]]);
    let ut_pid = i32::from_le_bytes([rec[4], rec[5], rec[6], rec[7]]);
    let ut_line = trim_cstring(&rec[8..40]);
    let ut_user = trim_cstring(&rec[44..76]);
    let ut_host = trim_cstring(&rec[76..332]);
    let tv_sec = i32::from_le_bytes([rec[340], rec[341], rec[342], rec[343]]) as i64;
    let a0 = u32::from_le_bytes([rec[348], rec[349], rec[350], rec[351]]);
    let a1 = u32::from_le_bytes([rec[352], rec[353], rec[354], rec[355]]);
    let a2 = u32::from_le_bytes([rec[356], rec[357], rec[358], rec[359]]);
    let a3 = u32::from_le_bytes([rec[360], rec[361], rec[362], rec[363]]);
    Utmpx {
        ut_type,
        ut_pid,
        ut_line,
        ut_user,
        ut_host,
        ut_addr_v6: [a0, a1, a2, a3],
        tv_sec,
    }
}

fn format_ipv6_rfc5952(bytes: [u8; 16]) -> String {
    let mut segs = [0u16; 8];
    for i in 0..8 {
        segs[i] = u16::from_be_bytes([bytes[i * 2], bytes[i * 2 + 1]]);
    }
    let mut best_start = None;
    let mut best_len = 1usize;
    let mut i = 0usize;
    while i < 8 {
        if segs[i] == 0 {
            let start = i;
            while i < 8 && segs[i] == 0 {
                i += 1;
            }
            let len = i - start;
            if len > best_len {
                best_len = len;
                best_start = Some(start);
            }
        } else {
            i += 1;
        }
    }
    let mut out = String::new();
    let mut idx = 0usize;
    while idx < 8 {
        if best_start == Some(idx) {
            out.push_str("::");
            idx += best_len;
            if idx >= 8 {
                break;
            }
        } else {
            if idx > 0 && !out.ends_with("::") {
                out.push(':');
            }
            out.push_str(&format!("{:x}", segs[idx]));
            idx += 1;
        }
    }
    out
}

fn format_ip(u: &Utmpx) -> Option<String> {
    if u.ut_addr_v6 == [0, 0, 0, 0] {
        return None;
    }
    if u.ut_addr_v6[1] == 0 && u.ut_addr_v6[2] == 0 && u.ut_addr_v6[3] == 0 {
        let b = u.ut_addr_v6[0].to_le_bytes();
        return Some(format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]));
    }
    let mut raw = [0u8; 16];
    for (idx, word) in u.ut_addr_v6.iter().enumerate() {
        raw[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    Some(format_ipv6_rfc5952(raw))
}

fn resolve_ptr_hostname(sys: &mut dyn Sys, u: &Utmpx) -> Option<String> {
    use rustbox_core::dns::{
        DnsAnswer, IpAddr, QTYPE_PTR, decode_dns_response, encode_dns_query, parse_ipv4,
        parse_ipv6, parse_resolv_conf,
    };
    use rustbox_sys::{SockAddrIn4, SockAddrIn6};

    if u.ut_addr_v6 == [0, 0, 0, 0] {
        return None;
    }
    let target_ip = if u.ut_addr_v6[1] == 0 && u.ut_addr_v6[2] == 0 && u.ut_addr_v6[3] == 0 {
        IpAddr::V4(u.ut_addr_v6[0].to_le_bytes())
    } else {
        let mut raw = [0u8; 16];
        for (idx, word) in u.ut_addr_v6.iter().enumerate() {
            raw[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        IpAddr::V6(raw)
    };

    if let Ok(hosts) = sys.read_file(b"/etc/hosts") {
        for raw_line in hosts.split(|&b| b == b'\n') {
            let line = match raw_line.iter().position(|&b| b == b'#') {
                Some(p) => &raw_line[..p],
                None => raw_line,
            };
            let mut toks = line
                .split(|&b| b == b' ' || b == b'\t')
                .filter(|s| !s.is_empty());
            let Some(ip_tok) = toks.next() else { continue };
            let parsed = parse_ipv4(ip_tok)
                .map(IpAddr::V4)
                .or_else(|| parse_ipv6(ip_tok).map(IpAddr::V6));
            if parsed == Some(target_ip) {
                if let Some(host_tok) = toks.next() {
                    return Some(String::from_utf8_lossy(host_tok).into_owned());
                }
            }
        }
    }

    let qname = match target_ip {
        IpAddr::V4(b) => format!("{}.{}.{}.{}.in-addr.arpa", b[3], b[2], b[1], b[0]),
        IpAddr::V6(b) => {
            let mut s = String::with_capacity(72);
            for byte in b.iter().rev() {
                s.push_str(&format!("{:x}.{:x}.", byte & 0x0f, byte >> 4));
            }
            s.push_str("ip6.arpa");
            s
        }
    };
    let conf = sys
        .read_file(b"/etc/resolv.conf")
        .map(|d| parse_resolv_conf(&d))
        .unwrap_or_default();
    if let Ok(pkt) = encode_dns_query(0x554c, qname.as_bytes(), QTYPE_PTR) {
        for ns in conf.nameservers {
            let fd = match ns {
                IpAddr::V4(_) => sys.net_socket(2, 2, 0),
                IpAddr::V6(_) => sys.net_socket(10, 2, 0),
            };
            let Ok(fd) = fd else { continue };
            let send_res = match ns {
                IpAddr::V4(ip) => sys.net_sendto_v4(fd, &pkt, 0, SockAddrIn4 { ip, port: 53 }),
                IpAddr::V6(ip) => sys.net_sendto_v6(
                    fd,
                    &pkt,
                    0,
                    SockAddrIn6 {
                        ip,
                        port: 53,
                        flowinfo: 0,
                        scope_id: 0,
                    },
                ),
            };
            if send_res.is_ok() {
                let mut rbuf = [0u8; 1500];
                let recv = sys.net_recvfrom(fd, &mut rbuf, 0, 1500);
                let _ = sys.close_fd(fd);
                if let Ok((n, _, _)) = recv {
                    if let Ok(ans) = decode_dns_response(&rbuf[..n], 0x554c) {
                        for a in ans {
                            if let DnsAnswer::Ptr(name) = a {
                                return Some(String::from_utf8_lossy(&name).into_owned());
                            }
                        }
                    }
                }
            } else {
                let _ = sys.close_fd(fd);
            }
        }
    }
    format_ip(u)
}

fn get_boot_time_sec(sys: &dyn Sys, now_sec: i64) -> i64 {
    if let Ok(raw) = sys.read_file(b"/proc/stat") {
        if let Ok(s) = core::str::from_utf8(&raw) {
            for line in s.lines() {
                if let Some(rest) = line.strip_prefix("btime ") {
                    if let Ok(bt) = rest.trim().parse::<i64>() {
                        return bt;
                    }
                }
            }
        }
    }
    if let Ok((bt, _)) = sys.clock_boottime_timespec() {
        return now_sec - bt;
    }
    0
}

fn is_phantom(sys: &dyn Sys, u: &Utmpx, boot_time_sec: i64) -> bool {
    if u.tv_sec < boot_time_sec {
        return true;
    }
    let mut found_user = false;
    if let Ok(passwd) = sys.read_file(b"/etc/passwd") {
        for line in passwd.split(|&b| b == b'\n') {
            if let Some(name) = line.split(|&b| b == b':').next() {
                if name == u.ut_user.as_slice() {
                    found_user = true;
                    break;
                }
            }
        }
    }
    if !found_user {
        return true;
    }
    if !u.ut_line.starts_with(b":") {
        let mut dev = b"/dev/".to_vec();
        dev.extend_from_slice(&u.ut_line);
        if sys.stat(&dev, true).is_err() {
            return true;
        }
    }
    false
}

fn trunc_field(raw: &[u8], max_len: usize, fullnames: bool) -> String {
    if !fullnames && raw.len() > max_len && max_len > 0 {
        let mut buf = raw[..max_len].to_vec();
        buf[max_len - 1] = b'*';
        String::from_utf8_lossy(&buf).into_owned()
    } else {
        let take = raw.len().min(max_len);
        String::from_utf8_lossy(&raw[..take]).into_owned()
    }
}

struct LastCtl<'a> {
    showhost: bool,
    altlist: bool,
    useip: bool,
    usedns: bool,
    fullnames: bool,
    name_len: usize,
    domain_len: usize,
    time_fmt: TimeFmt,
    sep: char,
    present: Option<i64>,
    maxrecs: Option<i32>,
    operands: &'a [&'a [u8]],
    currentdate: i64,
    recsdone: i32,
}

fn list_record(
    ctl: &mut LastCtl<'_>,
    p: &Utmpx,
    logout_time: i64,
    what: u8,
    out_buf: &mut Vec<u8>,
    sys: &mut dyn Sys,
) -> bool {
    let mut utline_bytes = p.ut_line.clone();
    if utline_bytes.starts_with(b"ftp") && utline_bytes.get(3).is_some_and(|b| b.is_ascii_digit()) {
        utline_bytes.truncate(3);
    }
    if utline_bytes.starts_with(b"uucp") && utline_bytes.get(4).is_some_and(|b| b.is_ascii_digit()) {
        utline_bytes.truncate(4);
    }

    if !ctl.operands.is_empty() {
        let matched = ctl.operands.iter().any(|&w| {
            p.ut_user.as_slice() == w
                || utline_bytes.as_slice() == w
                || (utline_bytes.starts_with(b"tty") && &utline_bytes[3..] == w)
        });
        if !matched {
            return false;
        }
    }

    let utmp_time = p.tv_sec;
    if let Some(pr) = ctl.present {
        if pr < utmp_time {
            return false;
        }
        if logout_time > 0 && logout_time < pr {
            return false;
        }
    }

    let (in_len, out_len) = match ctl.time_fmt {
        TimeFmt::Notime => (0usize, 0usize),
        TimeFmt::Short => (16, 7),
        TimeFmt::Full => (24, 26),
        TimeFmt::Iso => (25, 27),
    };

    let logintime = match ctl.time_fmt {
        TimeFmt::Notime => String::new(),
        TimeFmt::Short => format_short_time(utmp_time),
        TimeFmt::Full => String::from_utf8_lossy(&format_ctime_utc(utmp_time)).into_owned(),
        TimeFmt::Iso => format_iso_utc(utmp_time),
    };

    let secs = logout_time - utmp_time;
    let mins = (secs / 60) % 60;
    let hours = (secs / 3600) % 24;
    let days = secs / 86400;

    let mut logouttime = match ctl.time_fmt {
        TimeFmt::Notime => String::new(),
        TimeFmt::Short => format!("- {}", format_hm(logout_time)),
        TimeFmt::Full => format!("- {}", String::from_utf8_lossy(&format_ctime_utc(logout_time))),
        TimeFmt::Iso => format!("- {}", format_iso_utc(logout_time)),
    };

    let mut length = if logout_time == ctl.currentdate {
        if ctl.time_fmt == TimeFmt::Full || ctl.time_fmt == TimeFmt::Iso {
            logouttime = String::from("  still running");
            String::new()
        } else {
            logouttime = String::from("  still");
            String::from("running")
        }
    } else if days != 0 {
        format!("({days}+{:02}:{:02})", hours.abs(), mins.abs())
    } else if hours != 0 || secs >= 0 {
        format!(" ({hours:02}:{:02})", mins.abs())
    } else {
        format!(" (-00:{:02})", mins.abs())
    };

    match what {
        R_CRASH | R_REBOOT_CRASH => logouttime = String::from("- crash"),
        R_DOWN => logouttime = String::from("- down "),
        R_NOW => {
            if ctl.time_fmt == TimeFmt::Full || ctl.time_fmt == TimeFmt::Iso {
                logouttime = String::from("  still logged in");
                length.clear();
            } else {
                logouttime = String::from("  still");
                length = String::from("logged in");
            }
        }
        R_PHANTOM => {
            if ctl.time_fmt == TimeFmt::Full || ctl.time_fmt == TimeFmt::Iso {
                logouttime = String::from("  gone - no logout");
                length.clear();
            } else if ctl.time_fmt == TimeFmt::Short {
                logouttime = String::from("   gone");
                length = String::from("- no logout");
            } else {
                logouttime.clear();
                length = String::from("no logout");
            }
        }
        R_TIMECHANGE => {
            logouttime.clear();
            length.clear();
        }
        _ => {}
    }

    let user_s = trunc_field(&p.ut_user, ctl.name_len, ctl.fullnames);
    let utline_s = trunc_field(&utline_bytes, 12, true);
    let domain_raw = if ctl.useip {
        format_ip(p).unwrap_or_else(|| String::from_utf8_lossy(&p.ut_host).into_owned())
    } else if ctl.usedns {
        resolve_ptr_hostname(sys, p).unwrap_or_else(|| String::from_utf8_lossy(&p.ut_host).into_owned())
    } else {
        String::from_utf8_lossy(&p.ut_host).into_owned()
    };

    let in_s = &logintime[..logintime.len().min(in_len)];
    let out_s = &logouttime[..logouttime.len().min(out_len)];
    let sep = ctl.sep;

    let final_s = if ctl.showhost {
        if !ctl.altlist {
            let dom_s = trunc_field(domain_raw.as_bytes(), ctl.domain_len, ctl.fullnames);
            format!("{user_s:<8}{sep}{utline_s:<12}{sep}{dom_s:<16}{sep}{in_s:<in_len$}{sep}{out_s:<out_len$}{sep}{length}")
        } else {
            format!("{user_s:<8}{sep}{utline_s:<12}{sep}{in_s:<in_len$}{sep}{out_s:<out_len$}{sep}{length:<12}{sep}{domain_raw}")
        }
    } else {
        format!("{user_s:<8}{sep}{utline_s:<12}{sep}{in_s:<in_len$}{sep}{out_s:<out_len$}{sep}{length}")
    };

    let trimmed = final_s.trim_end_matches(|c: char| c == ' ' || c == '\t');
    fputs_careful_append(out_buf, trimmed.as_bytes(), b'*', false, 0);
    out_buf.push(b'\n');

    ctl.recsdone += 1;
    matches!(ctl.maxrecs, Some(m) if m > 0 && ctl.recsdone >= m)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let is_lastb = short_program_name(program_name) == b"lastb";
    let mut specs: Vec<OptSpec<'static>> = Vec::from([
        OptSpec { long: "limit", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "file", short: Some(b'f'), arg_kind: OptArgKind::Required, val: b'f' as i32 },
        OptSpec { long: "nohostname", short: Some(b'R'), arg_kind: OptArgKind::None, val: b'R' as i32 },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
        OptSpec { long: "hostlast", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
        OptSpec { long: "since", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
        OptSpec { long: "until", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
        OptSpec { long: "present", short: Some(b'p'), arg_kind: OptArgKind::Required, val: b'p' as i32 },
        OptSpec { long: "system", short: Some(b'x'), arg_kind: OptArgKind::None, val: b'x' as i32 },
        OptSpec { long: "dns", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
        OptSpec { long: "ip", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
        OptSpec { long: "fulltimes", short: Some(b'F'), arg_kind: OptArgKind::None, val: b'F' as i32 },
        OptSpec { long: "fullnames", short: Some(b'w'), arg_kind: OptArgKind::None, val: b'w' as i32 },
        OptSpec { long: "tab-separated", short: Some(b'T'), arg_kind: OptArgKind::None, val: b'T' as i32 },
        OptSpec { long: "time-format", short: None, arg_kind: OptArgKind::Required, val: 256 },
    ]);
    for d in b'0'..=b'9' {
        specs.push(OptSpec { long: "", short: Some(d), arg_kind: OptArgKind::None, val: d as i32 });
    }

    let parsed = match parse_getopt_long(
        program_name,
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

    let mut showhost = true;
    let mut name_len = 8usize;
    let mut domain_len = 16usize;
    let mut fullnames = false;
    let mut extended = false;
    let mut maxrecs: Option<i32> = None;
    let mut files: Vec<Vec<u8>> = Vec::new();
    let mut useip = false;
    let mut usedns = false;
    let mut altlist = false;
    let mut time_fmt = TimeFmt::Short;
    let mut seen_f = false;
    let mut seen_tf = false;
    let mut since: Option<i64> = None;
    let mut until: Option<i64> = None;
    let mut present: Option<i64> = None;
    let mut sep = ' ';

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                return if write_stdout_checked(sys, program_name, &usage(program_name, is_lastb), 1).is_err() {
                    1
                } else {
                    0
                };
            }
            OptEvent::Version => {
                let ver = format_ul_version(program_name);
                return if write_stdout_checked(sys, program_name, &ver, 1).is_err() { 1 } else { 0 };
            }
            OptEvent::Option { val, arg } => match *val {
                x if x == b'h' as i32 => {
                    return if write_stdout_checked(sys, program_name, &usage(program_name, is_lastb), 1).is_err() {
                        1
                    } else {
                        0
                    };
                }
                x if x == b'V' as i32 => {
                    let ver = format_ul_version(program_name);
                    return if write_stdout_checked(sys, program_name, &ver, 1).is_err() { 1 } else { 0 };
                }
                x if x == b'R' as i32 => showhost = false,
                x if x == b'x' as i32 => extended = true,
                x if x == b'n' as i32 => {
                    let a = arg.as_deref().unwrap_or(b"");
                    match parse_ul_s32_or_err(program_name, a, b"failed to parse number") {
                        Ok(n) => maxrecs = Some(n),
                        Err(e) => { emit_stderr(sys, &e); return 1; }
                    }
                }
                x if x == b'f' as i32 => files.push(arg.as_deref().unwrap_or(b"").to_vec()),
                x if x == b'd' as i32 => usedns = true,
                x if x == b'i' as i32 => useip = true,
                x if x == b'a' as i32 => altlist = true,
                x if x == b'F' as i32 => {
                    if seen_tf {
                        emit_stderr(sys, &format_ul_warnx(program_name, b"options --fulltimes and --time-format are mutually exclusive"));
                        emit_stderr(sys, &format_ul_try_help(program_name));
                        return 1;
                    }
                    seen_f = true;
                    time_fmt = TimeFmt::Full;
                }
                x if x == b'p' as i32 => {
                    let a = arg.as_deref().unwrap_or(b"");
                    let Some(sec) = parse_last_timestamp(a) else {
                        let s = core::str::from_utf8(a).unwrap_or("");
                        emit_stderr(sys, &format_ul_warnx(program_name, format!("invalid time value \"{s}\"").as_bytes()));
                        return 1;
                    };
                    present = Some(sec);
                }
                x if x == b's' as i32 => {
                    let a = arg.as_deref().unwrap_or(b"");
                    let Some(sec) = parse_last_timestamp(a) else {
                        let s = core::str::from_utf8(a).unwrap_or("");
                        emit_stderr(sys, &format_ul_warnx(program_name, format!("invalid time value \"{s}\"").as_bytes()));
                        return 1;
                    };
                    since = Some(sec);
                }
                x if x == b't' as i32 => {
                    let a = arg.as_deref().unwrap_or(b"");
                    let Some(sec) = parse_last_timestamp(a) else {
                        let s = core::str::from_utf8(a).unwrap_or("");
                        emit_stderr(sys, &format_ul_warnx(program_name, format!("invalid time value \"{s}\"").as_bytes()));
                        return 1;
                    };
                    until = Some(sec);
                }
                x if x == b'w' as i32 => {
                    fullnames = true;
                    name_len = 32;
                    domain_len = 256;
                }
                x if (b'0' as i32..=b'9' as i32).contains(&x) => {
                    let d = x - b'0' as i32;
                    maxrecs = Some(maxrecs.unwrap_or(0) * 10 + d);
                }
                256 => {
                    if seen_f {
                        emit_stderr(sys, &format_ul_warnx(program_name, b"options --fulltimes and --time-format are mutually exclusive"));
                        emit_stderr(sys, &format_ul_try_help(program_name));
                        return 1;
                    }
                    seen_tf = true;
                    let a = arg.as_deref().unwrap_or(b"");
                    time_fmt = match a {
                        b"notime" => TimeFmt::Notime,
                        b"short" => TimeFmt::Short,
                        b"full" => TimeFmt::Full,
                        b"iso" => TimeFmt::Iso,
                        _ => {
                            let s = core::str::from_utf8(a).unwrap_or("");
                            emit_stderr(sys, &format_ul_warnx(program_name, format!("unknown time format: {s}").as_bytes()));
                            return 1;
                        }
                    };
                }
                x if x == b'T' as i32 => sep = '\t',
                _ => {}
            },
        }
    }

    if files.is_empty() {
        files.push(if is_lastb { b"/var/log/btmp".to_vec() } else { b"/var/log/wtmp".to_vec() });
    }

    let now_sec = sys.clock_realtime_sec().unwrap_or(0);
    let boot_time_sec = get_boot_time_sec(sys, now_sec);

    for path in &files {
        let data = match sys.read_file(path) {
            Ok(d) => d,
            Err(errno) => {
                let mut msg = b"cannot open ".to_vec();
                msg.extend_from_slice(path);
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                return 1;
            }
        };
        let nrecs = data.len() / UTMPX_SIZE;
        let begintime = if nrecs > 0 {
            parse_utmpx(&data[..UTMPX_SIZE]).tv_sec
        } else {
            sys.stat(path, true).map(|s| s.ctime_sec).unwrap_or(now_sec)
        };

        let mut ctl = LastCtl {
            showhost,
            altlist,
            useip,
            usedns,
            fullnames,
            name_len,
            domain_len,
            time_fmt,
            sep,
            present,
            maxrecs,
            operands: &parsed.operands,
            currentdate: now_sec,
            recsdone: 0,
        };

        let mut lastboot = 0i64;
        let mut lastrch = now_sec;
        let mut lastdown = now_sec;
        let mut whydown = R_CRASH;
        let mut down = false;
        let mut ulist: Vec<Utmpx> = Vec::new();
        let mut out_buf = Vec::new();
        let mut quit = nrecs == 0;

        for idx in (0..nrecs).rev() {
            if quit {
                break;
            }
            let mut u = parse_utmpx(&data[idx * UTMPX_SIZE..(idx + 1) * UTMPX_SIZE]);
            if let Some(s) = since {
                if u.tv_sec < s {
                    continue;
                }
            }
            if let Some(un) = until {
                if un < u.tv_sec {
                    continue;
                }
            }
            if is_lastb {
                quit = list_record(&mut ctl, &u, u.tv_sec, R_NORMAL, &mut out_buf, sys);
                continue;
            }

            if u.ut_line.starts_with(b"~") {
                if u.ut_user.starts_with(b"shutdown") {
                    u.ut_type = SHUTDOWN_TIME;
                } else if u.ut_user.starts_with(b"reboot") {
                    u.ut_type = BOOT_TIME;
                } else if u.ut_user.starts_with(b"runlevel") {
                    u.ut_type = RUN_LVL;
                }
            } else {
                if u.ut_type != DEAD_PROCESS
                    && !u.ut_user.is_empty()
                    && !u.ut_line.is_empty()
                    && !u.ut_user.starts_with(b"LOGIN")
                {
                    u.ut_type = USER_PROCESS;
                }
                if u.ut_user.is_empty() {
                    u.ut_type = DEAD_PROCESS;
                }
                if u.ut_user.starts_with(b"date") {
                    if u.ut_line.starts_with(b"|") {
                        u.ut_type = OLD_TIME;
                    }
                    if u.ut_line.starts_with(b"{") {
                        u.ut_type = NEW_TIME;
                    }
                }
            }

            let mut fallthrough_dead = false;
            match u.ut_type {
                SHUTDOWN_TIME => {
                    if extended {
                        u.ut_line = b"system down".to_vec();
                        quit = list_record(&mut ctl, &u, lastboot, R_NORMAL, &mut out_buf, sys);
                    }
                    lastdown = u.tv_sec;
                    lastrch = u.tv_sec;
                    down = true;
                }
                OLD_TIME | NEW_TIME => {
                    if extended {
                        u.ut_line = if u.ut_type == NEW_TIME {
                            b"new time".to_vec()
                        } else {
                            b"old time".to_vec()
                        };
                        quit = list_record(&mut ctl, &u, lastdown, R_TIMECHANGE, &mut out_buf, sys);
                    }
                }
                BOOT_TIME => {
                    u.ut_line = b"system boot".to_vec();
                    if lastdown > lastboot && lastdown != ctl.currentdate {
                        quit = list_record(&mut ctl, &u, lastboot, R_REBOOT_CRASH, &mut out_buf, sys);
                    } else {
                        quit = list_record(&mut ctl, &u, lastdown, R_REBOOT, &mut out_buf, sys);
                    }
                    lastboot = u.tv_sec;
                    down = true;
                }
                RUN_LVL => {
                    let x = (u.ut_pid & 255) as u8;
                    if extended {
                        u.ut_line = format!("(to lvl {})", x as char).into_bytes();
                        quit = list_record(&mut ctl, &u, lastrch, R_NORMAL, &mut out_buf, sys);
                    }
                    if x == b'0' || x == b'6' {
                        lastdown = u.tv_sec;
                        down = true;
                        u.ut_type = SHUTDOWN_TIME;
                    }
                    lastrch = u.tv_sec;
                }
                USER_PROCESS => {
                    let mut c_matched = false;
                    let mut i = 0usize;
                    while i < ulist.len() {
                        if ulist[i].ut_line == u.ut_line {
                            if !c_matched {
                                quit = list_record(&mut ctl, &u, ulist[i].tv_sec, R_NORMAL, &mut out_buf, sys);
                                c_matched = true;
                            }
                            ulist.remove(i);
                        } else {
                            i += 1;
                        }
                    }
                    if !c_matched {
                        let what = if lastboot == 0 {
                            if is_phantom(sys, &u, boot_time_sec) { R_PHANTOM } else { R_NOW }
                        } else {
                            whydown
                        };
                        quit = list_record(&mut ctl, &u, lastboot, what, &mut out_buf, sys);
                    }
                    fallthrough_dead = true;
                }
                DEAD_PROCESS => {
                    fallthrough_dead = true;
                }
                _ => {}
            }

            if fallthrough_dead && !u.ut_line.is_empty() {
                ulist.insert(0, u.clone());
            }

            if down {
                lastboot = u.tv_sec;
                whydown = if u.ut_type == SHUTDOWN_TIME { R_DOWN } else { R_CRASH };
                ulist.clear();
                down = false;
            }
        }

        if time_fmt != TimeFmt::Notime {
            let base = short_program_name(path);
            let bt = match time_fmt {
                TimeFmt::Iso => format_iso_utc(begintime).into_bytes(),
                _ => format_ctime_utc(begintime),
            };
            out_buf.push(b'\n');
            out_buf.extend_from_slice(base);
            out_buf.extend_from_slice(b" begins ");
            out_buf.extend_from_slice(&bt);
            out_buf.push(b'\n');
        }

        if write_stdout_checked(sys, program_name, &out_buf, 1).is_err() {
            return 1;
        }
    }

    0
}
