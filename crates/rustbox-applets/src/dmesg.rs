// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::{format_error, short_program_name};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    dmesg_kmsg_fac, dmesg_kmsg_pri, format_ul_version, parse_ul_s32_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 26] = [
    OptSpec { long: "clear", short: Some(b'C'), arg_kind: OptArgKind::None, val: b'C' as i32 },
    OptSpec { long: "read-clear", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "console-off", short: Some(b'D'), arg_kind: OptArgKind::None, val: b'D' as i32 },
    OptSpec { long: "console-on", short: Some(b'E'), arg_kind: OptArgKind::None, val: b'E' as i32 },
    OptSpec { long: "file", short: Some(b'F'), arg_kind: OptArgKind::Required, val: b'F' as i32 },
    OptSpec { long: "kmsg-file", short: Some(b'K'), arg_kind: OptArgKind::Required, val: b'K' as i32 },
    OptSpec { long: "facility", short: Some(b'f'), arg_kind: OptArgKind::Required, val: b'f' as i32 },
    OptSpec { long: "human", short: Some(b'H'), arg_kind: OptArgKind::None, val: b'H' as i32 },
    OptSpec { long: "json", short: Some(b'J'), arg_kind: OptArgKind::None, val: b'J' as i32 },
    OptSpec { long: "kernel", short: Some(b'k'), arg_kind: OptArgKind::None, val: b'k' as i32 },
    OptSpec { long: "color", short: Some(b'L'), arg_kind: OptArgKind::Optional, val: b'L' as i32 },
    OptSpec { long: "level", short: Some(b'l'), arg_kind: OptArgKind::Required, val: b'l' as i32 },
    OptSpec { long: "console-level", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
    OptSpec { long: "nopager", short: Some(b'P'), arg_kind: OptArgKind::None, val: b'P' as i32 },
    OptSpec { long: "force-prefix", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
    OptSpec { long: "raw", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "noescape", short: None, arg_kind: OptArgKind::None, val: 256 },
    OptSpec { long: "syslog", short: Some(b'S'), arg_kind: OptArgKind::None, val: b'S' as i32 },
    OptSpec { long: "buffer-size", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
    OptSpec { long: "userspace", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
    OptSpec { long: "follow", short: Some(b'w'), arg_kind: OptArgKind::None, val: b'w' as i32 },
    OptSpec { long: "follow-new", short: Some(b'W'), arg_kind: OptArgKind::None, val: b'W' as i32 },
    OptSpec { long: "decode", short: Some(b'x'), arg_kind: OptArgKind::None, val: b'x' as i32 },
    OptSpec { long: "show-delta", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "reltime", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
    OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
];

// Split additional options cleanly.
const EXTRA_SPECS: [OptSpec<'static>; 6] = [
    OptSpec { long: "ctime", short: Some(b'T'), arg_kind: OptArgKind::None, val: b'T' as i32 },
    OptSpec { long: "notime", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
    OptSpec { long: "time-format", short: None, arg_kind: OptArgKind::Required, val: 257 },
    OptSpec { long: "since", short: None, arg_kind: OptArgKind::Required, val: 258 },
    OptSpec { long: "until", short: None, arg_kind: OptArgKind::Required, val: 259 },
    OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
];

const LEVEL_NAMES: [&str; 8] = [
    "emerg", "alert", "crit", "err", "warn", "notice", "info", "debug",
];

const FACILITY_NAMES: [&str; 24] = [
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news",
    "uucp", "cron", "authpriv", "ftp", "res0", "res1", "res2", "res3",
    "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(short_program_name(program_name)).unwrap_or("dmesg");
    format!(
        "\nUsage:\n {prog} [options]\n\n\
         Display or control the kernel ring buffer.\n\n\
         Options:\n \
         -C, --clear                 clear the kernel ring buffer\n \
         -c, --read-clear            read and clear all messages\n \
         -D, --console-off           disable printing messages to console\n \
         -E, --console-on            enable printing messages to console\n \
         -F, --file <file>           use the file instead of the kernel log buffer\n \
         -K, --kmsg-file <file>      use the file in kmsg format\n \
         -f, --facility <list>       restrict output to defined facilities\n \
         -H, --human                 human readable output\n \
         -J, --json                  use JSON output format\n \
         -k, --kernel                display kernel messages\n \
         -L, --color[=<when>]        colorize messages (auto, always or never)\n                               \
                                     colors are enabled by default\n \
         -l, --level <list>          restrict output to defined levels\n \
         -n, --console-level <level> set level of messages printed to console\n \
         -P, --nopager               do not pipe output into a pager\n \
         -p, --force-prefix          force timestamp output on each line of multi-line messages\n \
         -r, --raw                   print the raw message buffer\n     \
             --noescape              don't escape unprintable character\n \
         -S, --syslog                force to use syslog(2) rather than /dev/kmsg\n \
         -s, --buffer-size <size>    buffer size to query the kernel ring buffer\n \
         -u, --userspace             display userspace messages\n \
         -w, --follow                wait for new messages\n \
         -W, --follow-new            wait and print only new messages\n \
         -x, --decode                decode facility and level to readable string\n \
         -d, --show-delta            show time delta between printed messages\n \
         -e, --reltime               show local time and time delta in readable format\n \
         -T, --ctime                 show human-readable timestamp (may be inaccurate!)\n \
         -t, --notime                don't show any timestamp with messages\n     \
             --time-format <format>  show timestamp using the given format:\n                               \
                                     [delta|reltime|ctime|notime|iso|raw]\n\
         Suspending/resume will make ctime and iso timestamps inaccurate.\n     \
             --since <time>          display the lines since the specified time\n     \
             --until <time>          display the lines until the specified time\n\n \
         -h, --help                  display this help\n \
         -V, --version               display version\n\n\
         Supported log facilities:\n\
         {space4}kern - kernel messages\n\
         {space4}user - random user-level messages\n\
         {space4}mail - mail system\n\
         {space2}daemon - system daemons\n\
         {space4}auth - security/authorization messages\n\
         {space2}syslog - messages generated internally by syslogd\n\
         {space5}lpr - line printer subsystem\n\
         {space4}news - network news subsystem\n\
         {space4}uucp - UUCP subsystem\n\
         {space4}cron - clock daemon\n\
         {space1}authpriv - security/authorization messages (private)\n\
         {space5}ftp - FTP daemon\n\
         {space4}res0 - reserved 0\n\
         {space4}res1 - reserved 1\n\
         {space4}res2 - reserved 2\n\
         {space4}res3 - reserved 3\n\
         {space2}local0 - local use 0\n\
         {space2}local1 - local use 1\n\
         {space2}local2 - local use 2\n\
         {space2}local3 - local use 3\n\
         {space2}local4 - local use 4\n\
         {space2}local5 - local use 5\n\
         {space2}local6 - local use 6\n\
         {space2}local7 - local use 7\n\n\
         Supported log levels (priorities):\n\
         {space3}emerg - system is unusable\n\
         {space3}alert - action must be taken immediately\n\
         {space4}crit - critical conditions\n\
         {space5}err - error conditions\n\
         {space4}warn - warning conditions\n\
         {space2}notice - normal but significant condition\n\
         {space4}info - informational\n\
         {space3}debug - debug-level messages\n\n\
         For more details see dmesg(1).\n",
        prog = prog,
        space1 = " ",
        space2 = "  ",
        space3 = "   ",
        space4 = "    ",
        space5 = "     ",
    )
    .into_bytes()
}

fn parse_level_token(tok: &str) -> Result<usize, ()> {
    if let Ok(n) = tok.parse::<usize>() {
        if n < LEVEL_NAMES.len() {
            return Ok(n);
        }
        return Err(());
    }
    let lower = tok.to_ascii_lowercase();
    match lower.as_str() {
        "emerg" | "panic" => Ok(0),
        "alert" => Ok(1),
        "crit" => Ok(2),
        "err" | "error" => Ok(3),
        "warn" | "warning" => Ok(4),
        "notice" => Ok(5),
        "info" => Ok(6),
        "debug" => Ok(7),
        _ => Err(()),
    }
}

fn parse_facility_token(tok: &str) -> Result<usize, ()> {
    if let Ok(n) = tok.parse::<usize>() {
        if n < FACILITY_NAMES.len() {
            return Ok(n);
        }
        return Err(());
    }
    let lower = tok.to_ascii_lowercase();
    FACILITY_NAMES
        .iter()
        .position(|&name| name == lower)
        .ok_or(())
}

fn parse_level_list(list: &[u8], prog: &str) -> Result<u8, Vec<u8>> {
    let s = core::str::from_utf8(list).unwrap_or("");
    let mut mask = 0u8;
    for raw in s.split(',') {
        if raw.is_empty() {
            return Err(format!("{prog}: unknown level '{s}'\n").into_bytes());
        }
        let plus_end = raw.ends_with('+');
        let plus_start = raw.starts_with('+');
        let core_tok = raw.trim_matches('+');
        let idx = parse_level_token(core_tok)
            .map_err(|()| format!("{prog}: unknown level '{raw}'\n").into_bytes())?;
        if plus_end {
            for k in idx..LEVEL_NAMES.len() {
                mask |= 1 << k;
            }
        } else if plus_start {
            for k in 0..=idx {
                mask |= 1 << k;
            }
        } else {
            mask |= 1 << idx;
        }
    }
    Ok(mask)
}

fn parse_facility_list(list: &[u8], prog: &str) -> Result<u32, Vec<u8>> {
    let s = core::str::from_utf8(list).unwrap_or("");
    let mut mask = 0u32;
    for raw in s.split(',') {
        if raw.is_empty() {
            return Err(format!("{prog}: unknown facility '{s}'\n").into_bytes());
        }
        let idx = parse_facility_token(raw)
            .map_err(|()| format!("{prog}: unknown facility '{raw}'\n").into_bytes())?;
        mask |= 1 << idx;
    }
    Ok(mask)
}

struct Record<'a> {
    fac: Option<usize>,
    lev: Option<usize>,
    sec: Option<i64>,
    usec: Option<i64>,
    msg: &'a [u8],
}

fn parse_syslog_lines(data: &[u8]) -> Vec<Record<'_>> {
    let mut out = Vec::new();
    for line in data.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let mut fac = None;
        let mut lev = None;
        let mut sec = None;
        let mut usec = None;
        let mut rest = line;
        if rest.starts_with(b"<") {
            if let Some(gt) = rest.iter().position(|&b| b == b'>') {
                if let Ok(pri) = core::str::from_utf8(&rest[1..gt])
                    .unwrap_or("")
                    .parse::<u32>()
                {
                    let f = dmesg_kmsg_fac(pri) as usize;
                    let l = dmesg_kmsg_pri(pri) as usize;
                    if f < FACILITY_NAMES.len() {
                        fac = Some(f);
                    }
                    if l < LEVEL_NAMES.len() {
                        lev = Some(l);
                    }
                    rest = &rest[gt + 1..];
                }
            }
        }
        if rest.starts_with(b"[") {
            if let Some(rb) = rest.iter().position(|&b| b == b']') {
                let inner = core::str::from_utf8(&rest[1..rb]).unwrap_or("").trim();
                if let Some((s_str, u_str)) = inner.split_once('.') {
                    if let (Ok(s), Ok(u)) = (s_str.parse::<i64>(), u_str.parse::<i64>()) {
                        sec = Some(s);
                        usec = Some(u);
                        rest = &rest[rb + 1..];
                        if rest.starts_with(b" ") {
                            rest = &rest[1..];
                        }
                    }
                }
            }
        }
        out.push(Record { fac, lev, sec, usec, msg: rest });
    }
    out
}

fn parse_kmsg_lines(data: &[u8]) -> Vec<Record<'_>> {
    let mut out = Vec::new();
    for line in data.split(|&b| b == b'\n') {
        if line.is_empty() || line.starts_with(b" ") {
            continue;
        }
        let Some(semi) = line.iter().position(|&b| b == b';') else {
            continue;
        };
        let meta = core::str::from_utf8(&line[..semi]).unwrap_or("");
        let mut parts = meta.split(',');
        let pri = parts.next().and_then(|p| p.parse::<u32>().ok());
        let _seq = parts.next();
        let ts_usec = parts.next().and_then(|p| p.parse::<i64>().ok());
        let fac = pri.map(|v| dmesg_kmsg_fac(v) as usize).filter(|&f| f < FACILITY_NAMES.len());
        let lev = pri.map(|v| dmesg_kmsg_pri(v) as usize).filter(|&l| l < LEVEL_NAMES.len());
        out.push(Record {
            fac,
            lev,
            sec: ts_usec.map(|u| u / 1_000_000),
            usec: ts_usec.map(|u| u % 1_000_000),
            msg: &line[semi + 1..],
        });
    }
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut all_specs = Vec::with_capacity(SPECS.len() + EXTRA_SPECS.len());
    all_specs.extend_from_slice(&SPECS);
    all_specs.extend_from_slice(&EXTRA_SPECS);

    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &all_specs,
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

    let prog = core::str::from_utf8(short_program_name(program_name)).unwrap_or("dmesg");
    let mut file_path: Option<Vec<u8>> = None;
    let mut kmsg_file: Option<Vec<u8>> = None;
    let mut level_mask: u8 = 0xff;
    let mut fac_mask: u32 = 0xffff_ffff;
    let mut decode = false;
    let mut raw = false;
    let mut notime = false;
    let mut json = false;
    let mut action_clear = false;
    let mut action_read_clear = false;
    let mut console_off = false;
    let mut console_on = false;
    let mut console_level: Option<usize> = None;
    let mut bufsize_opt: Option<usize> = None;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help | OptEvent::Option { val: 104, .. } => {
                let h = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &h, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Version | OptEvent::Option { val: 86, .. } => {
                let v = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &v, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Option { val: 108, arg: Some(a) } => match parse_level_list(a, prog) {
                Ok(m) => level_mask = m,
                Err(msg) => {
                    emit_stderr(sys, &msg);
                    return 1;
                }
            },
            OptEvent::Option { val: 102, arg: Some(a) } => match parse_facility_list(a, prog) {
                Ok(m) => fac_mask = m,
                Err(msg) => {
                    emit_stderr(sys, &msg);
                    return 1;
                }
            },
            OptEvent::Option { val: 110, arg: Some(a) } => {
                let s = core::str::from_utf8(a).unwrap_or("");
                match parse_level_token(s) {
                    Ok(lvl) => console_level = Some(lvl),
                    Err(()) => {
                        emit_stderr(sys, format!("{prog}: unknown level '{s}'\n").as_bytes());
                        return 1;
                    }
                }
            }
            OptEvent::Option { val: 70, arg: Some(a) } => file_path = Some(a.to_vec()),
            OptEvent::Option { val: 75, arg: Some(a) } => kmsg_file = Some(a.to_vec()),
            OptEvent::Option { val: 120, .. } => decode = true,
            OptEvent::Option { val: 114, .. } => raw = true,
            OptEvent::Option { val: 116, .. } => notime = true,
            OptEvent::Option { val: 74, .. } => json = true,
            OptEvent::Option { val: 67, .. } => action_clear = true,
            OptEvent::Option { val: 99, .. } => action_read_clear = true,
            OptEvent::Option { val: 68, .. } => console_off = true,
            OptEvent::Option { val: 69, .. } => console_on = true,
            OptEvent::Option { val: 107, .. } => fac_mask = 1 << 0,
            OptEvent::Option { val: 117, .. } => fac_mask &= !(1 << 0),
            OptEvent::Option { val: 115, arg: Some(a) } => {
                match parse_ul_s32_or_err(program_name, a, b"failed to parse buffer size") {
                    Ok(v) if v > 0 => bufsize_opt = Some(v as usize),
                    Ok(_) => {
                        emit_stderr(sys, format!("{prog}: buffer size must be > 0\n").as_bytes());
                        return 1;
                    }
                    Err(e) => {
                        emit_stderr(sys, &e);
                        return 1;
                    }
                }
            }
            _ => {}
        }
    }

    if console_off {
        if let Err(e) = sys.klogctl_call(6, 0) {
            emit_stderr(sys, &format_error(program_name, Some(e), b"klogctl failed"));
            return 1;
        }
        return 0;
    }
    if console_on {
        if let Err(e) = sys.klogctl_call(7, 0) {
            emit_stderr(sys, &format_error(program_name, Some(e), b"klogctl failed"));
            return 1;
        }
        return 0;
    }
    if let Some(lvl) = console_level {
        if let Err(e) = sys.klogctl_call(8, (lvl + 1) as i32) {
            emit_stderr(sys, &format_error(program_name, Some(e), b"klogctl failed"));
            return 1;
        }
        return 0;
    }
    if action_clear {
        if let Err(e) = sys.klogctl_call(5, 0) {
            emit_stderr(sys, &format_error(program_name, Some(e), b"klogctl failed"));
            return 1;
        }
        return 0;
    }

    let (data, is_kmsg) = if let Some(path) = file_path.as_deref().or(kmsg_file.as_deref()) {
        let fd = match sys.open_file_read(path) {
            Ok(fd) => fd,
            Err(e) => {
                let mut m = Vec::from(&b"cannot open "[..]);
                m.extend_from_slice(path);
                emit_stderr(sys, &format_error(program_name, Some(e), &m));
                return 1;
            }
        };
        let st = match sys.fstat_fd(fd) {
            Ok(s) => s,
            Err(e) => {
                let _ = sys.close_fd(fd);
                let mut m = Vec::from(&b"stat of "[..]);
                m.extend_from_slice(path);
                m.extend_from_slice(b" failed");
                emit_stderr(sys, &format_error(program_name, Some(e), &m));
                return 1;
            }
        };
        if st.size <= 0 {
            let _ = sys.close_fd(fd);
            let mut m = Vec::from(&b"cannot mmap: "[..]);
            m.extend_from_slice(path);
            emit_stderr(sys, &format_error(program_name, Some(22), &m));
            return 1;
        }
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            match sys.read_fd(fd, &mut tmp) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(e) => {
                    let _ = sys.close_fd(fd);
                    emit_stderr(sys, &format_error(program_name, Some(e), b"read failed"));
                    return 1;
                }
            }
        }
        let _ = sys.close_fd(fd);
        (buf, kmsg_file.is_some())
    } else {
        let sz = bufsize_opt.unwrap_or_else(|| {
            sys.klogctl_call(10, 0).unwrap_or(16384).max(16384) as usize
        });
        let mut buf = alloc::vec![0u8; sz];
        let syslog_op = if action_read_clear { 4 } else { 3 };
        match sys.klogctl_read_buf(syslog_op, &mut buf) {
            Ok(n) => {
                buf.truncate(n);
                (buf, false)
            }
            Err(e) => {
                emit_stderr(sys, &format_error(program_name, Some(e), b"read kernel buffer failed"));
                return 1;
            }
        }
    };

    if raw && !json && !decode && level_mask == 0xff && fac_mask == 0xffff_ffff {
        return match write_stdout_checked(sys, program_name, &data, 1) {
            Ok(()) => 0,
            Err(c) => c,
        };
    }

    let records = if is_kmsg {
        parse_kmsg_lines(&data)
    } else {
        parse_syslog_lines(&data)
    };

    let mut out = String::new();
    if json {
        out.push_str("{\n   \"dmesg\": [\n");
    }
    let mut first_json = true;
    for rec in records {
        if let Some(l) = rec.lev {
            if (level_mask & (1 << l)) == 0 {
                continue;
            }
        }
        if let Some(f) = rec.fac {
            if (fac_mask & (1 << f)) == 0 {
                continue;
            }
        }
        let msg_str = String::from_utf8_lossy(rec.msg);
        if json {
            if !first_json {
                out.push_str(",\n");
            }
            first_json = false;
            out.push_str("      {");
            if let Some(s) = rec.sec {
                out.push_str(&format!("\"time\": \"{}.{:06}\", ", s, rec.usec.unwrap_or(0)));
            }
            out.push_str(&format!("\"msg\": \"{}\"", msg_str.replace('\\', "\\\\").replace('"', "\\\"")));
            out.push('}');
            continue;
        }
        if decode {
            let fnm = rec.fac.and_then(|i| FACILITY_NAMES.get(i).copied()).unwrap_or("kern");
            let lnm = rec.lev.and_then(|i| LEVEL_NAMES.get(i).copied()).unwrap_or("info");
            out.push_str(&format!("{fnm:<6}:{lnm:<6}: "));
        }
        if !notime {
            if let Some(s) = rec.sec {
                out.push_str(&format!("[{:5}.{:06}] ", s, rec.usec.unwrap_or(0)));
            }
        }
        out.push_str(&msg_str);
        out.push('\n');
    }
    if json {
        out.push_str("\n   ]\n}\n");
    }

    match write_stdout_checked(sys, program_name, out.as_bytes(), 1) {
        Ok(()) => 0,
        Err(c) => c,
    }
}
