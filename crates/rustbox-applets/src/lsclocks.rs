// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    days_from_civil, fd_to_clockid, format_ul_version, format_ul_warn, format_ul_warnx,
    parse_ul_pid_str, utc_parts_from_unix,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

#[derive(Clone, Copy, PartialEq, Eq)]
enum ColId {
    Type,
    Id,
    Clock,
    Name,
    Time,
    IsoTime,
    Resol,
    ResolRaw,
    RelTime,
    NsOffset,
}

// (NAME, ColId, right_align, is_json_number)
const ALL_COLS: [(&str, ColId, bool, bool); 10] = [
    ("TYPE", ColId::Type, false, false),
    ("ID", ColId::Id, true, true),
    ("CLOCK", ColId::Clock, false, false),
    ("NAME", ColId::Name, false, false),
    ("TIME", ColId::Time, true, true),
    ("ISO_TIME", ColId::IsoTime, true, false),
    ("RESOL", ColId::Resol, true, false),
    ("RESOL_RAW", ColId::ResolRaw, true, true),
    ("REL_TIME", ColId::RelTime, true, false),
    ("NS_OFFSET", ColId::NsOffset, true, true),
];

fn usage(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(rustbox_core::diag::short_program_name(program_name))
        .unwrap_or("lsclocks");
    format!(
        concat!(
            "\nUsage:\n {prog} [options]\n\n",
            "Options:\n",
            " -J, --json                 use JSON output format\n",
            " -n, --noheadings           don't print headings\n",
            " -o, --output <list>        output columns\n",
            "     --output-all           output all columns\n",
            " -r, --raw                  use raw output format\n",
            " -t, --time <clock>         show current time of single clock\n",
            " --no-discover-dynamic      do not try to discover dynamic clocks\n",
            " --no-discover-rtc          do not try to discover RTCs\n",
            " -d, --dynamic-clock <path> also display specified dynamic clock\n",
            " -c, --cpu-clock <pid>      also display CPU clock of specified process\n",
            " -x, --rtc <path>           also display specified RTC\n\n",
            " -h, --help                  display this help\n",
            " -V, --version               display version\n\n",
            "Available output columns:\n",
            "             TYPE  <string>  type\n",
            "               ID  <number>  numeric id\n",
            "            CLOCK  <string>  symbolic name\n",
            "             NAME  <string>  readable name\n",
            "             TIME  <number>  numeric time\n",
            "         ISO_TIME  <string>  human readable ISO time\n",
            "            RESOL  <string>  human readable resolution\n",
            "        RESOL_RAW  <number>  resolution\n",
            "         REL_TIME  <string>  human readable relative time\n",
            "        NS_OFFSET  <number>  namespace offset\n\n",
            "For more details see lsclocks(1).\n"
        ),
        prog = prog
    )
    .into_bytes()
}

struct ClockSpec {
    clock_type: &'static str,
    id: i32,
    no_id: bool,
    clock: String,
    name: String,
    ns_offset_name: Option<&'static str>,
    now: Option<(i64, i64)>,
    resol: Option<(i64, i64)>,
}

const SYS_CLOCKS: [(&str, i32, &str, &str, Option<&str>); 17] = [
    ("sys", 0, "CLOCK_REALTIME", "realtime", None),
    ("sys", 1, "CLOCK_MONOTONIC", "monotonic", Some("monotonic")),
    ("sys", 4, "CLOCK_MONOTONIC_RAW", "monotonic-raw", None),
    ("sys", 5, "CLOCK_REALTIME_COARSE", "realtime-coarse", None),
    ("sys", 6, "CLOCK_MONOTONIC_COARSE", "monotonic-coarse", None),
    ("sys", 7, "CLOCK_BOOTTIME", "boottime", Some("boottime")),
    ("sys", 8, "CLOCK_REALTIME_ALARM", "realtime-alarm", None),
    ("sys", 9, "CLOCK_BOOTTIME_ALARM", "boottime-alarm", None),
    ("sys", 11, "CLOCK_TAI", "tai", None),
    ("aux", 16, "CLOCK_AUX0", "auxiliary-0", None),
    ("aux", 17, "CLOCK_AUX1", "auxiliary-1", None),
    ("aux", 18, "CLOCK_AUX2", "auxiliary-2", None),
    ("aux", 19, "CLOCK_AUX3", "auxiliary-3", None),
    ("aux", 20, "CLOCK_AUX4", "auxiliary-4", None),
    ("aux", 21, "CLOCK_AUX5", "auxiliary-5", None),
    ("aux", 22, "CLOCK_AUX6", "auxiliary-6", None),
    ("aux", 23, "CLOCK_AUX7", "auxiliary-7", None),
];

fn fmt_timespec(sec: i64, nsec: i64) -> String {
    format!("{sec}.{nsec:09}")
}

fn fmt_iso_time(sec: i64, nsec: i64) -> String {
    let (y, m, d, hh, mm, ss, _) = utc_parts_from_unix(sec);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{nsec:09}+00:00")
}

fn fmt_rel_time(sec: i64, nsec: i64) -> String {
    let rem = sec % 86400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    format!("{hh}:{mm:02}:{ss:02}.{nsec:09}")
}

fn fmt_resol(sec: i64, nsec: i64) -> String {
    let ns = sec.saturating_mul(1_000_000_000).saturating_add(nsec);
    if ns >= 1_000_000_000 {
        format!("{}s", ns / 1_000_000_000)
    } else if ns >= 1_000_000 {
        format!("{}ms", ns / 1_000_000)
    } else if ns >= 1_000 {
        format!("{}us", ns / 1_000)
    } else {
        format!("{ns}ns")
    }
}

fn read_namespace_offset(sys: &dyn Sys, name: &str) -> Option<i64> {
    let raw = sys.read_file(b"/proc/self/timens_offsets").ok()?;
    let txt = core::str::from_utf8(&raw).ok()?;
    for line in txt.lines() {
        let mut toks = line.split_ascii_whitespace();
        if toks.next() == Some(name) {
            if let Some(sec_tok) = toks.next() {
                if let Ok(v) = sec_tok.parse::<i64>() {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn col_value(col: ColId, c: &ClockSpec, sys: &dyn Sys) -> Option<String> {
    match col {
        ColId::Type => Some(c.clock_type.into()),
        ColId::Id => {
            if c.no_id { None } else { Some(format!("{}", c.id)) }
        }
        ColId::Clock => {
            if c.clock.is_empty() { None } else { Some(c.clock.clone()) }
        }
        ColId::Name => {
            if c.name.is_empty() { None } else { Some(c.name.clone()) }
        }
        ColId::Time => c.now.map(|(s, ns)| fmt_timespec(s, ns)),
        ColId::IsoTime => c.now.map(|(s, ns)| fmt_iso_time(s, ns)),
        ColId::Resol => c.resol.map(|(s, ns)| fmt_resol(s, ns)),
        ColId::ResolRaw => c.resol.map(|(s, ns)| fmt_timespec(s, ns)),
        ColId::RelTime => c.now.map(|(s, ns)| fmt_rel_time(s, ns)),
        ColId::NsOffset => c
            .ns_offset_name
            .and_then(|name| read_namespace_offset(sys, name))
            .map(|off| format!("{off}")),
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn parse_clock_arg(tc: &[u8]) -> Option<i32> {
    let num_id = core::str::from_utf8(tc).ok().and_then(|s| s.parse::<i32>().ok());
    for &(_, id, cname, short, _) in &SYS_CLOCKS {
        if tc == cname.as_bytes() || tc == short.as_bytes() || num_id == Some(id) {
            return Some(id);
        }
    }
    None
}

fn add_posix_clock(
    clocks: &mut Vec<ClockSpec>,
    clock_type: &'static str,
    id: i32,
    no_id: bool,
    clock: String,
    name: String,
    ns_offset_name: Option<&'static str>,
    sys: &dyn Sys,
) {
    let now = match sys.clock_gettime_id(id) {
        Ok(ts) => Some(ts),
        Err(errno) => {
            if (16..=23).contains(&id) && errno == 22 {
                return;
            }
            None
        }
    };
    let resol = sys.clock_getres_id(id).ok();
    clocks.push(ClockSpec {
        clock_type,
        id,
        no_id,
        clock,
        name,
        ns_offset_name,
        now,
        resol,
    });
}

fn add_dynamic_clock(
    clocks: &mut Vec<ClockSpec>,
    path: &[u8],
    explicit: bool,
    program_name: &[u8],
    sys: &mut dyn Sys,
) -> bool {
    match sys.open_file_read(path) {
        Ok(fd) => {
            let clkid = fd_to_clockid(fd as u32) as i32;
            let pstr = core::str::from_utf8(path).unwrap_or("").to_string();
            add_posix_clock(clocks, "ptp", clkid, true, pstr.clone(), pstr, None, sys);
            let _ = sys.close_fd(fd);
            true
        }
        Err(errno) => {
            if explicit {
                let pstr = core::str::from_utf8(path).unwrap_or("");
                emit_stderr(
                    sys,
                    &format_ul_warn(program_name, format!("Could not open {pstr}").as_bytes(), errno),
                );
                false
            } else {
                true
            }
        }
    }
}

fn add_rtc_clock(
    clocks: &mut Vec<ClockSpec>,
    path: &[u8],
    explicit: bool,
    program_name: &[u8],
    sys: &mut dyn Sys,
) -> bool {
    let fd = match sys.open_file_read(path) {
        Ok(fd) => fd,
        Err(errno) => {
            if explicit {
                let pstr = core::str::from_utf8(path).unwrap_or("");
                emit_stderr(
                    sys,
                    &format_ul_warn(program_name, format!("Could not open {pstr}").as_bytes(), errno),
                );
                return false;
            }
            return true;
        }
    };
    let dt = match sys.rtc_read_time(fd) {
        Ok(dt) => dt,
        Err(errno) => {
            let _ = sys.close_fd(fd);
            let pstr = core::str::from_utf8(path).unwrap_or("");
            emit_stderr(
                sys,
                &format_ul_warn(
                    program_name,
                    format!("ioctl(RTC_RD_NAME) to {pstr} to read the time failed").as_bytes(),
                    errno,
                ),
            );
            return false;
        }
    };
    let _ = sys.close_fd(fd);
    let days = days_from_civil(dt.year as i64 + 1900, dt.mon as u32 + 1, dt.mday as u32);
    let secs = days * 86_400 + (dt.hour as i64) * 3600 + (dt.min as i64) * 60 + (dt.sec as i64);
    let pstr = core::str::from_utf8(path).unwrap_or("").to_string();
    clocks.push(ClockSpec {
        clock_type: "rtc",
        id: 0,
        no_id: true,
        clock: pstr.clone(),
        name: pstr,
        ns_offset_name: None,
        now: Some((secs, 0)),
        resol: None,
    });
    true
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const OPT_OUTPUT_ALL: i32 = 256;
    const OPT_NO_DYN: i32 = 257;
    const OPT_NO_RTC: i32 = 258;
    const SPECS: [OptSpec<'static>; 13] = [
        OptSpec { long: "noheadings", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
        OptSpec { long: "output", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
        OptSpec { long: "output-all", short: None, arg_kind: OptArgKind::None, val: OPT_OUTPUT_ALL },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "json", short: Some(b'J'), arg_kind: OptArgKind::None, val: b'J' as i32 },
        OptSpec { long: "raw", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
        OptSpec { long: "time", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
        OptSpec { long: "no-discover-dynamic", short: None, arg_kind: OptArgKind::None, val: OPT_NO_DYN },
        OptSpec { long: "dynamic-clock", short: Some(b'd'), arg_kind: OptArgKind::Required, val: b'd' as i32 },
        OptSpec { long: "cpu-clock", short: Some(b'c'), arg_kind: OptArgKind::Required, val: b'c' as i32 },
        OptSpec { long: "no-discover-rtc", short: None, arg_kind: OptArgKind::None, val: OPT_NO_RTC },
        OptSpec { long: "rtc", short: Some(b'x'), arg_kind: OptArgKind::Required, val: b'x' as i32 },
    ];

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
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

    let mut json = false;
    let mut noheadings = false;
    let mut raw = false;
    let mut no_rtc = false;
    let mut no_dyn = false;
    let mut time_clk: Option<Vec<u8>> = None;
    let mut outarg: Option<Vec<u8>> = None;
    let mut cols: Vec<ColId> = Vec::new();
    let mut dyn_paths: Vec<Vec<u8>> = Vec::new();
    let mut rtc_paths: Vec<Vec<u8>> = Vec::new();
    let mut cpu_pids: Vec<i32> = Vec::new();

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                return if write_stdout_checked(sys, program_name, &usage(program_name), 1).is_err() {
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
                    return if write_stdout_checked(sys, program_name, &usage(program_name), 1).is_err() {
                        1
                    } else {
                        0
                    };
                }
                x if x == b'V' as i32 => {
                    let ver = format_ul_version(program_name);
                    return if write_stdout_checked(sys, program_name, &ver, 1).is_err() { 1 } else { 0 };
                }
                x if x == b'J' as i32 => json = true,
                x if x == b'n' as i32 => noheadings = true,
                x if x == b'r' as i32 => raw = true,
                x if x == b'o' as i32 => outarg = arg.as_deref().map(|v| v.to_vec()),
                OPT_OUTPUT_ALL => cols = ALL_COLS.iter().map(|c| c.1).collect(),
                OPT_NO_RTC => no_rtc = true,
                OPT_NO_DYN => no_dyn = true,
                x if x == b't' as i32 => time_clk = arg.as_deref().map(|v| v.to_vec()),
                x if x == b'd' as i32 => {
                    if let Some(a) = arg.as_deref() {
                        dyn_paths.push(a.to_vec());
                    }
                }
                x if x == b'x' as i32 => {
                    if let Some(a) = arg.as_deref() {
                        rtc_paths.push(a.to_vec());
                    }
                }
                x if x == b'c' as i32 => {
                    let a = arg.as_deref().unwrap_or(b"");
                    match parse_ul_pid_str(a, true, false) {
                        Ok((p, _)) if p >= 0 => cpu_pids.push(p),
                        Ok(_) => {
                            emit_stderr(sys, &format_ul_warnx(program_name, b"invalid PID argument"));
                            return 1;
                        }
                        Err(errno) => {
                            emit_stderr(sys, &format_ul_warn(program_name, b"invalid PID argument", errno));
                            return 1;
                        }
                    }
                }
                _ => {}
            },
        }
    }

    if !parsed.operands.is_empty() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"unexpected operand"));
        return 1;
    }

    if json && raw {
        emit_stderr(sys, &format_ul_warnx(program_name, b"options --json and --raw are mutually exclusive"));
        return 1;
    }

    if let Some(ref tc) = time_clk {
        if let Some(id) = parse_clock_arg(tc) {
            match sys.clock_gettime_id(id) {
                Ok((s, ns)) => {
                    let out = format!("{}\n", fmt_timespec(s, ns));
                    return if write_stdout_checked(sys, program_name, out.as_bytes(), 1).is_err() {
                        1
                    } else {
                        0
                    };
                }
                Err(errno) => {
                    emit_stderr(sys, &format_ul_warn(program_name, b"failed to get time", errno));
                    return 1;
                }
            }
        }
        let name = core::str::from_utf8(tc).unwrap_or("");
        emit_stderr(sys, &format_ul_warnx(program_name, format!("Unknown clock: {name}").as_bytes()));
        return 1;
    }

    if cols.is_empty() {
        cols = Vec::from([
            ColId::Id,
            ColId::Name,
            ColId::Type,
            ColId::Time,
            ColId::Resol,
            ColId::IsoTime,
        ]);
    }
    if outarg.is_none() {
        outarg = sys.env_var(b"LSCLOCKS_COLUMNS");
    }
    if let Some(ref oa) = outarg {
        let mut slice = oa.as_slice();
        if let Some(rest) = slice.strip_prefix(b"+") {
            slice = rest;
        } else {
            cols.clear();
        }
        for part in slice.split(|&b| b == b',') {
            if part.is_empty() {
                continue;
            }
            if let Some(found) = ALL_COLS.iter().find(|c| c.0.as_bytes().eq_ignore_ascii_case(part)) {
                cols.push(found.1);
            } else {
                let s = core::str::from_utf8(part).unwrap_or("");
                emit_stderr(sys, &format_ul_warnx(program_name, format!("unknown column: {s}").as_bytes()));
                return 1;
            }
        }
    }

    let mut clocks: Vec<ClockSpec> = Vec::new();
    for &(clock_type, id, cname, short, ns_off) in &SYS_CLOCKS {
        add_posix_clock(
            &mut clocks,
            clock_type,
            id,
            false,
            cname.into(),
            short.into(),
            ns_off,
            sys,
        );
    }

    if !no_dyn {
        if let Ok(entries) = sys.read_dir(b"/dev") {
            let mut ptps: Vec<Vec<u8>> = entries
                .into_iter()
                .filter_map(|(e, _)| {
                    if e.starts_with(b"ptp") && e.len() > 3 && e[3..].iter().all(|b| b.is_ascii_digit()) {
                        let mut p = b"/dev/".to_vec();
                        p.extend_from_slice(&e);
                        Some(p)
                    } else {
                        None
                    }
                })
                .collect();
            ptps.sort();
            for p in ptps {
                add_dynamic_clock(&mut clocks, &p, false, program_name, sys);
            }
        }
    }
    for dp in &dyn_paths {
        if !add_dynamic_clock(&mut clocks, dp, true, program_name, sys) {
            return 1;
        }
    }

    if !no_rtc {
        if let Ok(entries) = sys.read_dir(b"/dev") {
            let mut rtcs: Vec<Vec<u8>> = entries
                .into_iter()
                .filter_map(|(e, _)| {
                    if e.starts_with(b"rtc") && e.len() > 3 && e[3..].iter().all(|b| b.is_ascii_digit()) {
                        let mut p = b"/dev/".to_vec();
                        p.extend_from_slice(&e);
                        Some(p)
                    } else {
                        None
                    }
                })
                .collect();
            rtcs.sort();
            for rp in rtcs {
                add_rtc_clock(&mut clocks, &rp, false, program_name, sys);
            }
        }
    }
    for rp in &rtc_paths {
        if !add_rtc_clock(&mut clocks, rp, true, program_name, sys) {
            return 1;
        }
    }

    for pid in cpu_pids {
        let target = if pid == 0 { sys.getpid() } else { pid };
        // Linux per-process sched CPU clock: ((~(uint32_t)pid) << 3) | CPUCLOCK_SCHED (2)
        let clkid = (((!(target as u32)) << 3) | 2) as i32;
        if let Err(errno) = sys.clock_getres_id(clkid) {
            emit_stderr(
                sys,
                &format_ul_warn(
                    program_name,
                    format!("Could not get CPU clock of process {pid}").as_bytes(),
                    errno,
                ),
            );
            return 1;
        }
        add_posix_clock(
            &mut clocks,
            "cpu",
            clkid,
            true,
            String::new(),
            format!("{pid}"),
            None,
            sys,
        );
    }

    let rows: Vec<Vec<Option<String>>> = clocks
        .iter()
        .map(|c| cols.iter().map(|&col| col_value(col, c, sys)).collect())
        .collect();

    if json {
        let mut out = String::from("{\n   \"clocks\": [\n");
        for (r_idx, row) in rows.iter().enumerate() {
            if r_idx == 0 {
                out.push_str("      {\n");
            }
            for (c_idx, col) in cols.iter().enumerate() {
                let meta = ALL_COLS.iter().find(|x| x.1 == *col).unwrap();
                let key = meta.0.to_ascii_lowercase();
                let val_str = match &row[c_idx] {
                    Some(v) if meta.3 => v.clone(),
                    Some(v) => json_escape(v),
                    None => String::from("null"),
                };
                out.push_str(&format!("         \"{key}\": {val_str}"));
                if c_idx + 1 < cols.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            if r_idx + 1 < rows.len() {
                out.push_str("      },{\n");
            } else {
                out.push_str("      }\n");
            }
        }
        out.push_str("   ]\n}\n");
        return if write_stdout_checked(sys, program_name, out.as_bytes(), 1).is_err() { 1 } else { 0 };
    }

    if raw {
        let mut out = String::new();
        if !noheadings {
            for (i, col) in cols.iter().enumerate() {
                let meta = ALL_COLS.iter().find(|x| x.1 == *col).unwrap();
                if i > 0 {
                    out.push(' ');
                }
                out.push_str(meta.0);
            }
            out.push('\n');
        }
        for row in &rows {
            for (i, val) in row.iter().enumerate() {
                if i > 0 {
                    out.push(' ');
                }
                if let Some(v) = val {
                    out.push_str(v);
                }
            }
            out.push('\n');
        }
        return if write_stdout_checked(sys, program_name, out.as_bytes(), 1).is_err() { 1 } else { 0 };
    }

    let mut widths: Vec<usize> = cols
        .iter()
        .map(|col| ALL_COLS.iter().find(|x| x.1 == *col).unwrap().0.len())
        .collect();
    for row in &rows {
        for (i, val) in row.iter().enumerate() {
            if let Some(v) = val {
                if v.len() > widths[i] {
                    widths[i] = v.len();
                }
            }
        }
    }

    let mut out = String::new();
    if !noheadings {
        let mut line = String::new();
        for (i, col) in cols.iter().enumerate() {
            let meta = ALL_COLS.iter().find(|x| x.1 == *col).unwrap();
            if i > 0 {
                line.push(' ');
            }
            let is_last = i + 1 == cols.len();
            if meta.2 {
                line.push_str(&format!("{:>w$}", meta.0, w = widths[i]));
            } else if !is_last {
                line.push_str(&format!("{:<w$}", meta.0, w = widths[i]));
            } else {
                line.push_str(meta.0);
            }
        }
        out.push_str(line.trim_end_matches(' '));
        out.push('\n');
    }
    for row in &rows {
        let mut line = String::new();
        for (i, val) in row.iter().enumerate() {
            let meta = ALL_COLS.iter().find(|x| x.1 == cols[i]).unwrap();
            if i > 0 {
                line.push(' ');
            }
            let s = val.as_deref().unwrap_or("");
            let is_last = i + 1 == cols.len();
            if meta.2 {
                line.push_str(&format!("{:>w$}", s, w = widths[i]));
            } else if !is_last {
                line.push_str(&format!("{:<w$}", s, w = widths[i]));
            } else {
                line.push_str(s);
            }
        }
        out.push_str(line.trim_end_matches(' '));
        out.push('\n');
    }

    if write_stdout_checked(sys, program_name, out.as_bytes(), 1).is_err() { 1 } else { 0 }
}
