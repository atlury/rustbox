// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    clockid_to_fd, fd_to_clockid, format_ul_version, format_ul_warn, format_ul_warnx,
    utc_parts_from_unix,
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

const ALL_COLS: [(&str, ColId, bool); 10] = [
    ("TYPE", ColId::Type, false),
    ("ID", ColId::Id, true),
    ("CLOCK", ColId::Clock, false),
    ("NAME", ColId::Name, false),
    ("TIME", ColId::Time, true),
    ("ISO_TIME", ColId::IsoTime, false),
    ("RESOL", ColId::Resol, true),
    ("RESOL_RAW", ColId::ResolRaw, true),
    ("REL_TIME", ColId::RelTime, false),
    ("NS_OFFSET", ColId::NsOffset, true),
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
    clock: String,
    name: String,
    is_rtc: bool,
}

const SYS_CLOCKS: [(i32, &str, &str); 9] = [
    (0, "CLOCK_REALTIME", "realtime"),
    (1, "CLOCK_MONOTONIC", "monotonic"),
    (4, "CLOCK_MONOTONIC_RAW", "monotonic-raw"),
    (5, "CLOCK_REALTIME_COARSE", "realtime-coarse"),
    (6, "CLOCK_MONOTONIC_COARSE", "monotonic-coarse"),
    (7, "CLOCK_BOOTTIME", "boottime"),
    (8, "CLOCK_REALTIME_ALARM", "realtime-alarm"),
    (9, "CLOCK_BOOTTIME_ALARM", "boottime-alarm"),
    (11, "CLOCK_TAI", "tai"),
];

fn fmt_iso_time(sec: i64, nsec: i64) -> String {
    let (y, m, d, hh, mm, ss, _) = utc_parts_from_unix(sec);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02},{nsec:09}+00:00")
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

fn col_value(col: ColId, c: &ClockSpec, sys: &mut dyn Sys) -> (Option<String>, bool) {
    match col {
        ColId::Type => (Some(c.clock_type.into()), false),
        ColId::Id => {
            if c.is_rtc { (None, true) } else { (Some(format!("{}", c.id)), true) }
        }
        ColId::Clock => {
            if c.clock.is_empty() { (None, false) } else { (Some(c.clock.clone()), false) }
        }
        ColId::Name => {
            if c.name.is_empty() { (None, false) } else { (Some(c.name.clone()), false) }
        }
        ColId::Time => {
            if let Ok((s, ns)) = sys.clock_gettime_id(c.id) {
                let ns_total = (s as i128) * 1_000_000_000 + (ns as i128);
                (Some(format!("{ns_total}")), true)
            } else {
                (None, true)
            }
        }
        ColId::IsoTime => {
            if let Ok((s, ns)) = sys.clock_gettime_id(c.id) {
                (Some(fmt_iso_time(s, ns)), false)
            } else {
                (None, false)
            }
        }
        ColId::Resol => {
            if c.is_rtc {
                (None, false)
            } else if let Ok((s, ns)) = sys.clock_getres_id(c.id) {
                (Some(fmt_resol(s, ns)), false)
            } else {
                (None, false)
            }
        }
        ColId::ResolRaw => {
            if c.is_rtc {
                (None, true)
            } else if let Ok((s, ns)) = sys.clock_getres_id(c.id) {
                let total = s.saturating_mul(1_000_000_000).saturating_add(ns);
                (Some(format!("{total}")), true)
            } else {
                (None, true)
            }
        }
        ColId::RelTime => {
            if let Ok((s, ns)) = sys.clock_gettime_id(c.id) {
                (Some(fmt_rel_time(s, ns)), false)
            } else {
                (None, false)
            }
        }
        ColId::NsOffset => (None, true),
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

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const OPT_OUTPUT_ALL: i32 = 256;
    const OPT_NO_RTC: i32 = 257;
    const OPT_NO_DYN: i32 = 258;
    const SPECS: [OptSpec<'static>; 13] = [
        OptSpec { long: "json", short: Some(b'J'), arg_kind: OptArgKind::None, val: b'J' as i32 },
        OptSpec { long: "noheadings", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
        OptSpec { long: "output", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
        OptSpec { long: "output-all", short: None, arg_kind: OptArgKind::None, val: OPT_OUTPUT_ALL },
        OptSpec { long: "raw", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
        OptSpec { long: "time", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
        OptSpec { long: "no-discover-rtc", short: None, arg_kind: OptArgKind::None, val: OPT_NO_RTC },
        OptSpec { long: "no-discover-dynamic", short: None, arg_kind: OptArgKind::None, val: OPT_NO_DYN },
        OptSpec { long: "dynamic-clock", short: Some(b'd'), arg_kind: OptArgKind::Required, val: b'd' as i32 },
        OptSpec { long: "cpu-clock", short: Some(b'c'), arg_kind: OptArgKind::Required, val: b'c' as i32 },
        OptSpec { long: "rtc", short: Some(b'x'), arg_kind: OptArgKind::Required, val: b'x' as i32 },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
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
                    if let Some(a) = arg.as_deref() { dyn_paths.push(a.to_vec()); }
                }
                x if x == b'x' as i32 => {
                    if let Some(a) = arg.as_deref() { rtc_paths.push(a.to_vec()); }
                }
                _ => {}
            },
        }
    }

    if json && raw {
        emit_stderr(sys, &format_ul_warnx(program_name, b"options --json and --raw are mutually exclusive"));
        return 1;
    }

    if let Some(ref tc) = time_clk {
        let mut target_id = None;
        for &(id, cname, short) in &SYS_CLOCKS {
            if tc.as_slice() == cname.as_bytes() || tc.as_slice() == short.as_bytes() {
                target_id = Some(id);
                break;
            }
        }
        if let Some(id) = target_id {
            if let Ok((s, ns)) = sys.clock_gettime_id(id) {
                let ns_total = (s as i128) * 1_000_000_000 + (ns as i128);
                let out = format!("{ns_total}\n");
                return if write_stdout_checked(sys, program_name, out.as_bytes(), 1).is_err() { 1 } else { 0 };
            }
        }
        let name = core::str::from_utf8(tc).unwrap_or("");
        emit_stderr(sys, &format_ul_warnx(program_name, format!("Unknown clock: {name}").as_bytes()));
        return 1;
    }

    if cols.is_empty() {
        if let Some(oa) = outarg.as_deref() {
            for part in oa.split(|&b| b == b',') {
                if let Some(found) = ALL_COLS.iter().find(|c| c.0.as_bytes().eq_ignore_ascii_case(part)) {
                    cols.push(found.1);
                } else {
                    let s = core::str::from_utf8(part).unwrap_or("");
                    emit_stderr(sys, &format_ul_warnx(program_name, format!("unknown column: {s}").as_bytes()));
                    return 1;
                }
            }
        } else {
            cols = Vec::from([
                ColId::Type,
                ColId::Id,
                ColId::Clock,
                ColId::Name,
                ColId::Time,
                ColId::Resol,
                ColId::IsoTime,
            ]);
        }
    }

    let mut clocks: Vec<ClockSpec> = Vec::new();
    for &(id, cname, short) in &SYS_CLOCKS {
        clocks.push(ClockSpec {
            clock_type: "sys",
            id,
            clock: cname.into(),
            name: short.into(),
            is_rtc: false,
        });
    }
    if !no_rtc && rtc_paths.is_empty() {
        if let Ok(entries) = sys.read_dir(b"/dev") {
            let mut rtcs: Vec<Vec<u8>> = entries
                .into_iter()
                .filter_map(|(e, _)| {
                    if e.starts_with(b"rtc") && e.len() > 3 && e[3..].iter().all(|b| b.is_ascii_digit()) {
                        Some(e)
                    } else {
                        None
                    }
                })
                .collect();
            rtcs.sort();
            for r in rtcs {
                let rs = core::str::from_utf8(&r).unwrap_or("rtc");
                clocks.push(ClockSpec {
                    clock_type: "rtc",
                    id: 0,
                    clock: String::new(),
                    name: rs.into(),
                    is_rtc: true,
                });
            }
        }
    }
    if !no_dyn && dyn_paths.is_empty() {
        if let Ok(entries) = sys.read_dir(b"/dev") {
            let mut ptps: Vec<Vec<u8>> = entries
                .into_iter()
                .filter_map(|(e, _)| {
                    if e.starts_with(b"ptp") && e.len() > 3 && e[3..].iter().all(|b| b.is_ascii_digit()) {
                        Some(e)
                    } else {
                        None
                    }
                })
                .collect();
            ptps.sort();
            for p in ptps {
                let mut path = b"/dev/".to_vec();
                path.extend_from_slice(&p);
                dyn_paths.push(path);
            }
        }
    }

    let mut opened_fds = Vec::new();
    for dp in &dyn_paths {
        match sys.open_file_read(dp) {
            Ok(fd) => {
                let clkid = fd_to_clockid(fd as u32) as i32;
                let _ = clockid_to_fd(clkid as u32);
                let name = core::str::from_utf8(rustbox_core::diag::short_program_name(dp)).unwrap_or("");
                clocks.push(ClockSpec {
                    clock_type: "ptp",
                    id: clkid,
                    clock: String::new(),
                    name: name.into(),
                    is_rtc: false,
                });
                opened_fds.push(fd);
            }
            Err(errno) => {
                let mut msg = b"cannot open ".to_vec();
                msg.extend_from_slice(dp);
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                return 1;
            }
        }
    }

    let rows: Vec<Vec<(Option<String>, bool)>> = clocks
        .iter()
        .map(|c| cols.iter().map(|&col| col_value(col, c, sys)).collect())
        .collect();

    for fd in opened_fds {
        let _ = sys.close_fd(fd);
    }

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
                    (Some(v), true) => v.clone(),
                    (Some(v), false) => json_escape(v),
                    (None, _) => String::from("null"),
                };
                out.push_str(&format!("         \"{key}\": {val_str}"));
                if c_idx + 1 < cols.len() { out.push(','); }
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
                if i > 0 { out.push(' '); }
                out.push_str(meta.0);
            }
            out.push('\n');
        }
        for row in &rows {
            for (i, (val, _)) in row.iter().enumerate() {
                if i > 0 { out.push(' '); }
                if let Some(v) = val { out.push_str(v); }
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
        for (i, (val, _)) in row.iter().enumerate() {
            if let Some(v) = val {
                if v.len() > widths[i] { widths[i] = v.len(); }
            }
        }
    }

    let mut out = String::new();
    if !noheadings {
        let mut line = String::new();
        for (i, col) in cols.iter().enumerate() {
            let meta = ALL_COLS.iter().find(|x| x.1 == *col).unwrap();
            if i > 0 { line.push(' '); }
            if meta.2 {
                line.push_str(&format!("{:>w$}", meta.0, w = widths[i]));
            } else {
                line.push_str(&format!("{:<w$}", meta.0, w = widths[i]));
            }
        }
        out.push_str(line.trim_end_matches(' '));
        out.push('\n');
    }
    for row in &rows {
        let mut line = String::new();
        for (i, (val, is_num)) in row.iter().enumerate() {
            let meta = ALL_COLS.iter().find(|x| x.1 == cols[i]).unwrap();
            if i > 0 { line.push(' '); }
            let s = val.as_deref().unwrap_or("");
            if meta.2 || *is_num {
                line.push_str(&format!("{:>w$}", s, w = widths[i]));
            } else {
                line.push_str(&format!("{:<w$}", s, w = widths[i]));
            }
        }
        out.push_str(line.trim_end_matches(' '));
        out.push('\n');
    }

    if write_stdout_checked(sys, program_name, out.as_bytes(), 1).is_err() { 1 } else { 0 }
}
