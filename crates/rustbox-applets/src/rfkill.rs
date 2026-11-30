// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_exclusive_err, format_ul_try_help, format_ul_version, format_ul_warn,
    format_ul_warnx, format_utc_iso_usec, parse_ul_u32_or_err, scols_column_width,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const PATH_DEV_RFKILL: &[u8] = b"/dev/rfkill";
const PATH_SYS_RFKILL: &str = "/sys/class/rfkill";

const RFKILL_OP_ADD: u8 = 0;
const RFKILL_OP_CHANGE: u8 = 2;
const RFKILL_OP_CHANGE_ALL: u8 = 3;

const OPT_OUTPUT_ALL: i32 = 128;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Col {
    Device = 0,
    Id = 1,
    Type = 2,
    Desc = 3,
    Soft = 4,
    Hard = 5,
}

const ALL_COLS: [Col; 6] = [
    Col::Device,
    Col::Id,
    Col::Type,
    Col::Desc,
    Col::Soft,
    Col::Hard,
];

impl Col {
    fn name(self) -> &'static str {
        match self {
            Col::Device => "DEVICE",
            Col::Id => "ID",
            Col::Type => "TYPE",
            Col::Desc => "TYPE-DESC",
            Col::Soft => "SOFT",
            Col::Hard => "HARD",
        }
    }

    fn whint(self) -> usize {
        if self == Col::Id { 2 } else { 0 }
    }

    fn is_right(self) -> bool {
        matches!(self, Col::Id | Col::Soft | Col::Hard)
    }

    fn from_name(n: &[u8]) -> Option<Self> {
        ALL_COLS
            .iter()
            .copied()
            .find(|c| c.name().as_bytes().eq_ignore_ascii_case(n))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Act {
    List,
    ListOld,
    Help,
    Event,
    Block,
    Unblock,
    Toggle,
}

enum RfkillId {
    Invalid,
    Type(u8),
    Index(u32),
    All,
}

struct RfkillEvent {
    idx: u32,
    ev_type: u8,
    op: u8,
    soft: u8,
    hard: u8,
}

const RFKILL_TYPES: [(&[u8], u8, Option<&str>); 11] = [
    (b"all", 0, None),
    (b"wlan", 1, Some("Wireless LAN")),
    (b"wifi", 1, None),
    (b"bluetooth", 2, Some("Bluetooth")),
    (b"uwb", 3, Some("Ultra-Wideband")),
    (b"ultrawideband", 3, None),
    (b"wimax", 4, Some("WiMAX")),
    (b"wwan", 5, Some("Wireless WAN")),
    (b"gps", 6, Some("GPS")),
    (b"fm", 7, Some("FM")),
    (b"nfc", 8, Some("NFC")),
];

const SPECS: [OptSpec<'static>; 7] = [
    OptSpec {
        long: "json",
        short: Some(b'J'),
        arg_kind: OptArgKind::None,
        val: b'J' as i32,
    },
    OptSpec {
        long: "noheadings",
        short: Some(b'n'),
        arg_kind: OptArgKind::None,
        val: b'n' as i32,
    },
    OptSpec {
        long: "output",
        short: Some(b'o'),
        arg_kind: OptArgKind::Required,
        val: b'o' as i32,
    },
    OptSpec {
        long: "output-all",
        short: None,
        arg_kind: OptArgKind::None,
        val: OPT_OUTPUT_ALL,
    },
    OptSpec {
        long: "raw",
        short: Some(b'r'),
        arg_kind: OptArgKind::None,
        val: b'r' as i32,
    },
    OptSpec {
        long: "version",
        short: Some(b'V'),
        arg_kind: OptArgKind::None,
        val: b'V' as i32,
    },
    OptSpec {
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] command [identifier ...]\n\nTool for enabling and disabling wireless devices.\n\nOptions:\n -J, --json             use JSON output format\n -n, --noheadings       don't print headings\n -o, --output <list>    define which output columns to use\n     --output-all       output all columns\n -r, --raw              use the raw output format\n\n -h, --help             display this help\n -V, --version          display version\n\nAvailable output columns:\n DEVICE      kernel device name\n ID          device identifier value\n TYPE        device type name that can be used as identifier\n TYPE-DESC   device type description\n SOFT        status of software block\n HARD        status of hardware block\n\nCommands:\n help\n event\n list   [identifier]\n block   identifier\n unblock identifier\n toggle  identifier\n\nFor more details see rfkill(8).\n",
    );
    out
}

fn rfkill_type_desc(t: u8) -> Option<&'static str> {
    for &(_, id, desc) in &RFKILL_TYPES {
        if id == t && desc.is_some() {
            return desc;
        }
    }
    None
}

fn rfkill_id_to_type(program_name: &[u8], s: &[u8], sys: &mut dyn Sys) -> Result<RfkillId, i32> {
    if let Some(&first) = s.first() {
        if first.is_ascii_lowercase() {
            for &(name, ty, _) in &RFKILL_TYPES {
                if s == name {
                    return Ok(if s == b"all" { RfkillId::All } else { RfkillId::Type(ty) });
                }
            }
        } else if first.is_ascii_digit() {
            match parse_ul_u32_or_err(program_name, s, b"invalid identifier") {
                Ok(idx) => {
                    let path = format!("{PATH_SYS_RFKILL}/rfkill{idx}/name");
                    return Ok(if sys.euidaccess(path.as_bytes(), 0).is_ok() {
                        RfkillId::Index(idx)
                    } else {
                        RfkillId::Invalid
                    });
                }
                Err(e) => {
                    emit_stderr(sys, &e);
                    return Err(1);
                }
            }
        }
    }
    Ok(RfkillId::Invalid)
}

fn rfkill_open(program_name: &[u8], rdonly: bool, nonblock: bool, sys: &mut dyn Sys) -> Result<i32, i32> {
    match sys.open_rfkill(rdonly, nonblock) {
        Ok(fd) => Ok(fd),
        Err((0, errno)) => {
            let msg = format!("cannot open {}", String::from_utf8_lossy(PATH_DEV_RFKILL));
            emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
            Err(errno)
        }
        Err((_, errno)) => {
            let msg = format!(
                "cannot set non-blocking {}",
                String::from_utf8_lossy(PATH_DEV_RFKILL)
            );
            emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
            Err(errno)
        }
    }
}

fn read_rfkill_event(program_name: &[u8], fd: i32, sys: &mut dyn Sys) -> Result<Option<RfkillEvent>, i32> {
    let mut buf = [0u8; 8];
    match sys.read_fd(fd, &mut buf) {
        Ok(n) if n >= 8 => Ok(Some(RfkillEvent {
            idx: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            ev_type: buf[4],
            op: buf[5],
            soft: buf[6],
            hard: buf[7],
        })),
        Ok(n) => {
            let msg = format!("wrong size of rfkill event: {n} < 8");
            emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
            Ok(None)
        }
        Err(11) => Err(11),
        Err(errno) => {
            let msg = format!("cannot read {}", String::from_utf8_lossy(PATH_DEV_RFKILL));
            emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
            Err(errno)
        }
    }
}

fn read_sys_attr(idx: u32, attr: &str, sys: &dyn Sys) -> String {
    let path = format!("{PATH_SYS_RFKILL}/rfkill{idx}/{attr}");
    let Ok(bytes) = sys.read_file(path.as_bytes()) else {
        return String::new();
    };
    let s = core::str::from_utf8(&bytes).unwrap_or("");
    s.split('\n').next().unwrap_or("").to_string()
}

fn event_match(ev: &RfkillEvent, id: &RfkillId) -> bool {
    if ev.op != RFKILL_OP_ADD {
        return false;
    }
    match id {
        RfkillId::Type(t) => ev.ev_type == *t,
        RfkillId::Index(i) => ev.idx == *i,
        RfkillId::All => true,
        RfkillId::Invalid => false,
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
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

    let mut json = false;
    let mut no_headings = false;
    let mut raw = false;
    let mut outarg: Option<&[u8]> = None;
    let mut list_all = false;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                    0
                } else {
                    1
                };
            }
            OptEvent::Version => {
                let text = format_ul_version(program_name);
                return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                    0
                } else {
                    1
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'h' as i32 => {
                    let text = help_text(program_name);
                    return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                        0
                    } else {
                        1
                    };
                }
                x if x == b'V' as i32 => {
                    let text = format_ul_version(program_name);
                    return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                        0
                    } else {
                        1
                    };
                }
                x if x == b'J' as i32 => {
                    if raw {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"json", b"raw"),
                        );
                        return 1;
                    }
                    json = true;
                }
                x if x == b'n' as i32 => no_headings = true,
                x if x == b'o' as i32 => outarg = arg,
                x if x == OPT_OUTPUT_ALL => list_all = true,
                x if x == b'r' as i32 => {
                    if json {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"json", b"raw"),
                        );
                        return 1;
                    }
                    raw = true;
                }
                _ => return 1,
            },
        }
    }

    let mut act = Act::List;
    let mut op_start = 0usize;
    if !parsed.operands.is_empty() {
        act = match parsed.operands[0] {
            b"list" => {
                if outarg.is_none() && !json {
                    Act::ListOld
                } else {
                    Act::List
                }
            }
            b"help" => Act::Help,
            b"event" => Act::Event,
            b"block" => Act::Block,
            b"unblock" => Act::Unblock,
            b"toggle" => Act::Toggle,
            _ => {
                emit_stderr(sys, &format_ul_try_help(program_name));
                return 1;
            }
        };
        op_start = 1;
    }

    let rest = &parsed.operands[op_start..];
    match act {
        Act::Help => {
            let text = help_text(program_name);
            return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                0
            } else {
                1
            };
        }
        Act::Event => {
            let Ok(fd) = rfkill_open(program_name, true, false, sys) else {
                return 1;
            };
            loop {
                match read_rfkill_event(program_name, fd, sys) {
                    Ok(Some(ev)) => {
                        let (sec, nsec) = sys.clock_realtime_timespec().unwrap_or((0, 0));
                        let ts = format_utc_iso_usec(sec, (nsec / 1000) as u32, b' ');
                        let line = format!(
                            "{}: idx {} type {} op {} soft {} hard {}\n",
                            String::from_utf8_lossy(&ts),
                            ev.idx,
                            ev.ev_type,
                            ev.op,
                            ev.soft,
                            ev.hard
                        );
                        if write_stdout_checked(sys, program_name, line.as_bytes(), 1).is_err() {
                            break;
                        }
                    }
                    Ok(None) | Err(11) => continue,
                    Err(_) => break,
                }
            }
            let _ = sys.close_fd(fd);
            return 1;
        }
        Act::ListOld => {
            let mut out = Vec::new();
            let params: Vec<Option<&[u8]>> = if rest.is_empty() {
                alloc::vec![None]
            } else {
                rest.iter().copied().map(Some).collect()
            };
            let mut err_seen = false;
            for p in params {
                let id = match p {
                    None => RfkillId::All,
                    Some(raw_id) => match rfkill_id_to_type(program_name, raw_id, sys) {
                        Ok(RfkillId::Invalid) => {
                            let msg = format!(
                                "invalid identifier: {}",
                                String::from_utf8_lossy(raw_id)
                            );
                            emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                            err_seen = true;
                            continue;
                        }
                        Ok(valid) => valid,
                        Err(_) => return 1,
                    },
                };
                let Ok(fd) = rfkill_open(program_name, true, true, sys) else {
                    err_seen = true;
                    continue;
                };
                loop {
                    match read_rfkill_event(program_name, fd, sys) {
                        Ok(Some(ev)) => {
                            if event_match(&ev, &id) {
                                let name = read_sys_attr(ev.idx, "name", sys);
                                let tdesc = rfkill_type_desc(ev.ev_type)
                                    .map(String::from)
                                    .unwrap_or_else(|| read_sys_attr(ev.idx, "type", sys));
                                out.extend_from_slice(
                                    format!(
                                        "{}: {}: {}\n\tSoft blocked: {}\n\tHard blocked: {}\n",
                                        ev.idx,
                                        name,
                                        tdesc,
                                        if ev.soft != 0 { "yes" } else { "no" },
                                        if ev.hard != 0 { "yes" } else { "no" }
                                    )
                                    .as_bytes(),
                                );
                            }
                        }
                        Ok(None) => continue,
                        Err(11) => break,
                        Err(_) => {
                            err_seen = true;
                            break;
                        }
                    }
                }
                let _ = sys.close_fd(fd);
            }
            if !out.is_empty() && write_stdout_checked(sys, program_name, &out, 1).is_err() {
                return 1;
            }
            return if err_seen { 1 } else { 0 };
        }
        Act::List => {
            let mut columns = alloc::vec![Col::Id, Col::Type, Col::Device];
            if list_all {
                columns.push(Col::Desc);
            }
            columns.push(Col::Soft);
            columns.push(Col::Hard);
            if let Some(list) = outarg {
                let append = list.starts_with(b"+");
                let spec = if append { &list[1..] } else { list };
                if !append {
                    columns.clear();
                }
                for tok in spec.split(|&b| b == b',') {
                    let Some(col) = Col::from_name(tok) else {
                        let msg = format!("unknown column: {}", String::from_utf8_lossy(tok));
                        emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                        return 1;
                    };
                    columns.push(col);
                }
            }

            let mut rows: Vec<Vec<String>> = Vec::new();
            let params: Vec<Option<&[u8]>> = if rest.is_empty() {
                alloc::vec![None]
            } else {
                rest.iter().copied().map(Some).collect()
            };
            let mut err_seen = false;
            for p in params {
                let id = match p {
                    None => RfkillId::All,
                    Some(raw_id) => match rfkill_id_to_type(program_name, raw_id, sys) {
                        Ok(RfkillId::Invalid) => {
                            let msg = format!(
                                "invalid identifier: {}",
                                String::from_utf8_lossy(raw_id)
                            );
                            emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                            err_seen = true;
                            continue;
                        }
                        Ok(valid) => valid,
                        Err(_) => return 1,
                    },
                };
                let Ok(fd) = rfkill_open(program_name, true, true, sys) else {
                    err_seen = true;
                    continue;
                };
                loop {
                    match read_rfkill_event(program_name, fd, sys) {
                        Ok(Some(ev)) => {
                            if event_match(&ev, &id) {
                                let row = columns
                                    .iter()
                                    .map(|&col| match col {
                                        Col::Device => read_sys_attr(ev.idx, "name", sys),
                                        Col::Id => format!("{}", ev.idx),
                                        Col::Type => read_sys_attr(ev.idx, "type", sys),
                                        Col::Desc => rfkill_type_desc(ev.ev_type)
                                            .unwrap_or("")
                                            .to_string(),
                                        Col::Soft => {
                                            String::from(if ev.soft != 0 { "blocked" } else { "unblocked" })
                                        }
                                        Col::Hard => {
                                            String::from(if ev.hard != 0 { "blocked" } else { "unblocked" })
                                        }
                                    })
                                    .collect();
                                rows.push(row);
                            }
                        }
                        Ok(None) => continue,
                        Err(11) => break,
                        Err(_) => {
                            err_seen = true;
                            break;
                        }
                    }
                }
                let _ = sys.close_fd(fd);
            }

            let mut out = Vec::new();
            if json {
                out.extend_from_slice(b"{\n   \"rfkilldevices\": [\n");
                if rows.is_empty() {
                    out.push(b'\n');
                } else {
                    for (r_idx, row) in rows.iter().enumerate() {
                        out.extend_from_slice(b"      {\n");
                        for (c_idx, &col) in columns.iter().enumerate() {
                            out.extend_from_slice(b"         \"");
                            for &b in col.name().as_bytes() {
                                out.push(b.to_ascii_lowercase());
                            }
                            out.extend_from_slice(b"\": ");
                            if col == Col::Id {
                                out.extend_from_slice(row[c_idx].as_bytes());
                            } else {
                                out.push(b'"');
                                out.extend_from_slice(row[c_idx].as_bytes());
                                out.push(b'"');
                            }
                            if c_idx + 1 < columns.len() {
                                out.push(b',');
                            }
                            out.push(b'\n');
                        }
                        out.extend_from_slice(b"      }");
                        if r_idx + 1 < rows.len() {
                            out.push(b',');
                        }
                        out.push(b'\n');
                    }
                }
                out.extend_from_slice(b"   ]\n}\n");
            } else if !rows.is_empty() {
                if raw {
                    if !no_headings {
                        for (i, &col) in columns.iter().enumerate() {
                            if i > 0 {
                                out.push(b' ');
                            }
                            out.extend_from_slice(col.name().as_bytes());
                        }
                        out.push(b'\n');
                    }
                    for row in &rows {
                        for (i, cell) in row.iter().enumerate() {
                            if i > 0 {
                                out.push(b' ');
                            }
                            out.extend_from_slice(cell.as_bytes());
                        }
                        out.push(b'\n');
                    }
                } else {
                    let widths: Vec<usize> = columns
                        .iter()
                        .enumerate()
                        .map(|(i, &col)| {
                            let wmax = rows.iter().map(|r| r[i].len()).max().unwrap_or(0);
                            scols_column_width(wmax, col.name().len(), col.whint(), no_headings)
                        })
                        .collect();
                    let push_aligned = |dst: &mut Vec<u8>, val: &[u8], width: usize, right: bool, last: bool| {
                        if last && !right {
                            dst.extend_from_slice(val);
                            return;
                        }
                        let pad = width.saturating_sub(val.len());
                        if right {
                            dst.resize(dst.len() + pad, b' ');
                            dst.extend_from_slice(val);
                        } else {
                            dst.extend_from_slice(val);
                            dst.resize(dst.len() + pad, b' ');
                        }
                    };
                    if !no_headings {
                        for (i, &col) in columns.iter().enumerate() {
                            if i > 0 {
                                out.push(b' ');
                            }
                            let last = i + 1 == columns.len();
                            push_aligned(&mut out, col.name().as_bytes(), widths[i], col.is_right(), last);
                        }
                        out.push(b'\n');
                    }
                    for row in &rows {
                        for (i, cell) in row.iter().enumerate() {
                            if i > 0 {
                                out.push(b' ');
                            }
                            let last = i + 1 == columns.len();
                            push_aligned(&mut out, cell.as_bytes(), widths[i], columns[i].is_right(), last);
                        }
                        out.push(b'\n');
                    }
                }
            }
            if !out.is_empty() && write_stdout_checked(sys, program_name, &out, 1).is_err() {
                return 1;
            }
            return if err_seen { 1 } else { 0 };
        }
        Act::Block | Act::Unblock => {
            let block = u8::from(act == Act::Block);
            let mut err_seen = false;
            for &param in rest {
                let id = match rfkill_id_to_type(program_name, param, sys) {
                    Ok(RfkillId::Invalid) => {
                        let msg = format!(
                            "invalid identifier: {}",
                            String::from_utf8_lossy(param)
                        );
                        emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                        err_seen = true;
                        continue;
                    }
                    Ok(valid) => valid,
                    Err(_) => return 1,
                };
                let Ok(fd) = rfkill_open(program_name, false, false, sys) else {
                    err_seen = true;
                    continue;
                };
                let mut pkt = [0u8; 8];
                pkt[5] = RFKILL_OP_CHANGE_ALL;
                pkt[6] = block;
                match id {
                    RfkillId::Type(t) => pkt[4] = t,
                    RfkillId::Index(i) => {
                        pkt[0..4].copy_from_slice(&i.to_le_bytes());
                        pkt[5] = RFKILL_OP_CHANGE;
                    }
                    RfkillId::All => {}
                    RfkillId::Invalid => {}
                }
                if let Err(errno) = sys.write_fd(fd, &pkt) {
                    let msg = format!("write failed: {}", String::from_utf8_lossy(PATH_DEV_RFKILL));
                    emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                }
                let _ = sys.close_fd(fd);
            }
            return if err_seen { 1 } else { 0 };
        }
        Act::Toggle => {
            let mut err_seen = false;
            for &param in rest {
                let id = match rfkill_id_to_type(program_name, param, sys) {
                    Ok(RfkillId::Invalid) => {
                        let msg = format!(
                            "invalid identifier: {}",
                            String::from_utf8_lossy(param)
                        );
                        emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                        err_seen = true;
                        continue;
                    }
                    Ok(valid) => valid,
                    Err(_) => return 1,
                };
                let Ok(fd) = rfkill_open(program_name, false, true, sys) else {
                    err_seen = true;
                    continue;
                };
                loop {
                    match read_rfkill_event(program_name, fd, sys) {
                        Ok(Some(ev)) => {
                            if event_match(&ev, &id) {
                                let mut pkt = [0u8; 8];
                                pkt[5] = RFKILL_OP_CHANGE_ALL;
                                pkt[6] = if ev.soft != 0 { 0 } else { 1 };
                                match id {
                                    RfkillId::Type(t) => pkt[4] = t,
                                    RfkillId::Index(i) => {
                                        pkt[0..4].copy_from_slice(&i.to_le_bytes());
                                        pkt[5] = RFKILL_OP_CHANGE;
                                    }
                                    RfkillId::All => {}
                                    RfkillId::Invalid => {}
                                }
                                if let Err(errno) = sys.write_fd(fd, &pkt) {
                                    let msg = format!(
                                        "write failed: {}",
                                        String::from_utf8_lossy(PATH_DEV_RFKILL)
                                    );
                                    emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                                }
                            }
                        }
                        Ok(None) => continue,
                        Err(11) => break,
                        Err(_) => {
                            err_seen = true;
                            break;
                        }
                    }
                }
                let _ = sys.close_fd(fd);
            }
            return if err_seen { 1 } else { 0 };
        }
    }
}
