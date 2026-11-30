// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use core::cmp::Ordering;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_exclusive_err, format_ul_version, format_ul_warn, format_ul_warnx,
    parse_ul_size_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

#[derive(Clone, Copy, PartialEq, Eq)]
enum ColId {
    Irq,
    Total,
    Name,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortBy {
    Irq,
    Total,
    Delta,
    Name,
}

struct IrqInfo {
    irq: Vec<u8>,
    total: u64,
    name: Vec<u8>,
}

const SOFTIRQ_DESCS: [(&[u8], &[u8]); 10] = [
    (b"HI", b"high priority tasklet softirq"),
    (b"TIMER", b"timer softirq"),
    (b"NET_TX", b"network transmit softirq"),
    (b"NET_RX", b"network receive softirq"),
    (b"BLOCK", b"block device softirq"),
    (b"IRQ_POLL", b"IO poll softirq"),
    (b"TASKLET", b"normal priority tasklet softirq"),
    (b"SCHED", b"schedule softirq"),
    (b"HRTIMER", b"high resolution timer softirq"),
    (b"RCU", b"RCU softirq"),
];

const SPECS: [OptSpec<'static>; 11] = [
    OptSpec {
        long: "sort",
        short: Some(b's'),
        arg_kind: OptArgKind::Required,
        val: b's' as i32,
    },
    OptSpec {
        long: "noheadings",
        short: Some(b'n'),
        arg_kind: OptArgKind::None,
        val: b'n' as i32,
    },
    OptSpec {
        long: "input",
        short: Some(b'i'),
        arg_kind: OptArgKind::Required,
        val: b'i' as i32,
    },
    OptSpec {
        long: "output",
        short: Some(b'o'),
        arg_kind: OptArgKind::Required,
        val: b'o' as i32,
    },
    OptSpec {
        long: "threshold",
        short: Some(b't'),
        arg_kind: OptArgKind::Required,
        val: b't' as i32,
    },
    OptSpec {
        long: "cpu-list",
        short: Some(b'C'),
        arg_kind: OptArgKind::Required,
        val: b'C' as i32,
    },
    OptSpec {
        long: "softirq",
        short: Some(b'S'),
        arg_kind: OptArgKind::None,
        val: b'S' as i32,
    },
    OptSpec {
        long: "json",
        short: Some(b'J'),
        arg_kind: OptArgKind::None,
        val: b'J' as i32,
    },
    OptSpec {
        long: "pairs",
        short: Some(b'P'),
        arg_kind: OptArgKind::None,
        val: b'P' as i32,
    },
    OptSpec {
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
    OptSpec {
        long: "version",
        short: Some(b'V'),
        arg_kind: OptArgKind::None,
        val: b'V' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options]\n\nUtility to display kernel interrupt information.\n\nOptions:\n -J, --json           use JSON output format\n -P, --pairs          use key=\"value\" output format\n -i, --input          read data from input file\n -n, --noheadings     don't print headings\n -o, --output <list>  define which output columns to use\n -s, --sort <column>  specify sort column\n -S, --softirq        show softirqs instead of interrupts\n -t, --threshold <N>  only IRQs with counters above <N>\n -C, --cpu-list <list> only show counters for these CPUs\n\n -h, --help           display this help\n -V, --version        display version\n\nAvailable output columns:\n  IRQ    interrupts\n  TOTAL  total count\n  NAME   name\n\nFor more details see lsirq(1).\n",
    );
    out
}

fn strverscmp_bytes(a: &[u8], b: &[u8]) -> Ordering {
    let mut i = 0usize;
    let mut j = 0usize;
    while i < a.len() && j < b.len() {
        let ca = a[i];
        let cb = b[j];
        if ca.is_ascii_digit() && cb.is_ascii_digit() {
            let ia = i;
            let ib = j;
            while i < a.len() && a[i].is_ascii_digit() {
                i += 1;
            }
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
            let sa = &a[ia..i];
            let sb = &b[ib..j];
            let za = sa.iter().take_while(|&&c| c == b'0').count();
            let zb = sb.iter().take_while(|&&c| c == b'0').count();
            let ra = &sa[za..];
            let rb = &sb[zb..];
            let ord = ra.len().cmp(&rb.len()).then_with(|| ra.cmp(rb));
            if ord != Ordering::Equal {
                return ord;
            }
            if za != zb {
                return zb.cmp(&za);
            }
        } else {
            if ca != cb {
                return ca.cmp(&cb);
            }
            i += 1;
            j += 1;
        }
    }
    a.len().cmp(&b.len())
}

fn parse_cpulist(spec: &[u8]) -> Option<Vec<(usize, usize, usize)>> {
    let mut ranges = Vec::new();
    for tok in spec.split(|&b| b == b',') {
        if tok.is_empty() {
            return None;
        }
        let (range_part, stride) = match tok.iter().position(|&b| b == b':') {
            Some(col) => {
                let s: usize = core::str::from_utf8(&tok[col + 1..]).ok()?.parse().ok()?;
                if s == 0 {
                    return None;
                }
                (&tok[..col], s)
            }
            None => (tok, 1usize),
        };
        if let Some(dash) = range_part.iter().position(|&b| b == b'-') {
            let start: usize = core::str::from_utf8(&range_part[..dash]).ok()?.parse().ok()?;
            let end: usize = core::str::from_utf8(&range_part[dash + 1..]).ok()?.parse().ok()?;
            if start > end {
                return None;
            }
            ranges.push((start, end, stride));
        } else {
            let val: usize = core::str::from_utf8(range_part).ok()?.parse().ok()?;
            ranges.push((val, val, 1));
        }
    }
    Some(ranges)
}

fn cpu_selected(cpu: usize, filter: Option<&[(usize, usize, usize)]>) -> bool {
    let Some(ranges) = filter else {
        return true;
    };
    for &(start, end, stride) in ranges {
        if cpu >= start && cpu <= end && (cpu - start) % stride == 0 {
            return true;
        }
    }
    false
}

fn clean_desc(raw: &[u8]) -> Vec<u8> {
    let mut s = raw;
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
    let mut out = Vec::with_capacity(s.len());
    let mut prev_ws = false;
    for &b in s {
        if b.is_ascii_whitespace() {
            if !prev_ws {
                out.push(b' ');
                prev_ws = true;
            }
        } else {
            out.push(b);
            prev_ws = false;
        }
    }
    out
}

fn parse_interrupts(
    data: &[u8],
    softirq: bool,
    cpu_filter: Option<&[(usize, usize, usize)]>,
) -> Vec<IrqInfo> {
    let mut lines = data.split(|&b| b == b'\n');
    let Some(header) = lines.next() else {
        return Vec::new();
    };
    let mut nr_cpus = 0usize;
    let mut pos = 0usize;
    while pos + 3 <= header.len() {
        if &header[pos..pos + 3] == b"CPU" {
            nr_cpus += 1;
            pos += 3;
        } else {
            pos += 1;
        }
    }

    let mut items = Vec::new();
    for line in lines {
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let mut irq = &line[..colon];
        while let Some(&b) = irq.first() {
            if b.is_ascii_whitespace() {
                irq = &irq[1..];
            } else {
                break;
            }
        }
        let mut rest = &line[colon + 1..];
        let mut total = 0u64;
        for cpu_idx in 0..nr_cpus {
            if rest.is_empty() {
                break;
            }
            let chunk_len = rest.len().min(11);
            let mut sub = &rest[..chunk_len];
            while let Some(&b) = sub.first() {
                if b.is_ascii_whitespace() {
                    sub = &sub[1..];
                } else {
                    break;
                }
            }
            let digit_len = sub.iter().take_while(|b| b.is_ascii_digit()).count();
            if digit_len > 0 {
                if let Ok(val) = core::str::from_utf8(&sub[..digit_len])
                    .unwrap_or("0")
                    .parse::<u64>()
                {
                    if cpu_selected(cpu_idx, cpu_filter) {
                        total = total.saturating_add(val);
                    }
                }
            }
            rest = &rest[chunk_len..];
        }
        let name = if softirq {
            SOFTIRQ_DESCS
                .iter()
                .find(|(k, _)| *k == irq)
                .map(|(_, d)| d.to_vec())
                .unwrap_or_default()
        } else {
            clean_desc(rest)
        };
        items.push(IrqInfo {
            irq: irq.to_vec(),
            total,
            name,
        });
    }
    items
}

fn append_json_escaped(out: &mut Vec<u8>, data: &[u8]) {
    for &b in data {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            c if c < 0x20 => out.extend_from_slice(format!("\\u{:04x}", c).as_bytes()),
            c => out.push(c),
        }
    }
}

fn append_pairs_escaped(out: &mut Vec<u8>, data: &[u8]) {
    for &b in data {
        if b == b'"' || b == b'\\' {
            out.push(b'\\');
        }
        out.push(b);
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
    let mut pairs = false;
    let mut noheadings = false;
    let mut softirq = false;
    let mut input_file: Option<&[u8]> = None;
    let mut outarg: Option<&[u8]> = None;
    let mut sort_by = SortBy::Total;
    let mut threshold = 0u64;
    let mut cpu_filter: Option<Vec<(usize, usize, usize)>> = None;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'h' as i32 => {
                    let text = help_text(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(code) => code,
                    };
                }
                x if x == b'V' as i32 => {
                    let text = format_ul_version(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(code) => code,
                    };
                }
                x if x == b'J' as i32 => {
                    if pairs {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"pairs", b"json"),
                        );
                        return 1;
                    }
                    json = true;
                }
                x if x == b'P' as i32 => {
                    if json {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"json", b"pairs"),
                        );
                        return 1;
                    }
                    pairs = true;
                }
                x if x == b'n' as i32 => noheadings = true,
                x if x == b'S' as i32 => softirq = true,
                x if x == b'i' as i32 => input_file = arg,
                x if x == b'o' as i32 => outarg = arg,
                x if x == b's' as i32 => {
                    let s = arg.unwrap_or_default();
                    sort_by = if s.eq_ignore_ascii_case(b"IRQ") {
                        SortBy::Irq
                    } else if s.eq_ignore_ascii_case(b"TOTAL") {
                        SortBy::Total
                    } else if s.eq_ignore_ascii_case(b"DELTA") {
                        SortBy::Delta
                    } else if s.eq_ignore_ascii_case(b"NAME") {
                        SortBy::Name
                    } else {
                        emit_stderr(
                            sys,
                            &format_ul_warnx(program_name, b"unsupported column name to sort output"),
                        );
                        return 1;
                    };
                }
                x if x == b't' as i32 => {
                    let s = arg.unwrap_or_default();
                    match parse_ul_size_or_err(program_name, s, b"error: --threshold") {
                        Ok(v) => threshold = v,
                        Err(err) => {
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    }
                }
                x if x == b'C' as i32 => {
                    let s = arg.unwrap_or_default();
                    let Some(ranges) = parse_cpulist(s) else {
                        let mut msg = Vec::from(&b"failed to parse CPU list: "[..]);
                        msg.extend_from_slice(s);
                        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                        return 1;
                    };
                    cpu_filter = Some(ranges);
                }
                _ => {}
            },
        }
    }

    let mut cols: Vec<ColId> = if outarg.is_none() || outarg.is_some_and(|a| a.starts_with(b"+")) {
        alloc::vec![ColId::Irq, ColId::Total, ColId::Name]
    } else {
        Vec::new()
    };
    if let Some(oa) = outarg {
        let spec = oa.strip_prefix(b"+").unwrap_or(oa);
        for tok in spec.split(|&b| b == b',') {
            let id = if tok.eq_ignore_ascii_case(b"IRQ") {
                ColId::Irq
            } else if tok.eq_ignore_ascii_case(b"TOTAL") {
                ColId::Total
            } else if tok.eq_ignore_ascii_case(b"NAME") {
                ColId::Name
            } else {
                let mut msg = Vec::from(&b"unknown column: "[..]);
                msg.extend_from_slice(tok);
                emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                return 1;
            };
            cols.push(id);
        }
    }

    let path = input_file.unwrap_or(if softirq {
        b"/proc/softirqs"
    } else {
        b"/proc/interrupts"
    });
    let raw = match sys.read_file(path) {
        Ok(d) => d,
        Err(errno) => {
            let mut msg = Vec::from(&b"cannot open "[..]);
            msg.extend_from_slice(path);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return 1;
        }
    };

    let mut rows = parse_interrupts(&raw, softirq, cpu_filter.as_deref());
    rows.sort_by(|a, b| match sort_by {
        SortBy::Irq => strverscmp_bytes(&a.irq, &b.irq),
        SortBy::Total => b.total.cmp(&a.total).then_with(|| a.name.cmp(&b.name)),
        SortBy::Delta | SortBy::Name => a.name.cmp(&b.name),
    });
    rows.retain(|r| r.total >= threshold);

    let mut out = Vec::new();
    if json {
        out.extend_from_slice(b"{\n   \"interrupts\": [\n");
        for (idx, row) in rows.iter().enumerate() {
            if idx == 0 {
                out.extend_from_slice(b"      {\n");
            }
            for (ci, col) in cols.iter().enumerate() {
                match col {
                    ColId::Irq => {
                        out.extend_from_slice(b"         \"irq\": \"");
                        append_json_escaped(&mut out, &row.irq);
                        out.push(b'"');
                    }
                    ColId::Total => {
                        out.extend_from_slice(format!("         \"total\": {}", row.total).as_bytes());
                    }
                    ColId::Name => {
                        out.extend_from_slice(b"         \"name\": \"");
                        append_json_escaped(&mut out, &row.name);
                        out.push(b'"');
                    }
                }
                if ci + 1 < cols.len() {
                    out.push(b',');
                }
                out.push(b'\n');
            }
            if idx + 1 < rows.len() {
                out.extend_from_slice(b"      },{\n");
            } else {
                out.extend_from_slice(b"      }\n");
            }
        }
        out.extend_from_slice(b"   ]\n}\n");
    } else if pairs {
        for row in &rows {
            for (ci, col) in cols.iter().enumerate() {
                if ci > 0 {
                    out.push(b' ');
                }
                match col {
                    ColId::Irq => {
                        out.extend_from_slice(b"IRQ=\"");
                        append_pairs_escaped(&mut out, &row.irq);
                        out.push(b'"');
                    }
                    ColId::Total => {
                        out.extend_from_slice(format!("TOTAL=\"{}\"", row.total).as_bytes());
                    }
                    ColId::Name => {
                        out.extend_from_slice(b"NAME=\"");
                        append_pairs_escaped(&mut out, &row.name);
                        out.push(b'"');
                    }
                }
            }
            out.push(b'\n');
        }
    } else {
        let mut widths: Vec<usize> = cols
            .iter()
            .map(|c| {
                if noheadings {
                    0
                } else {
                    match c {
                        ColId::Irq => 3,
                        ColId::Total => 5,
                        ColId::Name => 4,
                    }
                }
            })
            .collect();
        let total_strs: Vec<Vec<u8>> = rows
            .iter()
            .map(|r| format!("{}", r.total).into_bytes())
            .collect();
        for (ri, row) in rows.iter().enumerate() {
            for (ci, col) in cols.iter().enumerate() {
                let len = match col {
                    ColId::Irq => row.irq.len(),
                    ColId::Total => total_strs[ri].len(),
                    ColId::Name => row.name.len(),
                };
                if len > widths[ci] {
                    widths[ci] = len;
                }
            }
        }
        if !noheadings {
            for (ci, col) in cols.iter().enumerate() {
                if ci > 0 {
                    out.push(b' ');
                }
                let hdr: &[u8] = match col {
                    ColId::Irq => b"IRQ",
                    ColId::Total => b"TOTAL",
                    ColId::Name => b"NAME",
                };
                let is_right = matches!(col, ColId::Irq | ColId::Total);
                let is_last = ci + 1 == cols.len();
                if is_right {
                    for _ in hdr.len()..widths[ci] {
                        out.push(b' ');
                    }
                    out.extend_from_slice(hdr);
                } else {
                    out.extend_from_slice(hdr);
                    if !is_last {
                        for _ in hdr.len()..widths[ci] {
                            out.push(b' ');
                        }
                    }
                }
            }
            out.push(b'\n');
        }
        for (ri, row) in rows.iter().enumerate() {
            for (ci, col) in cols.iter().enumerate() {
                if ci > 0 {
                    out.push(b' ');
                }
                let cell: &[u8] = match col {
                    ColId::Irq => &row.irq,
                    ColId::Total => &total_strs[ri],
                    ColId::Name => &row.name,
                };
                let is_right = matches!(col, ColId::Irq | ColId::Total);
                let is_last = ci + 1 == cols.len();
                if is_right {
                    for _ in cell.len()..widths[ci] {
                        out.push(b' ');
                    }
                    out.extend_from_slice(cell);
                } else {
                    out.extend_from_slice(cell);
                    if !is_last {
                        for _ in cell.len()..widths[ci] {
                            out.push(b' ');
                        }
                    }
                }
            }
            out.push(b'\n');
        }
    }

    match write_stdout_checked(sys, program_name, &out, 1) {
        Ok(()) => 0,
        Err(code) => code,
    }
}
