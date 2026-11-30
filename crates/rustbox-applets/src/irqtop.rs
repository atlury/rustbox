// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{format_ul_version, parse_ul_s32_or_err, parse_ul_size_or_err};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

#[derive(Clone, Copy, PartialEq, Eq)]
enum ColId {
    Irq,
    Total,
    Delta,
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
    delta: u64,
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

const SPECS: [OptSpec<'static>; 12] = [
    OptSpec { long: "batch", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "cpu-stat", short: Some(b'c'), arg_kind: OptArgKind::Required, val: b'c' as i32 },
    OptSpec { long: "cpu-list", short: Some(b'C'), arg_kind: OptArgKind::Required, val: b'C' as i32 },
    OptSpec { long: "delay", short: Some(b'd'), arg_kind: OptArgKind::Required, val: b'd' as i32 },
    OptSpec { long: "json", short: Some(b'J'), arg_kind: OptArgKind::None, val: b'J' as i32 },
    OptSpec { long: "iter", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
    OptSpec { long: "output", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "sort", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
    OptSpec { long: "softirq", short: Some(b'S'), arg_kind: OptArgKind::None, val: b'S' as i32 },
    OptSpec { long: "threshold", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
    OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(short_program_name(program_name)).unwrap_or("irqtop");
    format!(
        "\nUsage:\n {prog} [options]\n\n\
         Display kernel interrupt information.\n\n\
         Options:\n \
         -b, --batch            send tables to stdout, not to a static screen\n \
         -c, --cpu-stat <when>  whether to show the per-cpu stats (auto|never|always)\n \
         -C, --cpu-list <list>  show IRQs only for the specified cpus\n \
         -d, --delay <secs>     wait this number of seconds between updates\n \
         -J, --json             use JSON output format (implies --batch)\n \
         -n, --iter <number>    the maximum number of iterations\n \
         -o, --output <list>    which columns to show, and in which order\n \
         -s, --sort <column>    sort the table on this column\n \
         -S, --softirq          show softirqs instead of interrupts\n \
         -t, --threshold <num>  show only IRQs with counters above this number\n\n \
         -h, --help             display this help\n \
         -V, --version          display version\n\n\
         The following interactive key commands are valid:\n  \
         i      sort by IRQ\n  \
         t      sort by TOTAL\n  \
         d      sort by DELTA\n  \
         n      sort by NAME\n  \
         q      quit program\n\n\
         Available output columns:\n  \
         IRQ    interrupts\n  \
         TOTAL  total count\n  \
         DELTA  delta count\n  \
         NAME   name\n\n\
         For more details see irqtop(1).\n",
        prog = prog
    )
    .into_bytes()
}

fn parse_col_id(tok: &[u8]) -> Option<ColId> {
    let s = core::str::from_utf8(tok).ok()?.to_ascii_uppercase();
    match s.as_str() {
        "IRQ" => Some(ColId::Irq),
        "TOTAL" => Some(ColId::Total),
        "DELTA" => Some(ColId::Delta),
        "NAME" => Some(ColId::Name),
        _ => None,
    }
}

fn parse_sort_col(tok: &[u8]) -> Option<SortBy> {
    let s = core::str::from_utf8(tok).ok()?.to_ascii_lowercase();
    match s.as_str() {
        "irq" => Some(SortBy::Irq),
        "total" => Some(SortBy::Total),
        "delta" => Some(SortBy::Delta),
        "name" => Some(SortBy::Name),
        _ => None,
    }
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

fn parse_interrupts(data: &[u8], softirq: bool) -> Vec<IrqInfo> {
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
        for _ in 0..nr_cpus {
            if rest.is_empty() {
                break;
            }
            let chunk = rest.len().min(11);
            let sub = core::str::from_utf8(&rest[..chunk]).unwrap_or("").trim();
            if let Ok(v) = sub.parse::<u64>() {
                total = total.saturating_add(v);
            }
            rest = &rest[chunk..];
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
            delta: 0,
            name,
        });
    }
    items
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

    let prog = core::str::from_utf8(short_program_name(program_name)).unwrap_or("irqtop");
    let mut cols = alloc::vec![ColId::Irq, ColId::Total, ColId::Delta, ColId::Name];
    let mut sort_by = SortBy::Irq;
    let mut softirq = false;
    let mut json = false;
    let mut iters: Option<i32> = None;
    let mut delay_secs: u64 = 3;
    let mut threshold: u64 = 0;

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
            OptEvent::Option { val: 111, arg: Some(a) } => {
                let mut next_cols = Vec::new();
                for tok in a.split(|&b| b == b',') {
                    let Some(c) = parse_col_id(tok) else {
                        emit_stderr(
                            sys,
                            format!("{prog}: unknown column: {}\n", String::from_utf8_lossy(tok))
                                .as_bytes(),
                        );
                        return 1;
                    };
                    next_cols.push(c);
                }
                cols = next_cols;
            }
            OptEvent::Option { val: 115, arg: Some(a) } => {
                let Some(s) = parse_sort_col(a) else {
                    emit_stderr(
                        sys,
                        format!("{prog}: unsupported column name to sort output\n").as_bytes(),
                    );
                    return 1;
                };
                sort_by = s;
            }
            OptEvent::Option { val: 83, .. } => softirq = true,
            OptEvent::Option { val: 74, .. } => json = true,
            OptEvent::Option { val: 110, arg: Some(a) } => {
                match parse_ul_s32_or_err(program_name, a, b"failed to parse iterations") {
                    Ok(v) if v >= 1 => iters = Some(v),
                    Ok(_) => {
                        emit_stderr(sys, format!("{prog}: invalid iteration count\n").as_bytes());
                        return 1;
                    }
                    Err(e) => {
                        emit_stderr(sys, &e);
                        return 1;
                    }
                }
            }
            OptEvent::Option { val: 116, arg: Some(a) } => {
                match parse_ul_size_or_err(program_name, a, b"failed to parse threshold") {
                    Ok(v) => threshold = v,
                    Err(e) => {
                        emit_stderr(sys, &e);
                        return 1;
                    }
                }
            }
            OptEvent::Option { val: 100, arg: Some(a) } => {
                if let Ok(v) = core::str::from_utf8(a).unwrap_or("").parse::<u64>() {
                    delay_secs = v;
                }
            }
            _ => {}
        }
    }

    let max_iter = iters.unwrap_or(1);
    let src = if softirq { b"/proc/softirqs".as_slice() } else { b"/proc/interrupts" };
    let mut prev_totals: Vec<(Vec<u8>, u64)> = Vec::new();

    for iter in 0..max_iter {
        if iter > 0 && delay_secs > 0 {
            let _ = sys.nanosleep(delay_secs, 0);
        }
        let Ok(raw) = sys.read_file(src) else {
            emit_stderr(sys, format!("{prog}: cannot read {}\n", String::from_utf8_lossy(src)).as_bytes());
            return 1;
        };
        let mut items = parse_interrupts(&raw, softirq);
        for it in &mut items {
            let prev = prev_totals.iter().find(|(k, _)| *k == it.irq).map(|(_, v)| *v).unwrap_or(0);
            it.delta = it.total.saturating_sub(prev);
        }
        prev_totals = items.iter().map(|it| (it.irq.clone(), it.total)).collect();
        items.retain(|it| it.total >= threshold);
        items.sort_by(|a, b| match sort_by {
            SortBy::Irq => a.irq.cmp(&b.irq),
            SortBy::Total => b.total.cmp(&a.total),
            SortBy::Delta => b.delta.cmp(&a.delta),
            SortBy::Name => a.name.cmp(&b.name),
        });

        let mut out = String::new();
        if json {
            out.push_str("{\n   \"irq\": [\n");
            for (i, it) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(",\n");
                }
                out.push_str("      {");
                for (ci, col) in cols.iter().enumerate() {
                    if ci > 0 {
                        out.push_str(", ");
                    }
                    match col {
                        ColId::Irq => out.push_str(&format!("\"irq\": \"{}\"", String::from_utf8_lossy(&it.irq))),
                        ColId::Total => out.push_str(&format!("\"total\": {}", it.total)),
                        ColId::Delta => out.push_str(&format!("\"delta\": {}", it.delta)),
                        ColId::Name => out.push_str(&format!("\"name\": \"{}\"", String::from_utf8_lossy(&it.name))),
                    }
                }
                out.push('}');
            }
            out.push_str("\n   ]\n}\n");
        } else {
            for (ci, col) in cols.iter().enumerate() {
                if ci > 0 {
                    out.push(' ');
                }
                match col {
                    ColId::Irq => out.push_str(&format!("{:>6}", "IRQ")),
                    ColId::Total => out.push_str(&format!("{:>12}", "TOTAL")),
                    ColId::Delta => out.push_str(&format!("{:>10}", "DELTA")),
                    ColId::Name => out.push_str("NAME"),
                }
            }
            out.push('\n');
            for it in &items {
                for (ci, col) in cols.iter().enumerate() {
                    if ci > 0 {
                        out.push(' ');
                    }
                    match col {
                        ColId::Irq => out.push_str(&format!("{:>6}", String::from_utf8_lossy(&it.irq))),
                        ColId::Total => out.push_str(&format!("{:>12}", it.total)),
                        ColId::Delta => out.push_str(&format!("{:>10}", it.delta)),
                        ColId::Name => out.push_str(&String::from_utf8_lossy(&it.name)),
                    }
                }
                out.push('\n');
            }
        }
        let _ = Ordering::Equal;
        if let Err(c) = write_stdout_checked(sys, program_name, out.as_bytes(), 1) {
            return c;
        }
    }
    0
}
