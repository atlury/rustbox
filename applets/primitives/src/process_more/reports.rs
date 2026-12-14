// SPDX-License-Identifier: GPL-3.0-or-later
//! Procfs reports. Deltas are keyed by durable task and device identifiers.
use super::*;
use crate::{
    processes::{clean, ids, stat_fields},
    system::{KernelTree, positive},
};
use alloc::{collections::BTreeMap, vec::Vec};
use core::cmp::Reverse;
use rustbox_sys::primitives::read_limited;

fn scaled(n: u128, divisor: u128) -> String {
    let centis = if divisor == 0 {
        0
    } else {
        (n * 100 + divisor / 2) / divisor
    };
    format!("{}.{:02}", centis / 100, centis % 100)
}

fn uptime(s: &str) -> Result<u64, String> {
    let field = s.split_ascii_whitespace().next().ok_or("missing uptime")?;
    let (secs, centis) = field.split_once('.').ok_or("invalid uptime")?;
    if centis.len() != 2 {
        return Err("expected centiseconds".into());
    }
    secs.parse::<u64>()
        .ok()
        .and_then(|s| s.checked_mul(100))
        .and_then(|t| t.checked_add(centis.parse().ok()?))
        .ok_or_else(|| "invalid uptime".into())
}

pub(super) fn top(sys: &Sys, args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[
            (b'b', b"batch"),
            (b'n', b"iterations"),
            (b'd', b"delay"),
            (b'p', b"pid"),
        ],
        false,
        b"ndp",
    )?;
    if p.info(b"top [-b] [-n COUNT] [-d SECONDS] [-p PID,...]\n")? {
        return Ok(());
    }
    if !p.operands.is_empty() {
        return Err("unexpected top operand".into());
    }
    let mut count = None;
    let mut delay = (3, 0);
    let mut select = Vec::new();
    for (k, v) in p.values {
        match k {
            b'n' => count = Some(positive(v)?),
            b'd' => {
                let (s, n) = rustbox_core::tz_datetime::parse_epoch_seconds(v)
                    .filter(|&(s, _)| s >= 0)
                    .ok_or("invalid delay")?;
                delay = (s as u64, n as u32);
            }
            _ => select.extend(ids(v)?),
        }
    }
    let batch = p.flags.contains(&b'b') || !sys.is_tty(1);
    let ticks = linux::ticks()?;
    let page = sys.page_size() as u64 / 1024;
    let tree = KernelTree(stream::sample_proc()?);
    let mut last = BTreeMap::new();
    let mut previous = 0;
    for frame in 0..count.unwrap_or(u32::MAX) {
        if frame != 0 {
            sys.nanosleep(delay.0, delay.1)
                .map_err(|_| "sample delay failed")?
        }
        let now = uptime(&tree.read("uptime")?)?.saturating_mul(ticks) / 100;
        let load = tree.read("loadavg")?;
        let mut current = BTreeMap::new();
        let mut rows = Vec::new();
        for pid in tree.ids("")? {
            if !select.is_empty() && !select.contains(&pid) {
                continue;
            }
            let sample = || {
                let op = tree.0.regular(0, format!("{pid}/stat").as_bytes()).ok()?;
                let data = read_limited(op.open().ok()?, 8192).ok()?;
                let (name, mut fields) = stat_fields(pid, &data)?;
                let state = *fields.next()?.as_bytes().first()?;
                let mut num = |skip| fields.nth(skip)?.parse::<u64>().ok();
                let cpu = num(10)?.saturating_add(num(0)?);
                let start = num(6)?;
                let size = num(0)? / 1024;
                let rss = num(0)?.saturating_mul(page);
                Some((clean(name), state, cpu, start, size, rss))
            };
            let Some((name, state, cpu, start, size, rss)) = sample() else {
                continue;
            };
            current.insert((pid, start), cpu);
            let (before, from) = last
                .get(&(pid, start))
                .map_or((0, start), |&n| (n, previous));
            let dt = now.saturating_sub(from);
            let percent = u128::from(cpu.saturating_sub(before)) * 10000 / u128::from(dt.max(1));
            rows.push((Reverse(percent), pid, state, size, rss, name))
        }
        last = current;
        previous = now;
        rows.sort_unstable();
        if !batch {
            write_fd(1, b"\x1b[H\x1b[2J")?
        }
        write_fd(1,format!("top - load average: {load}\nTasks: {} total\n    PID S      VIRT       RES   %CPU COMMAND\n",rows.len()).as_bytes())?;
        for (Reverse(centi), pid, state, size, rss, name) in rows {
            write_fd(
                1,
                format!(
                    "{pid:7} {} {size:9} {rss:9} {:>6} {}\n",
                    state as char,
                    scaled(centi, 100),
                    String::from_utf8_lossy(&name)
                )
                .as_bytes(),
            )?
        }
    }
    Ok(())
}

pub(super) fn pmap(args: &[&[u8]]) -> Result<(), String> {
    let p = options(args, &[(b'q', b"quiet")], false, b"")?;
    if p.info(b"pmap [-q] PID...\n")? {
        return Ok(());
    }
    if p.operands.is_empty() {
        return Err("expected a PID".into());
    }
    // Opening maps checks the target's ptrace credentials, including its
    // Landlock domain. Pin and open under caller credentials, then confine
    // before consuming any process-controlled bytes.
    let mut inputs = Vec::new();
    for arg in p.operands {
        let pid = positive(arg)?;
        let input = stream::Operand::explicit(format!("/proc/{pid}/maps").as_bytes()).open()?;
        inputs.push((pid, input));
    }
    stream::confine(&[])?;
    for (pid, input) in inputs {
        let raw = read_limited(input, 16 << 20).map_err(|_| "cannot read maps")?;
        let mut total = 0u64;
        if p.flags.is_empty() {
            write_fd(1, format!("{pid}:\n").as_bytes())?
        }
        for line in raw.split(|&b| b == 10).filter(|r| !r.is_empty()) {
            let mut rest = line;
            let mut field = || {
                let end = rest
                    .iter()
                    .position(u8::is_ascii_whitespace)
                    .unwrap_or(rest.len());
                let (v, next) = rest.split_at(end);
                rest = next.trim_ascii_start();
                core::str::from_utf8(v).map_err(|_| "invalid map field")
            };
            let (start, end) = field()?.split_once('-').ok_or("invalid map")?;
            let hex = |n: &str| u64::from_str_radix(n, 16).map_err(|_| "invalid map address");
            let start = hex(start)?;
            let kb = hex(end)?
                .checked_sub(start)
                .ok_or("reversed address range")?
                / 1024;
            total = total.checked_add(kb).ok_or("total overflow")?;
            let mode = field()?;
            for _ in 0..3 {
                field()?;
            }
            let label = if rest.is_empty() {
                b"[ anon ]".as_slice()
            } else {
                rest
            };
            write_fd(1, format!("{start:016x} {kb:>8}K {mode} ").as_bytes())?;
            write_fd(1, &clean(label))?;
            write_fd(1, b"\n")?
        }
        if p.flags.is_empty() {
            write_fd(1, format!(" total {total}K\n").as_bytes())?
        }
    }
    Ok(())
}

pub(super) fn iostat(args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[
            (b'c', b""),
            (b'd', b""),
            (b'k', b""),
            (b'm', b""),
            (b'z', b""),
            (b'y', b""),
        ],
        false,
        b"",
    )?;
    if p.info(b"iostat [-cdzy] [-k|-m] [DELAY [COUNT]]\n")? {
        return Ok(());
    }
    let has = |flag| p.flags.contains(&flag);
    let skip = u64::from(has(b'y'));
    let (delay, count) = match p.operands.as_slice() {
        [] if skip == 0 => (1, Some(1)),
        [d] => (positive(d)?, None),
        [d, n] => (positive(d)?, Some(u64::from(positive(n)?) + skip)),
        _ => return Err("expected delay and optional count".into()),
    };
    if has(b'm') && has(b'k') {
        return Err("choose one unit".into());
    }
    let (unit, divisor) = if has(b'm') { ("MB", 2048) } else { ("kB", 2) };
    let mut previous = 0;
    let mut cpu = [0; 8];
    let mut disks = BTreeMap::new();
    let data = [
        b"/proc/stat".as_slice(),
        b"/proc/uptime",
        b"/proc/diskstats",
    ];
    let show_cpu = has(b'c') || !has(b'd');
    let show_disk = has(b'd') || !has(b'c');
    let names = if show_disk { &data[..] } else { &data[..1] };
    system::samples(names, (u64::from(delay), 0), count, |inputs, i| {
        let number = |s: &str| {
            s.parse::<u64>()
                .map(u128::from)
                .map_err(|_| "invalid kernel counter")
        };
        if show_cpu {
            let stat = system::text(inputs[0].open()?)?;
            let mut fields = system::counter(&stat, "cpu")?.split_ascii_whitespace();
            let mut now = [0; 8];
            for v in &mut now {
                *v = number(fields.next().ok_or("missing CPU time")?)?
            }
            let ticks = system::delta(&mut cpu, now);
            let total = ticks.iter().sum();
            if i >= skip {
                let [user, nice, system, idle, wait, irq, softirq, steal] = ticks;
                write_fd(
                    1,
                    b"avg-cpu:   %user   %nice %system %iowait  %steal   %idle\n        ",
                )?;
                for n in [user, nice, system + irq + softirq, wait, steal, idle] {
                    write_fd(1, format!("{:>8}", scaled(n * 100, total)).as_bytes())?
                }
                write_fd(1, b"\n")?;
            }
        }
        if !show_disk {
            return Ok(());
        }
        let now = uptime(&system::text(inputs[1].open()?)?)?;
        let elapsed = u128::from(now.saturating_sub(previous));
        previous = now;
        let table = system::text(inputs[2].open()?)?;
        if i >= skip {
            write_fd(1,format!("Device             tps    {unit}_read/s    {unit}_wrtn/s      {unit}_read      {unit}_wrtn\n").as_bytes())?
        }
        let mut current = BTreeMap::new();
        for line in table.lines() {
            let mut fields = line.split_ascii_whitespace();
            let major = number(fields.next().ok_or("missing major")?)?;
            let minor = number(fields.next().ok_or("missing minor")?)?;
            let name = fields.next().ok_or("missing device name")?;
            let mut take = |skip| number(fields.nth(skip).ok_or("missing disk counter")?);
            let reads = take(0)?;
            let read = take(1)?;
            let writes = take(1)?;
            let written = take(1)?;
            let key = (major, minor, String::from(name));
            let mut prior = disks.remove(&key).unwrap_or([0; 3]);
            let [trans, r, w] = system::delta(&mut prior, [reads + writes, read, written]);
            current.insert(key, prior);
            if i >= skip && (!has(b'z') || trans != 0) {
                write_fd(
                    1,
                    format!(
                        "{name:<13} {:>8} {:>12} {:>12} {:>12} {:>12}\n",
                        scaled(trans * 100, elapsed),
                        scaled(r * 100, elapsed * divisor),
                        scaled(w * 100, elapsed * divisor),
                        r / divisor,
                        w / divisor
                    )
                    .as_bytes(),
                )?
            }
        }
        disks = current;
        Ok(())
    })
}

pub(super) fn lsns(args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[
            (b't', b"type"),
            (b'p', b"task"),
            (b'n', b"noheadings"),
            (b'o', b"output"),
            (b'r', b"raw"),
            (b'l', b"list"),
        ],
        false,
        b"tpo",
    )?;
    if p.info(b"lsns [-nr] [-p PID] [-t TYPE] [-o NS,TYPE,NPROCS,PID] [INODE]\n")? {
        return Ok(());
    }
    let mut columns = "NS,TYPE,NPROCS,PID";
    let (mut kind, mut pid) = (None, None);
    for (k, v) in p.values {
        let text = core::str::from_utf8(v).map_err(|_| "invalid lsns argument")?;
        match k {
            b'p' => pid = Some(positive(v)?),
            b't' => {
                kind = Some(
                    linux::TYPES
                        .iter()
                        .position(|&name| name == text)
                        .ok_or("unknown namespace type")?,
                )
            }
            _ => columns = text,
        }
    }
    let selected = match p.operands.as_slice() {
        [] => None,
        [arg] => Some(
            core::str::from_utf8(arg)
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or("invalid namespace inode")?,
        ),
        _ => return Err("expected one namespace inode".into()),
    };
    let columns = columns.to_ascii_uppercase();
    let fields = columns.split(',').collect::<Vec<_>>();
    if !fields
        .iter()
        .all(|&v| matches!(v, "NS" | "TYPE" | "NPROCS" | "PID"))
    {
        return Err("unsupported lsns column".into());
    }
    let rows = linux::namespaces(kind, pid)?;
    if !p.flags.contains(&b'n') {
        write_fd(1, fields.join(" ").as_bytes())?;
        write_fd(1, b"\n")?;
    }
    let mut found = false;
    for ((inode, idx), (count, leader, include)) in rows {
        if !include || selected.is_some_and(|v| v != inode) {
            continue;
        }
        for (i, &field) in fields.iter().enumerate() {
            if i != 0 {
                write_fd(1, b" ")?
            }
            let value = match field {
                "NS" => format!("{inode}"),
                "TYPE" => String::from(linux::TYPES[idx]),
                "NPROCS" => format!("{count}"),
                _ => format!("{leader}"),
            };
            write_fd(1, value.as_bytes())?
        }
        write_fd(1, b"\n")?;
        found = true;
    }
    if !found && (pid.is_some() || selected.is_some()) {
        return Err("namespace unavailable".into());
    }
    Ok(())
}

pub(super) fn fuser(args: &[&[u8]]) -> Result<(), String> {
    let p = options(args, &[(b's', b"silent")], false, b"")?;
    if p.info(b"fuser [-s] FILE... (open descriptors, root, working directory and executable)\n")? {
        return Ok(());
    }
    if p.operands.is_empty() {
        return Err("expected files".into());
    }
    let rows = linux::holders(&p.operands)?;
    let mut any = false;
    for (name, pids) in p.operands.iter().zip(rows) {
        if pids.is_empty() {
            continue;
        }
        any = true;
        if !p.flags.contains(&b's') {
            write_fd(2, name)?;
            write_fd(2, b":")?;
            for pid in pids {
                write_fd(1, format!(" {pid}").as_bytes())?
            }
            write_fd(2, b"\n")?;
        }
    }
    if !any {
        stream::exit(1)
    }
    Ok(())
}
