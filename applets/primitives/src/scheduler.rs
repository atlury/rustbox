// SPDX-License-Identifier: GPL-3.0-or-later
//! Query a process or configure the process about to exec a command.
use super::{OptionSpec, options, parse_options, stream, write_fd};
use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::fmt::Write;
use rustbox_sys::primitives::{Access, Sys, scheduler as linux};

fn number(s: &[u8]) -> Result<i32, String> {
    core::str::from_utf8(s)
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&n| n >= 0)
        .ok_or_else(|| "expected nonnegative integer".into())
}

pub(super) fn execute(sys: &Sys, cmd: &[&[u8]]) -> Result<(), String> {
    let file = cmd.first().ok_or("missing command")?;
    let err = sys.execvp(file, cmd);
    let _ = write_fd(
        2,
        format!(
            "cannot execute {}: Linux errno {err}\n",
            String::from_utf8_lossy(file)
        )
        .as_bytes(),
    );
    stream::exit(if err == 2 { 127 } else { 126 })
}

pub(super) fn mask(words: &mut [u64], list: bool, input: &[u8]) -> Result<(), String> {
    let text = core::str::from_utf8(input).map_err(|_| "invalid CPU set")?;
    words.fill(0);
    let max = words.len() * 64;
    if list {
        let num = |s: &str| s.parse::<usize>().map_err(|_| "invalid CPU index");
        for range in text.split(',') {
            let (r, step) = range.split_once(':').unwrap_or((range, "1"));
            let (a, b) = r.split_once('-').unwrap_or((r, r));
            let (a, b, step) = (num(a)?, num(b)?, num(step)?);
            if a > b || b >= max || step == 0 {
                return Err("invalid CPU range".into());
            }
            for bit in (a..=b).step_by(step) {
                words[bit / 64] |= 1 << (bit % 64);
            }
        }
    } else {
        let text = text.strip_prefix("0x").unwrap_or(text);
        if text.split(',').any(str::is_empty) {
            return Err("empty CPU mask".into());
        }
        for (i, c) in text.chars().rev().filter(|&c| c != ',').enumerate() {
            let nibble = c.to_digit(16).ok_or("invalid CPU mask")?;
            if nibble != 0 {
                *words.get_mut(i / 16).ok_or("CPU mask too large")? |=
                    u64::from(nibble) << (4 * (i % 16));
            }
        }
    }
    if words.iter().all(|&w| w == 0) {
        return Err("empty CPU set".into());
    }
    Ok(())
}

pub(super) fn show(words: &[u64], list: bool) -> String {
    let mut s = String::new();
    if !list {
        for word in words.iter().rev().skip_while(|&&w| w == 0) {
            if s.is_empty() {
                let _ = write!(s, "{word:x}");
            } else {
                let _ = write!(s, "{word:016x}");
            }
        }
        return s;
    }
    let mut cpus = (0..words.len() * 64)
        .filter(|i| words[*i / 64] & (1 << (*i % 64)) != 0)
        .peekable();
    while let Some(first) = cpus.next() {
        let mut last = first;
        while cpus.next_if_eq(&(last + 1)).is_some() {
            last += 1;
        }
        if !s.is_empty() {
            s.push(',');
        }
        let _ = write!(s, "{first}");
        if last > first {
            s.push(if last == first + 1 { ',' } else { '-' });
            let _ = write!(s, "{last}");
        }
    }
    s
}

pub fn run(name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    let sys = Sys::confine(Access::Env)?;
    if matches!(name, b"unshare" | b"nsenter") {
        let join = name == b"nsenter";
        let specs: &[OptionSpec] = &[
            (b'm', b"mount"),
            (b'u', b"uts"),
            (b'i', b"ipc"),
            (b'n', b"net"),
            (b'C', b"cgroup"),
            (b't', b"target"),
        ];
        let mut p = options(args, if join { specs } else { &specs[..5] }, true, b"t")?;
        if p.info(if join {
            b"nsenter -t PID [-muinC] COMMAND [ARG...]\n"
        } else {
            b"unshare [-muinC] COMMAND [ARG...]\n"
        })? {
            return Ok(());
        }
        let target = if join {
            let [(_, v)] = p.values.as_slice() else {
                return Err("expected one target PID".into());
            };
            let pid = number(v)?;
            if pid == 0 {
                return Err("expected positive PID".into());
            }
            Some(pid as u32)
        } else {
            None
        };
        p.flags.retain(|&c| c != b't');
        if p.flags.is_empty() || p.operands.is_empty() {
            return Err("expected namespace selection and command".into());
        }
        stream::namespaces(target, &p.flags)?;
        return execute(&sys, &p.operands);
    }
    if name == b"prlimit" {
        return limits(&sys, args);
    }
    if name == b"taskset" {
        let p = options(args, &[(b'p', b"pid"), (b'c', b"cpu-list")], true, b"")?;
        if p.info(b"taskset [-c] {-p PID | SET COMMAND...}\n")? {
            return Ok(());
        }
        let (arg, cmd) = p.operands.split_first().ok_or("missing PID or CPU set")?;
        let list = p.flags.contains(&b'c');
        if p.flags.contains(&b'p') {
            let pid = number(arg)?;
            if pid == 0 || !cmd.is_empty() {
                return Err("expected a single positive PID".into());
            }
            let value = show(&linux::affinity(pid)?, list);
            let kind = if list { "list" } else { "mask" };
            return write_fd(
                1,
                format!("pid {pid}'s current affinity {kind}: {value}\n").as_bytes(),
            );
        }
        if cmd.is_empty() {
            return Err("missing command".into());
        }
        let mut words = linux::affinity(0)?;
        mask(&mut words, list, arg)?;
        linux::set_affinity(&words)?;
        return execute(&sys, cmd);
    }
    if name == b"ionice" {
        let p = options(
            args,
            &[(b'p', b"pid"), (b'c', b"class"), (b'n', b"classdata")],
            true,
            b"pcn",
        )?;
        if p.info(b"ionice [-p PID] | [-c CLASS] [-n LEVEL] COMMAND...\n")? {
            return Ok(());
        }
        let val = |key| p.values.iter().rev().find(|x| x.0 == key).map(|x| x.1);
        let names = ["none", "realtime", "best-effort", "idle"];
        if p.operands.is_empty() && val(b'c').is_none() && val(b'n').is_none() {
            let raw = linux::ioprio(number(val(b'p').unwrap_or(b"0"))?)?;
            let class = names.get(raw >> 13).ok_or("unknown I/O priority")?;
            if *class == "idle" {
                return write_fd(1, b"idle\n");
            }
            return write_fd(1, format!("{class}: prio {}\n", raw & 8191).as_bytes());
        }
        if val(b'p').is_some() || p.operands.is_empty() {
            return Err("expected a command".into());
        }
        let c = val(b'c').unwrap_or(b"2");
        let cls = match names.iter().position(|s| s.as_bytes() == c) {
            Some(n) => n as i32,
            None => number(c)?,
        };
        let default = if matches!(cls, 1 | 2) { b"4" } else { b"0" };
        let level = number(val(b'n').unwrap_or(default))?;
        if cls > 3 || level > 7 || (cls == 0 || cls == 3) && level != 0 {
            return Err("invalid I/O priority".into());
        }
        linux::set_ioprio(((cls << 13) | level) as u32)?;
        return execute(&sys, &p.operands);
    }
    let p = options(
        args,
        &[
            (b'p', b"pid"),
            (b'o', b"other"),
            (b'b', b"batch"),
            (b'i', b"idle"),
            (b'f', b"fifo"),
            (b'r', b"rr"),
        ],
        true,
        b"",
    )?;
    if p.info(b"chrt -p PID | [-obifr] PRIORITY COMMAND...\n")? {
        return Ok(());
    }
    let (arg, cmd) = p.operands.split_first().ok_or("missing PID or priority")?;
    let n = number(arg)?;
    let kind = match p.flags.as_slice() {
        [b'p'] if cmd.is_empty() => {
            let pid = if n == 0 { sys.getpid() } else { n };
            let (kind, priority, runtime) = linux::policy(pid)?;
            let policy = match kind {
                0 => "OTHER",
                1 => "FIFO",
                2 => "RR",
                3 => "BATCH",
                5 => "IDLE",
                6 => "DEADLINE",
                _ => return Err("unknown scheduler".into()),
            };
            let mut out = format!(
                "pid {pid}'s current scheduling policy: SCHED_{policy}\npid {pid}'s current scheduling priority: {priority}\n"
            );
            if runtime != 0 {
                let _ = writeln!(out, "pid {pid}'s current runtime parameter: {runtime}");
            }
            return write_fd(1, out.as_bytes());
        }
        [] | [b'r'] => 2,
        [b'f'] => 1,
        [b'o'] => 0,
        [b'b'] => 3,
        [b'i'] => 5,
        _ => return Err("invalid scheduler selection".into()),
    };
    if cmd.is_empty() {
        return Err("missing command".into());
    }
    linux::set_policy(kind, n)?;
    execute(&sys, cmd)
}

// Resource IDs and display fields from the archived util-linux port.
const RESOURCES: &[(u32, &str, &str, &str)] = &[
    (9, "AS", "address space limit", "bytes"),
    (4, "CORE", "max core file size", "bytes"),
    (0, "CPU", "CPU time", "seconds"),
    (2, "DATA", "max data size", "bytes"),
    (1, "FSIZE", "max file size", "bytes"),
    (10, "LOCKS", "max number of file locks held", "locks"),
    (8, "MEMLOCK", "max locked-in-memory address space", "bytes"),
    (12, "MSGQUEUE", "max bytes in POSIX mqueues", "bytes"),
    (13, "NICE", "max nice prio allowed to raise", ""),
    (7, "NOFILE", "max number of open files", "files"),
    (6, "NPROC", "max number of processes", "processes"),
    (5, "RSS", "max resident set size", "bytes"),
    (14, "RTPRIO", "max real-time priority", ""),
    (15, "RTTIME", "timeout for real-time tasks", "microsecs"),
    (11, "SIGPENDING", "max number of pending signals", "signals"),
    (3, "STACK", "max stack size", "bytes"),
];
fn limits(sys: &Sys, args: &[&[u8]]) -> Result<(), String> {
    const KEYS: &[u8] = b"vctdfxlqenumryis";
    let mut specs: Vec<OptionSpec> = vec![
        (b'p', b"pid"),
        (b'o', b"output"),
        (128, b"noheadings"),
        (129, b"raw"),
    ];
    for (&key, name) in KEYS.iter().zip([
        b"as".as_slice(),
        b"core",
        b"cpu",
        b"data",
        b"fsize",
        b"locks",
        b"memlock",
        b"msgqueue",
        b"nice",
        b"nofile",
        b"nproc",
        b"rss",
        b"rtprio",
        b"rttime",
        b"sigpending",
        b"stack",
    ]) {
        specs.push((key, name));
    }
    let p = parse_options(args, &specs, true, b"po", KEYS, KEYS)?;
    if p.info(b"prlimit [-p PID] [-o COLUMNS] [--noheadings] [--raw] [--RESOURCE[=SOFT:HARD]] [COMMAND...]\n")?{return Ok(())}
    let value = |key| p.values.iter().rev().find(|x| x.0 == key).map(|x| x.1);
    let pid = number(value(b'p').unwrap_or(b"0"))?;
    let cmd = &p.operands;
    if value(b'p').is_some() && !cmd.is_empty() {
        return Err("cannot combine pid and command".into());
    }
    let mut selected: Vec<_> = p
        .flags
        .iter()
        .filter_map(|f| KEYS.iter().position(|k| k == f))
        .collect();
    if selected
        .iter()
        .enumerate()
        .any(|(i, k)| selected[..i].contains(k))
    {
        return Err("duplicate limit".into());
    }
    if selected.is_empty() {
        selected.extend(0..RESOURCES.len())
    }
    let header = ["RESOURCE", "DESCRIPTION", "SOFT", "HARD", "UNITS"];
    let columns = value(b'o')
        .unwrap_or(b"RESOURCE,DESCRIPTION,SOFT,HARD,UNITS")
        .split(|&c| c == b',')
        .map(|v| {
            header
                .iter()
                .position(|k| k.as_bytes().eq_ignore_ascii_case(v))
                .ok_or("unknown limit column")
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut output = String::new();
    let mut line = |fields: [&str; 5]| {
        for (i, &c) in columns.iter().enumerate() {
            if i > 0 {
                output.push(' ')
            }
            if p.flags.contains(&129) && c == 1 {
                output.push_str(&fields[c].replace(' ', "\\x20"))
            } else {
                output.push_str(fields[c])
            }
        }
        output.push('\n');
    };
    if !p.flags.contains(&128) {
        line(header)
    }
    for i in selected {
        let (id, name, desc, unit) = RESOURCES[i];
        let [soft, hard] = linux::limit(pid, id)?;
        if let Some(spec) = value(KEYS[i]).filter(|v| !v.is_empty()) {
            if value(b'p').is_some() || cmd.is_empty() {
                return Err("changing limits requires a command".into());
            }
            let parse = |v: &[u8], old| -> Result<u64, String> {
                if v.is_empty() {
                    return Ok(old);
                }
                if v == b"unlimited" {
                    return Ok(u64::MAX);
                }
                rustbox_core::size::parse_unsigned_with_suffix(
                    v,
                    if unit == "bytes" { b"kKMGTPE" } else { b"" },
                    true,
                )
                .ok()
                .and_then(|n| n.try_into().ok())
                .ok_or_else(|| "invalid resource limit".into())
            };
            let spec = spec.strip_prefix(b"=").unwrap_or(spec);
            if spec.is_empty() { return Err("invalid resource limit".into()); }
            let mut pair = spec.splitn(2, |&b| b == b':');
            let first = pair.next().unwrap_or_default();
            let new = [
                parse(first, soft)?,
                parse(pair.next().unwrap_or(first), hard)?,
            ];
            if new[0] > new[1] {
                return Err("soft limit exceeds hard limit".into());
            }
            linux::set_limit(id, new)?;
        } else {
            let fmt = |n: u64| {
                if n == u64::MAX {
                    "unlimited".into()
                } else {
                    n.to_string()
                }
            };
            line([name, desc, &fmt(soft), &fmt(hard), unit]);
        }
    }
    if !cmd.is_empty() {
        return execute(sys, cmd);
    }
    write_fd(1, output.as_bytes())
}
