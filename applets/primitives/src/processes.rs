// SPDX-License-Identifier: GPL-3.0-or-later
//! Snapshot a task by PID and start time. Never interpret parentheses in comm as fields.
use super::{options, stream, system::KernelTree, write_fd};
use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use rustbox_core::regex_bre::{RegexSyntax, compile_regex_icase};
use rustbox_sys::primitives::{Access, Sys, read_limited};

struct Task {
    pid: u32,
    ppid: u32,
    group: u32,
    sid: u32,
    tty: i32,
    state: u8,
    start: u64,
    threads: u32,
    comm: Vec<u8>,
    args: Vec<u8>,
    uid: Option<u32>,
}
fn stat(pid: u32, row: &[u8]) -> Option<Task> {
    let a = row.iter().position(|&c| c == b'(')?;
    let b = row.iter().rposition(|&c| c == b')')?;
    if core::str::from_utf8(row[..a].trim_ascii())
        .ok()?
        .parse::<u32>()
        .ok()?
        != pid
    {
        return None;
    }
    let comm = row.get(a + 1..b)?.to_vec();
    let mut f = core::str::from_utf8(&row[b + 1..])
        .ok()?
        .split_ascii_whitespace();
    let state = *f.next()?.as_bytes().first()?;
    let ppid = f.next()?.parse().ok()?;
    let group = f.next()?.parse().ok()?;
    let sid = f.next()?.parse().ok()?;
    let tty = f.next()?.parse().ok()?;
    let threads = f.nth(12)?.parse().ok()?;
    let start = f.nth(1)?.parse().ok()?;
    Some(Task {
        pid,
        ppid,
        group,
        sid,
        tty,
        state,
        start,
        threads,
        comm,
        args: Vec::new(),
        uid: None,
    })
}

fn task(tree: &KernelTree, pid: u32, args: bool, uid: bool) -> Option<Task> {
    let read = |suffix: &str| {
        read_limited(
            tree.0
                .regular(0, format!("{pid}/{suffix}").as_bytes())
                .ok()?
                .open()
                .ok()?,
            4 << 20,
        )
        .ok()
    };
    let mut t = stat(pid, &read("stat")?)?;
    if uid {
        let data = read("status")?;
        let fields = data
            .split(|&b| b == b'\n')
            .find_map(|r| r.strip_prefix(b"Uid:"))?;
        t.uid = Some(
            core::str::from_utf8(fields)
                .ok()?
                .split_ascii_whitespace()
                .nth(1)?
                .parse()
                .ok()?,
        );
    }
    if args {
        let mut data = read("cmdline")?;
        if data.last() == Some(&0) {
            data.pop();
        }
        for c in &mut data {
            if *c == 0 {
                *c = b' ';
            }
        }
        t.args = data;
    }
    if (args || uid) && stat(pid, &read("stat")?)?.start != t.start {
        return None;
    }
    Some(t)
}

fn ids(s: &[u8]) -> Result<Vec<u32>, String> {
    core::str::from_utf8(s)
        .map_err(|_| "expected decimal PIDs")?
        .split([',', ' '])
        .map(|n| n.parse::<u32>().map_err(|_| String::from("invalid PID")))
        .collect()
}

fn clean(data: &[u8]) -> Vec<u8> {
    data.iter()
        .map(|&b| if b.is_ascii_control() { b'?' } else { b })
        .collect()
}

pub fn run(name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    let ps = name == b"ps";
    let p = if ps {
        options(
            args,
            &[
                (b'e', b"everyone"),
                (b'A', b""),
                (b'p', b"pid"),
                (b'P', b"ppid"),
                (b'o', b"format"),
                (b'C', b""),
                (128, b"no-headers"),
            ],
            false,
            b"pPoC",
        )?
    } else {
        options(
            args,
            &[
                (b'x', b"exact"),
                (b'f', b"full"),
                (b'i', b"ignore-case"),
                (b'P', b"parent"),
                (b'c', b"count"),
                (b'l', b"list-name"),
                (b'a', b"list-full"),
                (b'n', b"newest"),
                (b'o', b"oldest"),
                (b'd', b"delimiter"),
            ],
            false,
            b"Pd",
        )?
    };
    if p.info(if ps {
        b"ps [-eA] [-p PIDS] [--ppid PIDS] [-C NAME] [-o COLUMNS] [--no-headers]\n"
    } else {
        b"pgrep [-xfilacno] [-P PIDS] [-d SEP] [PATTERN]\n"
    })? {
        return Ok(());
    }
    let has = |key| p.flags.contains(&key);
    let values = |key| p.values.iter().filter(move |v| v.0 == key).map(|v| v.1);
    let mut selected = Vec::new();
    let mut parents = Vec::new();
    for val in values(b'p') {
        selected.extend(ids(val)?);
    }
    for val in values(b'P') {
        parents.extend(ids(val)?);
    }
    let pattern = if ps {
        for val in &p.operands {
            selected.extend(ids(val)?);
        }
        None
    } else {
        if has(b'n') && has(b'o')
            || p.operands.len() > 1
            || p.operands.is_empty() && parents.is_empty()
        {
            return Err("invalid pgrep selection".into());
        }
        p.operands
            .first()
            .map(|pat| {
                compile_regex_icase(pat, RegexSyntax::PosixExtended, has(b'i'))
                    .map_err(|_| "invalid pattern")
            })
            .transpose()?
    };
    let mut columns = Vec::new();
    if ps {
        for arg in values(b'o') {
            for c in core::str::from_utf8(arg)
                .map_err(|_| "invalid column")?
                .split([',', ' '])
                .filter(|c| !c.is_empty())
            {
                columns.push(c);
            }
        }
        if columns.is_empty() {
            columns.extend(["pid", "ppid", "s", "comm"]);
        }
    }
    let mut header = Vec::new();
    let mut want_args = has(b'f') || has(b'a');
    let mut want_uid = false;
    for c in &columns {
        let (key, label) = c.split_once('=').unwrap_or((c, ""));
        match key {
            "args" | "command" => want_args = true,
            "uid" | "euid" => want_uid = true,
            "pid" | "ppid" | "pgid" | "sid" | "s" | "state" | "nlwp" | "comm" => (),
            _ => return Err("unsupported ps column".into()),
        }
        header.push(if c.contains('=') {
            label.into()
        } else {
            key.to_ascii_uppercase()
        });
    }
    let sys = Sys::confine(Access::Env)?;
    let (me, uid) = (sys.getpid() as u32, sys.geteuid());
    let tree = KernelTree::open(b"/proc")?;
    let mine =
        ps && selected.is_empty() && parents.is_empty() && !has(b'e') && !has(b'A') && !has(b'C');
    let tty = if mine {
        task(&tree, me, false, false)
            .ok_or("cannot inspect self")?
            .tty
    } else {
        0
    };
    let all = ps && (has(b'e') || has(b'A'));
    let mut tasks = Vec::new();
    for pid in tree.ids("")? {
        if !ps && pid == me {
            continue;
        }
        if ps
            && !all
            && !selected.is_empty()
            && parents.is_empty()
            && !has(b'C')
            && !selected.contains(&pid)
        {
            continue;
        }
        let Some(t) = task(&tree, pid, want_args, want_uid || mine) else {
            continue;
        };
        if ps {
            if !(all
                || mine && t.uid == Some(uid) && t.tty == tty
                || selected.contains(&pid)
                || parents.contains(&t.ppid)
                || values(b'C').any(|n| n == t.comm))
            {
                continue;
            }
        } else {
            if !parents.is_empty() && !parents.contains(&t.ppid) {
                continue;
            }
            if let Some(re) = &pattern {
                let input = if has(b'f') { &t.args } else { &t.comm };
                if !re
                    .find_next_captures(input, 0, false)
                    .is_some_and(|(a, b, _)| !has(b'x') || a == 0 && b == input.len())
                {
                    continue;
                }
            }
        }
        tasks.push(t);
    }
    if !ps && (has(b'n') || has(b'o')) {
        tasks.sort_unstable_by_key(|t| (t.start, t.pid));
        if has(b'n') {
            tasks.reverse();
        }
        tasks.truncate(1);
    }
    if ps && !has(128) && header.iter().any(|v| !v.is_empty()) {
        write_fd(1, header.join(" ").as_bytes())?;
        write_fd(1, b"\n")?;
    }
    if has(b'c') {
        write_fd(1, format!("{}\n", tasks.len()).as_bytes())?;
    } else {
        for (idx, t) in tasks.iter().enumerate() {
            if idx != 0 {
                write_fd(1, values(b'd').next_back().unwrap_or(b"\n"))?;
            }
            let mut row = Vec::new();
            if ps {
                for (i, c) in columns.iter().enumerate() {
                    if i > 0 {
                        row.push(b' ');
                    }
                    let field = match c.split('=').next().unwrap_or_default() {
                        "pid" => t.pid,
                        "ppid" => t.ppid,
                        "pgid" => t.group,
                        "sid" => t.sid,
                        "nlwp" => t.threads,
                        "uid" | "euid" => t.uid.ok_or("missing uid")?,
                        "s" | "state" => {
                            row.push(t.state);
                            continue;
                        }
                        "comm" => {
                            row.extend(clean(&t.comm));
                            continue;
                        }
                        _ => {
                            if t.args.is_empty() {
                                row.push(b'[');
                                row.extend(clean(&t.comm));
                                row.push(b']');
                            } else {
                                row.extend(clean(&t.args));
                            }
                            continue;
                        }
                    };
                    row.extend(field.to_string().as_bytes());
                }
            } else {
                row.extend(t.pid.to_string().as_bytes());
                if has(b'a') || has(b'l') {
                    row.push(b' ');
                    row.extend(clean(if has(b'a') { &t.args } else { &t.comm }));
                }
            }
            write_fd(1, &row)?;
        }
        if !tasks.is_empty() {
            write_fd(1, b"\n")?;
        }
    }
    if tasks.is_empty() {
        stream::exit(1)
    }
    Ok(())
}
