// SPDX-License-Identifier: GPL-3.0-or-later
//! Snapshot a task by PID and start time. Never interpret parentheses in comm as fields.
use super::{options, stream, system::KernelTree, write_fd};
use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use rustbox_sedes::compat::{RegexSyntax, compile_regex_icase};
use rustbox_sys::primitives::{Access, Sys, read_limited};

struct Task {
    pid: u32,
    ppid: u32,
    group: u32,
    sid: u32,
    tty: i32,
    priority: i32,
    nice: i32,
    state: u8,
    start: u64,
    threads: u32,
    comm: Vec<u8>,
    args: Vec<u8>,
    uid: Option<u32>,
    handle: Option<stream::TaskHandle>,
}
pub(super) fn stat_fields(
    pid: u32,
    row: &[u8],
) -> Option<(&[u8], core::str::SplitAsciiWhitespace<'_>)> {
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
    let comm = row.get(a + 1..b)?;
    Some((
        comm,
        core::str::from_utf8(&row[b + 1..])
            .ok()?
            .split_ascii_whitespace(),
    ))
}

fn stat(pid: u32, row: &[u8]) -> Option<Task> {
    let (comm, mut f) = stat_fields(pid, row)?;
    let comm = comm.to_vec();
    let state = *f.next()?.as_bytes().first()?;
    let ppid = f.next()?.parse().ok()?;
    let group = f.next()?.parse().ok()?;
    let sid = f.next()?.parse().ok()?;
    let tty = f.next()?.parse().ok()?;
    let priority = f.nth(10)?.parse().ok()?;
    let nice = f.next()?.parse().ok()?;
    let threads = f.next()?.parse().ok()?;
    let start = f.nth(1)?.parse().ok()?;
    Some(Task {
        pid,
        ppid,
        group,
        sid,
        tty,
        priority,
        nice,
        state,
        start,
        threads,
        comm,
        args: Vec::new(),
        uid: None,
        handle: None,
    })
}

fn task(tree: &KernelTree, pid: u32, args: bool, uid: bool) -> Option<Task> {
    let mut t = snapshot(tree, pid, args, uid)?;
    for c in &mut t.args {
        if *c == 0 {
            *c = b' ';
        }
    }
    Some(t)
}

fn snapshot(tree: &KernelTree, pid: u32, args: bool, uid: bool) -> Option<Task> {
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
        t.args = data;
    }
    if (args || uid) && stat(pid, &read("stat")?)?.start != t.start {
        return None;
    }
    Some(t)
}

pub(super) fn ids(s: &[u8]) -> Result<Vec<u32>, String> {
    core::str::from_utf8(s)
        .map_err(|_| "expected decimal PIDs")?
        .split([',', ' '])
        .map(|n| n.parse::<u32>().map_err(|_| String::from("invalid PID")))
        .collect()
}

pub(super) fn clean(data: &[u8]) -> Vec<u8> {
    data.iter()
        .map(|&b| if b.is_ascii_control() { b'?' } else { b })
        .collect()
}

pub fn run(name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    if name == b"pstree" {
        return hierarchy(args);
    }
    let ps = name == b"ps";
    let kill = name == b"pkill";
    let signal = |value: &[u8]| {
        if value.first().is_some_and(u8::is_ascii_digit) {
            core::str::from_utf8(value)
                .ok()?
                .parse::<i32>()
                .ok()
                .filter(|n| (0..=64).contains(n))
        } else {
            rustbox_core::signal::operand2sig(value)
        }
    };
    let initial = kill
        .then(|| args.first()?.strip_prefix(b"-").and_then(signal))
        .flatten();
    let args = &args[usize::from(initial.is_some())..];
    let p = if ps {
        options(
            args,
            &[
                (b'e', b"everyone"),
                (b'A', b""),
                (b'a', b""),
                (b'f', b""),
                (b'l', b""),
                (b'p', b"pid"),
                (b'u', b"user"),
                (b'P', b"ppid"),
                (b'o', b"format"),
                (b'C', b""),
                (128, b"no-headers"),
            ],
            false,
            b"pPoCu",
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
                (129, b"signal"),
            ],
            false,
            &[b'P', b'd', 129],
        )?
    };
    if p.info(if ps {
        b"ps [-eAafl] [-p PIDS] [-u USERS] [--ppid PIDS] [-C NAME] [-o COLUMNS] [--no-headers]\n"
    } else if kill {
        b"pkill [-SIGNAL|--signal SIGNAL] [-xficno] [-P PIDS] [PATTERN]\n"
    } else {
        b"pgrep [-xfilacno] [-P PIDS] [-d SEP] [PATTERN]\n"
    })? {
        return Ok(());
    }
    let has = |key| p.flags.contains(&key);
    let values = |key| p.values.iter().filter(move |v| v.0 == key).map(|v| v.1);
    if kill && (has(b'l') || has(b'a') || has(b'd')) || !kill && has(129) {
        return Err("invalid process action".into());
    }
    let signum = match values(129).next_back() {
        Some(s) => signal(s).ok_or("invalid signal")?,
        None => initial.unwrap_or(rustbox_core::signal::SIGTERM),
    };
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
            if has(b'f') || has(b'l') {
                columns.push("uid");
            }
            columns.extend(["pid", "ppid", "s"]);
            if has(b'l') {
                columns.extend(["priority", "nice", "nlwp"]);
            }
            columns.push(if has(b'f') { "args" } else { "comm" });
        }
    }
    let mut header = Vec::new();
    let mut want_args = !ps && (has(b'f') || has(b'a'));
    let mut want_uid = false;
    for c in &columns {
        let (key, label) = c.split_once('=').unwrap_or((c, ""));
        match key {
            "args" | "command" => want_args = true,
            "uid" | "euid" => want_uid = true,
            "pid" | "ppid" | "pgid" | "sid" | "s" | "state" | "nlwp" | "comm" | "priority" | "nice" => (),
            _ => return Err("unsupported ps column".into()),
        }
        header.push(if c.contains('=') {
            label.into()
        } else {
            key.to_ascii_uppercase()
        });
    }
    let sys = Sys::confine(Access::Env)?;
    let mut users = Vec::new();
    let mut passwd = None;
    for list in values(b'u') {
        for user in core::str::from_utf8(list).map_err(|_| "invalid user")?.split([',', ' ']) {
            if user.is_empty() {
                return Err("empty user".into());
            }
            let id = if let Ok(id) = user.parse::<u32>() {
                id
            } else {
                if passwd.is_none() {
                    passwd = Some(sys.env_file(b"/etc/passwd").map_err(|_| "cannot read passwd")?);
                }
                rustbox_core::passwd::lookup_passwd_by_name(passwd.as_deref().unwrap_or_default(), user.as_bytes())
                    .ok_or("unknown user")?.uid
            };
            users.push(id);
        }
    }
    let (me, uid) = (sys.getpid() as u32, sys.geteuid());
    let tree = if kill {
        KernelTree(stream::signal_tree(signum)?)
    } else {
        KernelTree::open(b"/proc")?
    };
    let mine =
        ps && selected.is_empty() && users.is_empty() && parents.is_empty() && !has(b'e') && !has(b'A') && !has(b'C') && !has(b'a');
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
            && users.is_empty()
            && !has(b'a') && !has(b'C')
            && !selected.contains(&pid)
        {
            continue;
        }
        // Pin before observing any selection fields. Even a replacement with
        // an identical name and start tick cannot inherit this handle.
        let handle = if kill {
            match stream::TaskHandle::open(pid) {
                Ok(fd) => Some(fd),
                Err(3) => continue,
                Err(e) => return Err(format!("open task: Linux errno {e}")),
            }
        } else {
            None
        };
        let Some(mut t) = task(&tree, pid, want_args, want_uid || mine || !users.is_empty()) else {
            continue;
        };
        if ps {
            if !(all
                || has(b'a') && t.tty != 0 && t.sid != t.pid
                || mine && t.uid == Some(uid) && t.tty == tty
                || t.uid.is_some_and(|id| users.contains(&id))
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
        t.handle = handle;
        tasks.push(t);
    }
    if !ps && (has(b'n') || has(b'o')) {
        tasks.sort_unstable_by_key(|t| (t.start, t.pid));
        if has(b'n') {
            tasks.reverse();
        }
        tasks.truncate(1);
    }
    if kill {
        let mut sent = 0;
        for t in &tasks {
            let handle = t.handle.as_ref().ok_or("missing task handle")?;
            let Some(now) = task(&tree, t.pid, want_args, false) else {
                continue;
            };
            if now.start != t.start
                || now.comm != t.comm
                || now.args != t.args
                || now.ppid != t.ppid
            {
                continue;
            }
            match handle.send(signum) {
                Ok(()) => sent += 1,
                Err(3) => (),
                Err(e) => write_fd(2, format!("pkill: {}: Linux errno {e}\n", t.pid).as_bytes())?,
            }
        }
        if has(b'c') {
            write_fd(1, format!("{sent}\n").as_bytes())?;
        }
        if sent == 0 {
            stream::exit(1);
        }
        return Ok(());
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
                        key @ ("priority" | "nice") => {
                            let value = if key == "nice" { t.nice } else { t.priority };
                            row.extend(value.to_string().as_bytes());
                            continue;
                        }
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

// Each stack entry remembers the indentation before its branch. Truncating
// the shared prefix avoids storing a full line for every level of a chain.
fn hierarchy(args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[
            (b'A', b"ascii"),
            (b'c', b"compact-not"),
            (b'l', b"long"),
            (b'n', b"numeric-sort"),
            (b'p', b"show-pids"),
            (b'T', b"hide-threads"),
        ],
        false,
        b"",
    )?;
    if p.info(b"pstree [-AclnpT] [PID]  ASCII, unmerged processes only\n")? {
        return Ok(());
    }
    let root = match p.operands.as_slice() {
        [] => 1,
        [s] => match ids(s)?.as_slice() {
            [pid] if *pid != 0 => *pid,
            _ => return Err("expected one positive PID".into()),
        },
        _ => return Err("expected one PID".into()),
    };
    let tree = KernelTree::open(b"/proc")?;
    let mut rows: Vec<_> = tree
        .ids("")?
        .into_iter()
        .filter_map(|pid| task(&tree, pid, false, false))
        .collect();
    let numeric = p.flags.contains(&b'n');
    rows.sort_unstable_by(|a, b| {
        a.ppid
            .cmp(&b.ppid)
            .then_with(|| {
                if numeric {
                    core::cmp::Ordering::Equal
                } else {
                    a.comm.cmp(&b.comm)
                }
            })
            .then(a.pid.cmp(&b.pid))
    });
    let Some(start) = rows.iter().position(|t| t.pid == root) else {
        return Err("pstree: process not found".into());
    };
    let mut stack = alloc::vec![(start, 0, b' ')];
    let mut prefix = Vec::new();
    while let Some((idx, width, branch)) = stack.pop() {
        prefix.truncate(width);
        if branch == b'|' || branch == b'`' {
            write_fd(1, b"\n")?;
            write_fd(1, &prefix)?;
        }
        if branch != b' ' {
            write_fd(1, &[branch, b'-'])?;
            prefix.extend([
                if branch == b'+' || branch == b'|' {
                    b'|'
                } else {
                    b' '
                },
                b' ',
            ]);
        }
        let row = &rows[idx];
        let mut label = clean(&row.comm);
        if p.flags.contains(&b'p') {
            label.extend(format!("({})", row.pid).as_bytes());
        }
        write_fd(1, &label)?;
        let first = rows.partition_point(|r| r.ppid < row.pid);
        let end = rows.partition_point(|r| r.ppid <= row.pid);
        if first == end {
            continue;
        }
        write_fd(1, b"-")?;
        prefix.resize(prefix.len() + label.len() + 1, b' ');
        for i in (first..end).rev() {
            // A process may have been reparented during this snapshot.
            if rows[i].pid == root {
                return Err("inconsistent process tree".into());
            }
            let arm = if first + 1 == end {
                b'-'
            } else if i == first {
                b'+'
            } else if i + 1 == end {
                b'`'
            } else {
                b'|'
            };
            stack.push((i, prefix.len(), arm));
        }
    }
    write_fd(1, b"\n")
}

/// Pin the selected proc directories once. Read link text without following
/// descriptors into a process's files, devices or pipes.
pub fn descriptors(args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[
            (b'p', b""),
            (b'd', b""),
            (b'F', b""),
            (b'a', b""),
            (b'n', b""),
            (b'P', b""),
        ],
        false,
        b"pdF",
    )?;
    if p.info(b"lsof -p PIDS [-a -d FDS] [-F pfn] [-nP] (numeric descriptors)\n")? {
        return Ok(());
    }
    let mut pids = Vec::new();
    let mut fds = Vec::new();
    let mut fields = None;
    for (k, v) in p.values {
        match k {
            b'p' => pids.extend(ids(v)?),
            b'd' => fds.extend(ids(v)?),
            _ if !v.is_empty() && v.iter().all(|c| b"pfn0".contains(c)) => fields = Some(v),
            _ => return Err("expected fields p, f, n or 0".into()),
        }
    }
    if pids.is_empty()
        || pids.contains(&0)
        || !p.operands.is_empty()
        || !fds.is_empty() && !p.flags.contains(&b'a')
    {
        return Err("expected -p PIDS and optional -a -d FDS".into());
    }
    pids.sort_unstable();
    pids.dedup();
    fds.sort_unstable();
    let has = |key| fields.is_some_and(|v| v.contains(&key) || v == b"0");
    let sep = if has(b'0') { 0 } else { b'\n' };
    let mut previous = 0;
    for (pid, fd, target) in stream::descriptor_names(&pids, &fds)? {
        let first = pid != previous;
        let mut line = Vec::new();
        if fields.is_some() {
            if first {
                line.extend(format!("p{pid}").as_bytes());
                line.push(sep);
                if sep == 0 {
                    line.push(b'\n')
                }
            }
            if has(b'f') || has(b'n') {
                if has(b'f') {
                    line.extend(format!("f{fd}").as_bytes());
                    line.push(sep);
                }
                if has(b'n') {
                    line.push(b'n');
                    line.extend(if sep == 0 { target } else { clean(&target) });
                    line.push(sep);
                }
                if sep == 0 {
                    line.push(b'\n')
                }
            }
        } else {
            if previous == 0 {
                line.extend(b"PID FD NAME\n")
            }
            line.extend(format!("{pid} {fd} ").as_bytes());
            line.extend(clean(&target));
            line.push(b'\n');
        }
        write_fd(1, &line)?;
        previous = pid;
    }
    if previous == 0 {
        stream::exit(1)
    }
    Ok(())
}

// Keep command-line field boundaries until selection. Spaces in argv[0] are
// part of the program name, and arguments cannot stand in for the program.
pub(super) fn pidof(args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[
            (b's', b"single-shot"),
            (b'x', b"scripts"),
            (b'q', b"quiet"),
            (b'w', b"workers"),
            (b't', b"threads"),
            (b'o', b"omit-pid"),
            (b'S', b"separator"),
            (b'd', b""),
        ],
        false,
        b"oSd",
    )?;
    if p.info(b"pidof [-sqtwx] [-o PID,...|%PPID] [-S SEP] PROGRAM...\n")? {
        return Ok(());
    }
    if p.operands.is_empty() || p.operands.iter().any(|s| s.is_empty()) {
        return Err("expected program name".into());
    }
    let has = |k| p.flags.contains(&k);
    let sys = Sys::confine(Access::Env)?;
    let me = sys.getpid() as u32;
    let tree = KernelTree::open(b"/proc")?;
    let mut separator = b" ".as_slice();
    let mut omit = alloc::vec![me];
    for (key, v) in p.values {
        if key == b'o' {
            for arg in v.split(|&c| c == b',' || c == b' ') {
                omit.push(if arg == b"%PPID" {
                    task(&tree, me, false, false).ok_or("missing parent")?.ppid
                } else {
                    super::system::positive(arg)?
                })
            }
        } else {
            separator = if v.is_empty() { b"\0" } else { v }
        }
    }
    let named = |s: &[u8]| {
        let leaf = s.rsplit(|&c| c == b'/').next().unwrap_or_default();
        p.operands.iter().any(|&n| s == n || leaf == n)
    };
    let mut matched = Vec::new();
    for pid in tree.ids("")?.into_iter().rev() {
        if pid == me || (!has(b't') && omit.contains(&pid)) {
            continue;
        }
        let Some(t) = snapshot(&tree, pid, true, false) else {
            continue;
        };
        if matches!(t.state, b'Z' | b'X') {
            continue;
        }
        let mut argv = t.args.split(|&c| c == 0);
        let arg0 = argv.next().unwrap_or_default();
        let program = arg0.strip_prefix(b"-").unwrap_or(arg0);
        let script = has(b'x')
            && matches!(
                program.rsplit(|&b| b == b'/').next(),
                Some(b"sh" | b"bash" | b"dash" | b"ash" | b"ksh" | b"zsh")
            )
            && argv
                .next()
                .is_some_and(|arg| !arg.starts_with(b"-") && named(arg));
        if !(if program.is_empty() {
            has(b'w') && named(&t.comm)
        } else {
            named(program) || script
        }) {
            continue;
        }
        if has(b't') {
            let Ok(children) = tree.0.children(0, format!("{pid}/task").as_bytes()) else {
                continue;
            };
            let mut threads = children
                .iter()
                .filter_map(|(name, is_dir)| {
                    if *is_dir {
                        super::system::positive(name).ok()
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>();
            if !task(&tree, pid, false, false).is_some_and(|now| now.start == t.start) {
                continue;
            }
            threads.sort_unstable();
            matched.extend(threads.into_iter().rev().filter(|tid| !omit.contains(tid)));
        } else {
            matched.push(pid);
        }
        if !matched.is_empty() && (has(b's') || has(b'q')) {
            matched.truncate(1);
            break;
        }
    }
    if matched.is_empty() {
        stream::exit(1)
    }
    if !has(b'q') {
        for (i, pid) in matched.iter().enumerate() {
            if i != 0 {
                write_fd(1, separator)?
            }
            write_fd(1, pid.to_string().as_bytes())?
        }
        write_fd(1, b"\n")?
    }
    Ok(())
}
