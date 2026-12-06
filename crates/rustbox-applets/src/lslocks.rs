// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::scols_filter::{Filter, ScolsCell, ScolsDataType};
use rustbox_core::util_linux::{
    format_ul_version, format_ul_warn, format_ul_warnx, parse_ul_pid_str, ul_size_to_human,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

#[derive(Clone, Copy, PartialEq, Eq)]
enum ColId {
    Src,
    Pid,
    Type,
    Size,
    Inode,
    MajMin,
    Mode,
    Mandatory,
    Start,
    End,
    Path,
    Blocker,
    Holders,
}

const ALL_COLS: [(&str, ColId, bool, &str); 13] = [
    ("COMMAND", ColId::Src, false, "command of the process holding the lock"),
    ("PID", ColId::Pid, true, "PID of the process holding the lock"),
    ("TYPE", ColId::Type, true, "kind of lock"),
    ("SIZE", ColId::Size, true, "size of the lock, use <number> if --bytes is given"),
    ("INODE", ColId::Inode, true, "inode number"),
    ("MAJ:MIN", ColId::MajMin, false, "major:minor device number"),
    ("MODE", ColId::Mode, false, "lock access mode"),
    ("M", ColId::Mandatory, false, "mandatory state of the lock: 0 (none), 1 (set)"),
    ("START", ColId::Start, true, "relative byte offset of the lock"),
    ("END", ColId::End, true, "ending offset of the lock"),
    ("PATH", ColId::Path, false, "path of the locked file"),
    ("BLOCKER", ColId::Blocker, true, "PID of the process blocking the lock"),
    ("HOLDERS", ColId::Holders, false, "holders of the lock"),
];

struct LockEntry {
    id: i32,
    blocked: bool,
    kind: String,
    mandatory: bool,
    mode: String,
    pid: i32,
    cmdname: String,
    maj: u32,
    min: u32,
    inode: u64,
    start: u64,
    end: u64,
    size: u64,
    path: String,
    holders: Vec<String>,
}

#[derive(Clone)]
struct HolderLock {
    pid: i32,
    cmdname: String,
    fd: u32,
    blocked: bool,
    kind: String,
    mandatory: bool,
    mode: String,
    maj: u32,
    min: u32,
    inode: u64,
    start: u64,
    end: u64,
}

fn usage(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(rustbox_core::diag::short_program_name(program_name))
        .unwrap_or("lslocks");
    format!(
        concat!(
            "\nUsage:\n {prog} [options]\n\n",
            "List local system locks.\n\n",
            "Options:\n",
            " -b, --bytes            print SIZE in bytes rather than in human readable format\n",
            " -J, --json             use JSON output format\n",
            " -i, --noinaccessible   ignore locks without read permissions\n",
            " -n, --noheadings       don't print headings\n",
            " -o, --output <list>    output columns (see --list-columns)\n",
            "     --output-all       output all columns\n",
            " -p, --pid <pid>        display only locks held by this process\n",
            " -Q, --filter <expr>    apply display filter\n",
            " -r, --raw              use the raw output format\n",
            " -u, --notruncate       don't truncate text in columns\n\n",
            " -H, --list-columns     list the available columns\n",
            " -h, --help             display this help\n",
            " -V, --version          display version\n\n",
            "For more details see lslocks(8).\n"
        ),
        prog = prog
    )
    .into_bytes()
}

fn read_cmd_name(sys: &dyn Sys, pid: i32) -> (String, bool) {
    if pid <= 0 {
        return (String::from("(undefined)"), false);
    }
    let p = format!("/proc/{pid}/comm");
    if let Ok(raw) = sys.read_file(p.as_bytes()) {
        if let Ok(s) = core::str::from_utf8(&raw) {
            return (s.trim_end_matches('\n').into(), true);
        }
    }
    (String::from("(unknown)"), false)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn encode_raw_safe(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b < 0x20 || b == 0x7f || b == b'\\' {
            out.push_str(&format!("\\x{b:02x}"));
        } else {
            out.push(b as char);
        }
    }
    out
}

fn parse_lock_tokens(toks: &[&str]) -> Option<(i32, bool, String, bool, String, i32, u32, u32, u64, u64, u64)> {
    if toks.len() < 8 {
        return None;
    }
    let id = toks[0].trim_end_matches(':').parse::<i32>().unwrap_or(0);
    let mut idx = 1usize;
    let mut blocked = false;
    if toks[idx] == "->" {
        blocked = true;
        idx += 1;
    }
    if idx + 6 >= toks.len() {
        return None;
    }
    let kind = String::from(toks[idx]);
    let mandatory = toks[idx + 1].starts_with('M');
    let mode = String::from(toks[idx + 2]);
    let pid = toks[idx + 3].parse::<i32>().unwrap_or(-1);
    let mut di = toks[idx + 4].split(':');
    let maj = di.next().and_then(|s| u32::from_str_radix(s, 16).ok()).unwrap_or(0);
    let min = di.next().and_then(|s| u32::from_str_radix(s, 16).ok()).unwrap_or(0);
    let inode = di.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let start = if toks[idx + 5] == "EOF" {
        0
    } else {
        toks[idx + 5].parse::<u64>().unwrap_or(0)
    };
    let end = if toks[idx + 6] == "EOF" {
        0
    } else {
        toks[idx + 6].parse::<u64>().unwrap_or(0)
    };
    Some((id, blocked, kind, mandatory, mode, pid, maj, min, inode, start, end))
}

fn read_mountinfo(sys: &dyn Sys) -> Vec<(u32, u32, String)> {
    let mut res = Vec::new();
    let Ok(raw) = sys.read_file(b"/proc/self/mountinfo") else {
        return res;
    };
    let Ok(txt) = core::str::from_utf8(&raw) else {
        return res;
    };
    for line in txt.lines() {
        let mut it = line.split(' ');
        let _id = it.next();
        let _parent = it.next();
        let Some(dev) = it.next() else { continue };
        let _root = it.next();
        let Some(target) = it.next() else { continue };
        let mut dv = dev.split(':');
        if let (Some(maj_s), Some(min_s)) = (dv.next(), dv.next()) {
            if let (Ok(maj), Ok(min)) = (maj_s.parse::<u32>(), min_s.parse::<u32>()) {
                res.push((maj, min, String::from(target)));
            }
        }
    }
    res
}

fn collect_pid_holders(sys: &dyn Sys) -> Vec<HolderLock> {
    let mut holders = Vec::new();
    let Ok(ents) = sys.read_dir(b"/proc") else {
        return holders;
    };
    let mut pids: Vec<i32> = ents
        .into_iter()
        .filter_map(|(name, _)| {
            let s = core::str::from_utf8(&name).ok()?;
            if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
                s.parse::<i32>().ok()
            } else {
                None
            }
        })
        .collect();
    pids.sort_unstable();

    for pid in pids {
        let (cmdname, ok_comm) = read_cmd_name(sys, pid);
        if !ok_comm {
            continue;
        }
        let fdinfo_dir = format!("/proc/{pid}/fdinfo");
        let Ok(fds_raw) = sys.read_dir(fdinfo_dir.as_bytes()) else {
            continue;
        };
        let mut fds: Vec<u32> = fds_raw
            .into_iter()
            .filter_map(|(name, _)| {
                let s = core::str::from_utf8(&name).ok()?;
                if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
                    s.parse::<u32>().ok()
                } else {
                    None
                }
            })
            .collect();
        fds.sort_unstable();

        for fd in fds {
            let fi_path = format!("/proc/{pid}/fdinfo/{fd}");
            let Ok(fi_raw) = sys.read_file(fi_path.as_bytes()) else {
                continue;
            };
            let Ok(fi_txt) = core::str::from_utf8(&fi_raw) else {
                continue;
            };
            for line in fi_txt.lines() {
                let Some(rest) = line.strip_prefix("lock:\t") else {
                    continue;
                };
                let toks: Vec<&str> = rest.split_ascii_whitespace().collect();
                let Some((_, blocked, kind, mandatory, mode, _, maj, min, inode, start, end)) =
                    parse_lock_tokens(&toks)
                else {
                    continue;
                };
                holders.push(HolderLock {
                    pid,
                    cmdname: cmdname.clone(),
                    fd,
                    blocked,
                    kind,
                    mandatory,
                    mode,
                    maj,
                    min,
                    inode,
                    start,
                    end,
                });
            }
        }
    }
    holders
}

fn is_holder(l: &LockEntry, m: &HolderLock) -> bool {
    l.start == m.start
        && l.end == m.end
        && l.inode == m.inode
        && l.maj == m.maj
        && l.min == m.min
        && l.mandatory == m.mandatory
        && l.blocked == m.blocked
        && l.kind == m.kind
        && l.mode == m.mode
}

fn lookup_path_and_size(sys: &dyn Sys, pid: i32, inode: u64) -> Option<(String, u64)> {
    if pid <= 0 || inode == 0 {
        return None;
    }
    let fd_dir = format!("/proc/{pid}/fd");
    let entries = sys.read_dir(fd_dir.as_bytes()).ok()?;
    let mut fds: Vec<u32> = entries
        .into_iter()
        .filter_map(|(name, _)| {
            let s = core::str::from_utf8(&name).ok()?;
            let n = s.parse::<u32>().ok()?;
            if n > 0 { Some(n) } else { None }
        })
        .collect();
    fds.sort_unstable();

    for fd in fds {
        let link_p = format!("/proc/{pid}/fd/{fd}");
        if let Ok(st) = sys.stat(link_p.as_bytes(), true) {
            if st.ino == inode {
                if let Ok(target) = sys.readlink(link_p.as_bytes()) {
                    let path = core::str::from_utf8(&target).unwrap_or("").to_string();
                    return Some((path, st.size.max(0) as u64));
                }
            }
        }
    }
    None
}

fn parse_proc_locks(sys: &dyn Sys) -> Vec<LockEntry> {
    let holder_list = collect_pid_holders(sys);
    let mountinfo = read_mountinfo(sys);
    let mut locks = Vec::new();
    let Ok(raw) = sys.read_file(b"/proc/locks") else {
        return locks;
    };
    let Ok(txt) = core::str::from_utf8(&raw) else {
        return locks;
    };
    for line in txt.lines() {
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        let Some((id, blocked, kind, mandatory, mode, pid, maj, min, inode, start, end)) =
            parse_lock_tokens(&toks)
        else {
            continue;
        };
        let mut cmdname = if pid > 0 {
            read_cmd_name(sys, pid).0
        } else {
            String::new()
        };
        let mut entry = LockEntry {
            id,
            blocked,
            kind,
            mandatory,
            mode,
            pid,
            cmdname: String::new(),
            maj,
            min,
            inode,
            start,
            end,
            size: 0,
            path: String::new(),
            holders: Vec::new(),
        };

        let mut patched_pid = pid;
        for h in &holder_list {
            if is_holder(&entry, h) {
                if !entry.blocked && cmdname.is_empty() && h.pid > 0 {
                    patched_pid = h.pid;
                    cmdname = h.cmdname.clone();
                }
                entry.holders.push(format!("{},{},{}", h.pid, h.cmdname, h.fd));
            }
        }
        entry.pid = patched_pid;
        entry.cmdname = if cmdname.is_empty() {
            read_cmd_name(sys, patched_pid).0
        } else {
            cmdname
        };

        if let Some((path, size)) = lookup_path_and_size(sys, entry.pid, entry.inode) {
            entry.path = path;
            entry.size = size;
        } else if let Some((_, _, target)) =
            mountinfo.iter().rev().find(|(mj, mn, _)| *mj == entry.maj && *mn == entry.min)
        {
            entry.path = format!("{target}...");
            entry.size = 0;
        }

        locks.push(entry);
    }

    // lslocks.c uses list_add() head-insertion on /proc/locks, reversing kernel order.
    locks.reverse();
    locks
}

fn find_col_id(name: &str) -> Option<ColId> {
    ALL_COLS
        .iter()
        .find(|c| c.0.eq_ignore_ascii_case(name))
        .map(|c| c.1)
}

fn blocker_for<'a>(l: &LockEntry, all_locks: &'a [LockEntry]) -> Option<i32> {
    if l.blocked && l.id > 0 {
        all_locks
            .iter()
            .find(|o| o.id == l.id && !o.blocked)
            .map(|o| o.pid)
    } else {
        None
    }
}

fn eval_filter_cell(col_name: &str, l: &LockEntry, all_locks: &[LockEntry], raw_mode: bool, json_mode: bool) -> ScolsCell {
    match find_col_id(col_name) {
        Some(ColId::Src) => ScolsCell::Str(l.cmdname.as_bytes().to_vec()),
        Some(ColId::Pid) => {
            if l.pid >= 0 {
                ScolsCell::U64(l.pid as u64)
            } else {
                ScolsCell::Empty(ScolsDataType::U64)
            }
        }
        Some(ColId::Type) => ScolsCell::Str(l.kind.as_bytes().to_vec()),
        Some(ColId::Size) => {
            if l.size > 0 {
                ScolsCell::U64(l.size)
            } else {
                ScolsCell::Empty(ScolsDataType::U64)
            }
        }
        Some(ColId::Inode) => ScolsCell::U64(l.inode),
        Some(ColId::MajMin) => {
            let s = if json_mode || raw_mode {
                format!("{}:{}", l.maj, l.min)
            } else {
                format!("{:>3}:{:<3}", l.maj, l.min)
            };
            ScolsCell::Str(s.into_bytes())
        }
        Some(ColId::Mode) => {
            let mut s = l.mode.clone();
            if l.blocked {
                s.push('*');
            }
            ScolsCell::Str(s.into_bytes())
        }
        Some(ColId::Mandatory) => ScolsCell::Bool(l.mandatory),
        Some(ColId::Start) => ScolsCell::U64(l.start),
        Some(ColId::End) => ScolsCell::U64(l.end),
        Some(ColId::Path) => {
            if l.path.is_empty() {
                ScolsCell::Empty(ScolsDataType::String)
            } else {
                ScolsCell::Str(l.path.as_bytes().to_vec())
            }
        }
        Some(ColId::Blocker) => {
            if let Some(b) = blocker_for(l, all_locks) {
                if b >= 0 {
                    ScolsCell::U64(b as u64)
                } else {
                    ScolsCell::Empty(ScolsDataType::U64)
                }
            } else {
                ScolsCell::Empty(ScolsDataType::U64)
            }
        }
        Some(ColId::Holders) => {
            if l.holders.is_empty() {
                ScolsCell::Empty(ScolsDataType::String)
            } else {
                ScolsCell::Str(l.holders.join("\n").into_bytes())
            }
        }
        None => ScolsCell::Empty(ScolsDataType::String),
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const OPT_OUTPUT_ALL: i32 = 256;
    const SPECS: [OptSpec<'static>; 13] = [
        OptSpec { long: "bytes", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
        OptSpec { long: "json", short: Some(b'J'), arg_kind: OptArgKind::None, val: b'J' as i32 },
        OptSpec { long: "pid", short: Some(b'p'), arg_kind: OptArgKind::Required, val: b'p' as i32 },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "output", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
        OptSpec { long: "output-all", short: None, arg_kind: OptArgKind::None, val: OPT_OUTPUT_ALL },
        OptSpec { long: "notruncate", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
        OptSpec { long: "noheadings", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
        OptSpec { long: "raw", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
        OptSpec { long: "noinaccessible", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
        OptSpec { long: "filter", short: Some(b'Q'), arg_kind: OptArgKind::Required, val: b'Q' as i32 },
        OptSpec { long: "list-columns", short: Some(b'H'), arg_kind: OptArgKind::None, val: b'H' as i32 },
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

    let mut bytes = false;
    let mut json = false;
    let mut raw = false;
    let mut noheadings = false;
    let mut no_inacc = false;
    let mut target_pid: Option<i32> = None;
    let mut outarg: Option<Vec<u8>> = None;
    let mut collist = false;
    let mut cols: Vec<ColId> = Vec::new();
    let mut filter: Option<Filter> = None;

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
                x if x == b'b' as i32 => bytes = true,
                x if x == b'J' as i32 => json = true,
                x if x == b'r' as i32 => raw = true,
                x if x == b'n' as i32 => noheadings = true,
                x if x == b'i' as i32 => no_inacc = true,
                x if x == b'o' as i32 => outarg = arg.as_deref().map(|v| v.to_vec()),
                OPT_OUTPUT_ALL => cols = ALL_COLS.iter().map(|c| c.1).collect(),
                x if x == b'H' as i32 => collist = true,
                x if x == b'p' as i32 => {
                    let a = arg.as_deref().unwrap_or(b"");
                    match parse_ul_pid_str(a, false, false) {
                        Ok((p, _)) => target_pid = Some(p),
                        Err(errno) => {
                            emit_stderr(sys, &format_ul_warn(program_name, b"invalid PID argument", errno));
                            return 1;
                        }
                    }
                }
                x if x == b'Q' as i32 => {
                    let q = arg.as_deref().unwrap_or(b"");
                    match Filter::parse(q) {
                        Ok(f) => filter = Some(f),
                        Err(err) => {
                            let qs = core::str::from_utf8(q).unwrap_or("");
                            emit_stderr(
                                sys,
                                &format_ul_warnx(
                                    program_name,
                                    format!("failed to parse \"{qs}\": {err}").as_bytes(),
                                ),
                            );
                            return 1;
                        }
                    }
                }
                _ => {}
            },
        }
    }

    if json && raw {
        emit_stderr(sys, &format_ul_warnx(program_name, b"options --json and --raw are mutually exclusive"));
        return 1;
    }

    if collist {
        let mut out = String::new();
        for (name, _, _, help) in ALL_COLS {
            out.push_str(&format!(" {name:<10}  {help}\n"));
        }
        return if write_stdout_checked(sys, program_name, out.as_bytes(), 1).is_err() { 1 } else { 0 };
    }

    if cols.is_empty() {
        cols = Vec::from([
            ColId::Src,
            ColId::Pid,
            ColId::Type,
            ColId::Size,
            ColId::Mode,
            ColId::Mandatory,
            ColId::Start,
            ColId::End,
            ColId::Path,
        ]);
    }
    if outarg.is_none() {
        outarg = sys.env_var(b"LSLOCKS_COLUMNS");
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
            if let Some(c) = ALL_COLS.iter().find(|c| c.0.as_bytes().eq_ignore_ascii_case(part)) {
                cols.push(c.1);
            } else {
                let s = core::str::from_utf8(part).unwrap_or("");
                emit_stderr(sys, &format_ul_warnx(program_name, format!("unknown column: {s}").as_bytes()));
                return 1;
            }
        }
    }

    if let Some(ref f) = filter {
        let mut nerrs = 0usize;
        for h in f.holders() {
            if find_col_id(h).is_none() {
                emit_stderr(
                    sys,
                    &format_ul_warnx(program_name, format!("unknown column: {h}").as_bytes()),
                );
                nerrs += 1;
            }
        }
        if nerrs > 0 {
            emit_stderr(sys, &format_ul_warnx(program_name, b"failed to initialize filter"));
            return 1;
        }
    }

    let all_locks = parse_proc_locks(sys);
    let mut filtered: Vec<&LockEntry> = Vec::new();
    for l in &all_locks {
        if let Some(tp) = target_pid {
            if l.pid != tp {
                continue;
            }
        }
        if no_inacc && l.path.is_empty() {
            continue;
        }
        if let Some(ref f) = filter {
            match f.eval(|col_name| eval_filter_cell(col_name, l, &all_locks, raw, json)) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(err) => {
                    emit_stderr(
                        sys,
                        &format_ul_warnx(program_name, format!("failed to apply filter: {err}").as_bytes()),
                    );
                    return 1;
                }
            }
        }
        filtered.push(l);
    }

    if filtered.is_empty() {
        return 0;
    }

    let rows: Vec<Vec<Option<String>>> = filtered
        .iter()
        .map(|l| {
            cols.iter()
                .map(|&col| match col {
                    ColId::Src => Some(l.cmdname.clone()),
                    ColId::Pid => Some(format!("{}", l.pid)),
                    ColId::Type => Some(l.kind.clone()),
                    ColId::Size => {
                        if l.size == 0 {
                            None
                        } else if bytes {
                            Some(format!("{}", l.size))
                        } else {
                            let h = ul_size_to_human(l.size, false, false, false);
                            Some(core::str::from_utf8(&h).unwrap_or("0").into())
                        }
                    }
                    ColId::Mode => Some(format!("{}{}", l.mode, if l.blocked { "*" } else { "" })),
                    ColId::Mandatory => Some(format!("{}", if l.mandatory { 1 } else { 0 })),
                    ColId::Start => Some(format!("{}", l.start)),
                    ColId::End => Some(format!("{}", l.end)),
                    ColId::Path => {
                        if l.path.is_empty() { None } else { Some(l.path.clone()) }
                    }
                    ColId::Blocker => blocker_for(l, &all_locks).map(|p| format!("{p}")),
                    ColId::Holders => {
                        if l.holders.is_empty() {
                            None
                        } else {
                            Some(l.holders.join("\n"))
                        }
                    }
                    ColId::Inode => Some(format!("{}", l.inode)),
                    ColId::MajMin => {
                        if json || raw {
                            Some(format!("{}:{}", l.maj, l.min))
                        } else {
                            Some(format!("{:>3}:{:<3}", l.maj, l.min))
                        }
                    }
                })
                .collect()
        })
        .collect();

    if json {
        let mut out = String::from("{\n   \"locks\": [\n");
        for (r_idx, row) in rows.iter().enumerate() {
            if r_idx == 0 {
                out.push_str("      {\n");
            }
            for (c_idx, &col) in cols.iter().enumerate() {
                let meta = ALL_COLS.iter().find(|c| c.1 == col).unwrap();
                let key = meta.0.to_ascii_lowercase();
                let is_num = matches!(
                    col,
                    ColId::Pid | ColId::Start | ColId::End | ColId::Blocker | ColId::Inode
                ) || (col == ColId::Size && bytes);
                let val_str = match &row[c_idx] {
                    Some(v) if col == ColId::Mandatory => {
                        if v == "1" { String::from("true") } else { String::from("false") }
                    }
                    Some(v) if col == ColId::Holders => {
                        let items: Vec<String> = v.split('\n').map(json_escape).collect();
                        format!("[{}]", items.join(", "))
                    }
                    Some(v) if is_num => v.clone(),
                    Some(v) => json_escape(v),
                    None if col == ColId::Holders => String::from("[]"),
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
            for (i, &col) in cols.iter().enumerate() {
                let meta = ALL_COLS.iter().find(|c| c.1 == col).unwrap();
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
                    out.push_str(&encode_raw_safe(v));
                }
            }
            out.push('\n');
        }
        return if write_stdout_checked(sys, program_name, out.as_bytes(), 1).is_err() { 1 } else { 0 };
    }

    let mut widths: Vec<usize> = cols
        .iter()
        .map(|col| ALL_COLS.iter().find(|c| c.1 == *col).unwrap().0.len())
        .collect();
    for row in &rows {
        for (i, val) in row.iter().enumerate() {
            if let Some(v) = val {
                let max_part = v.split('\n').map(|p| p.len()).max().unwrap_or(0);
                if max_part > widths[i] {
                    widths[i] = max_part;
                }
            }
        }
    }
    let mut out = String::new();
    if !noheadings {
        let mut line = String::new();
        for (i, &col) in cols.iter().enumerate() {
            let meta = ALL_COLS.iter().find(|c| c.1 == col).unwrap();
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
        let subrows = row
            .iter()
            .filter_map(|v| v.as_ref().map(|s| s.split('\n').count()))
            .max()
            .unwrap_or(1)
            .max(1);
        for sr in 0..subrows {
            let mut line = String::new();
            for (i, val) in row.iter().enumerate() {
                let meta = ALL_COLS.iter().find(|c| c.1 == cols[i]).unwrap();
                if i > 0 {
                    line.push(' ');
                }
                let s = val
                    .as_deref()
                    .and_then(|v| v.split('\n').nth(sr))
                    .unwrap_or("");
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
    }

    if write_stdout_checked(sys, program_name, out.as_bytes(), 1).is_err() { 1 } else { 0 }
}
