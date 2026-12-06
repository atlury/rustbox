// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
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
    Mode,
    Mandatory,
    Start,
    End,
    Path,
    Blocker,
    Holders,
    Inode,
    MajMin,
}

const ALL_COLS: [(&str, ColId, bool, &str); 13] = [
    ("COMMAND", ColId::Src, false, "command of the process holding the lock"),
    ("PID", ColId::Pid, true, "PID of the process holding the lock"),
    ("TYPE", ColId::Type, false, "kind of lock"),
    ("SIZE", ColId::Size, true, "size of the lock"),
    ("MODE", ColId::Mode, false, "lock access mode"),
    ("M", ColId::Mandatory, false, "mandatory state of the lock: 0 (no), 1 (yes)"),
    ("START", ColId::Start, true, "relative byte offset of the lock"),
    ("END", ColId::End, true, "ending offset of the lock"),
    ("PATH", ColId::Path, false, "path of the locked file"),
    ("BLOCKER", ColId::Blocker, true, "PID of the process blocking the lock"),
    ("HOLDERS", ColId::Holders, false, "holders of the lock"),
    ("INODE", ColId::Inode, true, "inode of the locked file"),
    ("MAJ:MIN", ColId::MajMin, false, "major:minor device number"),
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

fn read_cmd_name(sys: &dyn Sys, pid: i32) -> String {
    if pid <= 0 {
        return String::from("(undefined)");
    }
    let p = format!("/proc/{pid}/comm");
    if let Ok(raw) = sys.read_file(p.as_bytes()) {
        if let Ok(s) = core::str::from_utf8(&raw) {
            return s.trim_end_matches('\n').into();
        }
    }
    String::from("(unknown)")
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

fn parse_proc_locks(sys: &dyn Sys, target_pid: Option<i32>) -> Vec<LockEntry> {
    let mut locks = Vec::new();
    let Ok(raw) = sys.read_file(b"/proc/locks") else {
        return locks;
    };
    let Ok(txt) = core::str::from_utf8(&raw) else {
        return locks;
    };
    for line in txt.lines() {
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        if toks.len() < 8 {
            continue;
        }
        let id = toks[0].trim_end_matches(':').parse::<i32>().unwrap_or(0);
        let mut idx = 1usize;
        let mut blocked = false;
        if toks[idx] == "->" {
            blocked = true;
            idx += 1;
        }
        if idx + 6 >= toks.len() {
            continue;
        }
        let kind = String::from(toks[idx]);
        let mandatory = toks[idx + 1].starts_with('M');
        let mode = String::from(toks[idx + 2]);
        let pid = toks[idx + 3].parse::<i32>().unwrap_or(-1);
        let dev_ino = toks[idx + 4];
        let start_s = toks[idx + 5];
        let end_s = toks[idx + 6];
        let mut di = dev_ino.split(':');
        let maj = di.next().and_then(|s| u32::from_str_radix(s, 16).ok()).unwrap_or(0);
        let min = di.next().and_then(|s| u32::from_str_radix(s, 16).ok()).unwrap_or(0);
        let inode = di.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        let start = start_s.parse::<u64>().unwrap_or(0);
        let end = if end_s == "EOF" { 0 } else { end_s.parse::<u64>().unwrap_or(0) };
        let cmdname = read_cmd_name(sys, pid);
        locks.push(LockEntry {
            id,
            blocked,
            kind,
            mandatory,
            mode,
            pid,
            cmdname,
            maj,
            min,
            inode,
            start,
            end,
            size: 0,
            path: String::new(),
            holders: Vec::new(),
        });
    }

    if locks.iter().any(|l| l.pid <= 0) {
        let mut pids: Vec<i32> = Vec::new();
        if let Some(tp) = target_pid {
            if tp > 0 {
                pids.push(tp);
            }
        } else if let Ok(ents) = sys.read_dir(b"/proc") {
            for (name, _) in ents {
                if let Ok(s) = core::str::from_utf8(&name) {
                    if s.bytes().all(|b| b.is_ascii_digit()) {
                        if let Ok(p) = s.parse::<i32>() {
                            pids.push(p);
                        }
                    }
                }
            }
        }
        for pid in pids {
            if !locks.iter().any(|l| l.pid <= 0) {
                break;
            }
            let fdinfo_dir = format!("/proc/{pid}/fdinfo");
            let Ok(fds) = sys.read_dir(fdinfo_dir.as_bytes()) else {
                continue;
            };
            for (fd_ent, _) in fds {
                let Ok(fd_str) = core::str::from_utf8(&fd_ent) else { continue };
                if !fd_str.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                let fi_path = format!("/proc/{pid}/fdinfo/{fd_str}");
                let Ok(fi_raw) = sys.read_file(fi_path.as_bytes()) else { continue };
                let Ok(fi_txt) = core::str::from_utf8(&fi_raw) else { continue };
                for line in fi_txt.lines() {
                    let Some(rest) = line.strip_prefix("lock:\t") else { continue };
                    let toks: Vec<&str> = rest.split_ascii_whitespace().collect();
                    if toks.len() < 8 {
                        continue;
                    }
                    let mut idx = 1usize;
                    if toks.get(idx) == Some(&"->") {
                        idx += 1;
                    }
                    if idx + 6 >= toks.len() {
                        continue;
                    }
                    let kind = toks[idx];
                    let mode = toks[idx + 2];
                    let mut di = toks[idx + 4].split(':');
                    let maj = di.next().and_then(|s| u32::from_str_radix(s, 16).ok()).unwrap_or(0);
                    let min = di.next().and_then(|s| u32::from_str_radix(s, 16).ok()).unwrap_or(0);
                    let inode = di.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                    let start = toks[idx + 5].parse::<u64>().unwrap_or(0);
                    let end = if toks[idx + 6] == "EOF" {
                        0
                    } else {
                        toks[idx + 6].parse::<u64>().unwrap_or(0)
                    };
                    for l in &mut locks {
                        if l.pid <= 0
                            && l.inode == inode
                            && l.maj == maj
                            && l.min == min
                            && l.start == start
                            && l.end == end
                            && l.kind == kind
                            && l.mode == mode
                        {
                            l.pid = pid;
                            l.cmdname = read_cmd_name(sys, pid);
                            let link_p = format!("/proc/{pid}/fd/{fd_str}");
                            if let Ok(target) = sys.readlink(link_p.as_bytes()) {
                                l.path = core::str::from_utf8(&target).unwrap_or("").into();
                                if let Ok(st) = sys.stat(&target, true) {
                                    l.size = st.size.max(0) as u64;
                                }
                            }
                            l.holders.push(format!("{pid},{},{fd_str}", l.cmdname));
                        }
                    }
                }
            }
        }
    }

    for l in &mut locks {
        if l.pid <= 0 || l.inode == 0 || !l.path.is_empty() {
            continue;
        }
        let fd_dir = format!("/proc/{}/fd", l.pid);
        if let Ok(entries) = sys.read_dir(fd_dir.as_bytes()) {
            for (ent, _) in entries {
                if let Ok(fd_str) = core::str::from_utf8(&ent) {
                    let link_p = format!("/proc/{}/fd/{fd_str}", l.pid);
                    if let Ok(target) = sys.readlink(link_p.as_bytes()) {
                        if let Ok(st) = sys.stat(&target, true) {
                            if st.ino == l.inode {
                                l.path = core::str::from_utf8(&target).unwrap_or("").into();
                                l.size = st.size.max(0) as u64;
                                l.holders.push(format!("{},{},{}", l.pid, l.cmdname, fd_str));
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    locks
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
    if let Some(ref oa) = outarg {
        cols.clear();
        for part in oa.split(|&b| b == b',') {
            if let Some(c) = ALL_COLS.iter().find(|c| c.0.as_bytes().eq_ignore_ascii_case(part)) {
                cols.push(c.1);
            } else {
                let s = core::str::from_utf8(part).unwrap_or("");
                emit_stderr(sys, &format_ul_warnx(program_name, format!("unknown column: {s}").as_bytes()));
                return 1;
            }
        }
    }

    let all_locks = parse_proc_locks(sys, target_pid);
    let filtered: Vec<&LockEntry> = all_locks
        .iter()
        .filter(|l| {
            if let Some(tp) = target_pid {
                if l.pid != tp {
                    return false;
                }
            }
            if no_inacc && l.path.is_empty() {
                return false;
            }
            true
        })
        .collect();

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
                    ColId::Path => Some(l.path.clone()),
                    ColId::Blocker => {
                        if l.blocked && l.id > 0 {
                            all_locks
                                .iter()
                                .find(|o| o.id == l.id && !o.blocked)
                                .map(|o| format!("{}", o.pid))
                        } else {
                            None
                        }
                    }
                    ColId::Holders => {
                        if l.holders.is_empty() { None } else { Some(l.holders.join("\n")) }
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
            if r_idx == 0 { out.push_str("      {\n"); }
            for (c_idx, &col) in cols.iter().enumerate() {
                let meta = ALL_COLS.iter().find(|c| c.1 == col).unwrap();
                let key = meta.0.to_ascii_lowercase();
                let is_num = matches!(col, ColId::Pid | ColId::Start | ColId::End | ColId::Blocker | ColId::Inode)
                    || (col == ColId::Size && bytes);
                let val_str = match &row[c_idx] {
                    Some(v) if col == ColId::Mandatory => {
                        if v == "1" { String::from("true") } else { String::from("false") }
                    }
                    Some(v) if is_num => v.clone(),
                    Some(v) => json_escape(v),
                    None => String::from("null"),
                };
                out.push_str(&format!("         \"{key}\": {val_str}"));
                if c_idx + 1 < cols.len() { out.push(','); }
                out.push('\n');
            }
            if r_idx + 1 < rows.len() { out.push_str("      },{\n"); } else { out.push_str("      }\n"); }
        }
        out.push_str("   ]\n}\n");
        return if write_stdout_checked(sys, program_name, out.as_bytes(), 1).is_err() { 1 } else { 0 };
    }

    if raw {
        let mut out = String::new();
        if !noheadings {
            for (i, &col) in cols.iter().enumerate() {
                let meta = ALL_COLS.iter().find(|c| c.1 == col).unwrap();
                if i > 0 { out.push(' '); }
                out.push_str(meta.0);
            }
            out.push('\n');
        }
        for row in &rows {
            for (i, val) in row.iter().enumerate() {
                if i > 0 { out.push(' '); }
                if let Some(v) = val { out.push_str(v); }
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
                if v.len() > widths[i] { widths[i] = v.len(); }
            }
        }
    }
    let mut out = String::new();
    if !noheadings {
        let mut line = String::new();
        for (i, &col) in cols.iter().enumerate() {
            let meta = ALL_COLS.iter().find(|c| c.1 == col).unwrap();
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
        for (i, val) in row.iter().enumerate() {
            let meta = ALL_COLS.iter().find(|c| c.1 == cols[i]).unwrap();
            if i > 0 { line.push(' '); }
            let s = val.as_deref().unwrap_or("");
            if meta.2 {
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
