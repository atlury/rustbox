// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{format_ul_version, parse_ul_pid_or_err, scols_column_width};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 16] = [
    OptSpec { long: "json", short: Some(b'J'), arg_kind: OptArgKind::None, val: b'J' as i32 },
    OptSpec { long: "list", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "noheadings", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "output", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "output-all", short: None, arg_kind: OptArgKind::None, val: 256 },
    OptSpec { long: "persistent", short: Some(b'P'), arg_kind: OptArgKind::None, val: b'P' as i32 },
    OptSpec { long: "task", short: Some(b'p'), arg_kind: OptArgKind::Required, val: b'p' as i32 },
    OptSpec { long: "filter", short: Some(b'Q'), arg_kind: OptArgKind::Required, val: b'Q' as i32 },
    OptSpec { long: "raw", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "notruncate", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
    OptSpec { long: "nowrap", short: Some(b'W'), arg_kind: OptArgKind::None, val: b'W' as i32 },
    OptSpec { long: "type", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
    OptSpec { long: "tree", short: Some(b'T'), arg_kind: OptArgKind::Optional, val: b'T' as i32 },
    OptSpec { long: "list-columns", short: Some(b'H'), arg_kind: OptArgKind::None, val: b'H' as i32 },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
];

const NS_TYPES: [&str; 8] = ["user", "mnt", "uts", "ipc", "pid", "cgroup", "net", "time"];

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [options] [<namespace ID>]\n\nList system namespaces.\n\nOptions:\n -J, --json             use JSON output format\n -l, --list             use list format output\n -n, --noheadings       don't print headings\n -o, --output <list>    define which output columns to use\n     --output-all       output all columns\n -P, --persistent       namespaces without processes\n -p, --task <pid>       print process namespaces\n -Q, --filter <expr>    apply display filter\n -r, --raw              use the raw output format\n -u, --notruncate       don't truncate text in columns\n -W, --nowrap           don't use multi-line representation\n -t, --type <name>      namespace type (mnt, net, ipc, user, pid, uts, cgroup, time)\n -T, --tree[=<rel>]     use tree format (parent, owner, or process)\n\n -H, --list-columns     list the available columns\n -h, --help             display this help\n -V, --version          display version\n\nFor more details see lsns(8).\n"
    )
    .into_bytes()
}

struct NsRow {
    ino: u64,
    ns_type: String,
    path: String,
    nprocs: usize,
    pid: i32,
    ppid: i32,
    uid: u32,
    user: String,
    command: String,
}

fn read_passwd_users(sys: &dyn Sys) -> BTreeMap<u32, String> {
    let mut map = BTreeMap::new();
    let data = sys.read_file(b"/etc/passwd").unwrap_or_default();
    for line in data.split(|&b| b == b'\n') {
        let f: Vec<&[u8]> = line.split(|&b| b == b':').collect();
        if f.len() >= 3 {
            if let Some(uid) = core::str::from_utf8(f[2]).ok().and_then(|s| s.parse::<u32>().ok()) {
                map.entry(uid).or_insert_with(|| String::from_utf8_lossy(f[0]).into_owned());
            }
        }
    }
    map
}

fn read_proc_uid_ppid(sys: &dyn Sys, pid: i32) -> (u32, i32) {
    let path = format!("/proc/{pid}/status");
    let data = sys.read_file(path.as_bytes()).unwrap_or_default();
    let mut uid = 0u32;
    let mut ppid = 0i32;
    for line in data.split(|&b| b == b'\n') {
        let s = String::from_utf8_lossy(line);
        if let Some(rest) = s.strip_prefix("Uid:") {
            if let Some(v) = rest.split_whitespace().next().and_then(|x| x.parse::<u32>().ok()) {
                uid = v;
            }
        } else if let Some(rest) = s.strip_prefix("PPid:") {
            if let Some(v) = rest.split_whitespace().next().and_then(|x| x.parse::<i32>().ok()) {
                ppid = v;
            }
        }
    }
    (uid, ppid)
}

fn read_proc_command(sys: &dyn Sys, pid: i32) -> String {
    let cmd_path = format!("/proc/{pid}/cmdline");
    if let Ok(raw) = sys.read_file(cmd_path.as_bytes()) {
        if !raw.is_empty() {
            let mut s = String::new();
            for &b in &raw {
                s.push(if b == 0 { ' ' } else { b as char });
            }
            let t = String::from(s.trim_end());
            if !t.is_empty() {
                return t;
            }
        }
    }
    let comm_path = format!("/proc/{pid}/comm");
    sys.read_file(comm_path.as_bytes())
        .map(|d| String::from(String::from_utf8_lossy(&d).trim()))
        .unwrap_or_default()
}

fn is_json_number_col(col: &str) -> bool {
    matches!(col, "NS" | "NPROCS" | "PID" | "PPID" | "UID")
}

fn format_ns_cell(r: &NsRow, col: &str) -> String {
    match col {
        "NS" => format!("{}", r.ino),
        "TYPE" => r.ns_type.clone(),
        "PATH" => r.path.clone(),
        "NPROCS" => format!("{}", r.nprocs),
        "PID" => format!("{}", r.pid),
        "PPID" => format!("{}", r.ppid),
        "UID" => format!("{}", r.uid),
        "USER" => r.user.clone(),
        "COMMAND" => r.command.clone(),
        _ => String::new(),
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let parsed = match parse_getopt_long(
        prog,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            let _ = emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut json = false;
    let mut noheadings = false;
    let mut raw = false;
    let mut type_filter: Option<String> = None;
    let mut task_pid: Option<i32> = None;
    let mut cols: Vec<String> = alloc::vec![
        "NS".into(),
        "TYPE".into(),
        "NPROCS".into(),
        "PID".into(),
        "USER".into(),
        "COMMAND".into(),
    ];

    for ev in parsed.events {
        match ev {
            OptEvent::Help => {
                let h = format_help(prog);
                return emit_out(sys, prog, &h);
            }
            OptEvent::Version => {
                let v = format_ul_version(prog);
                return emit_out(sys, prog, &v);
            }
            OptEvent::Option { val, arg } => match val {
                74 => json = true,
                110 => noheadings = true,
                114 => raw = true,
                111 => {
                    cols = String::from_utf8_lossy(arg.unwrap_or(b""))
                        .split(',')
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_ascii_uppercase())
                        .collect();
                }
                256 => {
                    cols = alloc::vec![
                        "NS".into(),
                        "TYPE".into(),
                        "PATH".into(),
                        "NPROCS".into(),
                        "PID".into(),
                        "PPID".into(),
                        "UID".into(),
                        "USER".into(),
                        "COMMAND".into(),
                    ];
                }
                112 => match parse_ul_pid_or_err(prog, arg.unwrap_or(b""), b"invalid PID argument") {
                    Ok(p) => task_pid = Some(p),
                    Err(e) => {
                        let _ = emit_stderr(sys, &e);
                        return 1;
                    }
                },
                116 => {
                    let t = String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned();
                    if !NS_TYPES.contains(&t.as_str()) {
                        let msg = format!(
                            "{}: unknown namespace type: {t}\n",
                            String::from_utf8_lossy(prog)
                        );
                        let _ = emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                    type_filter = Some(t);
                }
                72 => {
                    let msg = b"NS TYPE PATH NPROCS PID PPID COMMAND UID USER\n";
                    return emit_out(sys, prog, msg);
                }
                104 => {
                    let h = format_help(prog);
                    return emit_out(sys, prog, &h);
                }
                86 => {
                    let v = format_ul_version(prog);
                    return emit_out(sys, prog, &v);
                }
                _ => {}
            },
        }
    }

    let ns_id_filter: Option<u64> = if let Some(arg) = parsed.operands.first() {
        let Ok(id) = core::str::from_utf8(arg).ok().and_then(|s| s.parse::<u64>().ok()).ok_or(()) else {
            let msg = format!(
                "{}: invalid namespace ID: '{}'\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(arg)
            );
            let _ = emit_stderr(sys, msg.as_bytes());
            return 1;
        };
        Some(id)
    } else {
        None
    };

    let users = read_passwd_users(sys);
    let mut pids: Vec<i32> = Vec::new();
    if let Ok(entries) = sys.read_dir(b"/proc") {
        for (name, _) in entries {
            if !name.is_empty() && name.iter().all(|b| b.is_ascii_digit()) {
                if let Ok(pid) = core::str::from_utf8(&name).unwrap_or("").parse::<i32>() {
                    if pid > 0 {
                        pids.push(pid);
                    }
                }
            }
        }
    }
    pids.sort_unstable();

    let mut ns_map: BTreeMap<(u64, &str), NsRow> = BTreeMap::new();
    let mut task_inos: Vec<u64> = Vec::new();
    let collect_task = task_pid.is_some();

    for pid in pids {
        for &ty in &NS_TYPES {
            if let Some(ref tf) = type_filter {
                if tf != ty {
                    continue;
                }
            }
            let ns_path = format!("/proc/{pid}/ns/{ty}");
            let Ok(st) = sys.stat(ns_path.as_bytes(), true) else {
                continue;
            };
            if let Some(nid) = ns_id_filter {
                if st.ino != nid {
                    continue;
                }
            }
            if collect_task && Some(pid) == task_pid {
                task_inos.push(st.ino);
            }
            let entry = ns_map.entry((st.ino, ty)).or_insert_with(|| {
                let (uid, ppid) = read_proc_uid_ppid(sys, pid);
                let user = users.get(&uid).cloned().unwrap_or_else(|| format!("{uid}"));
                let command = read_proc_command(sys, pid);
                NsRow {
                    ino: st.ino,
                    ns_type: ty.into(),
                    path: ns_path,
                    nprocs: 0,
                    pid,
                    ppid,
                    uid,
                    user,
                    command,
                }
            });
            entry.nprocs += 1;
        }
    }

    let mut rows: Vec<NsRow> = ns_map.into_values().collect();
    if collect_task {
        rows.retain(|r| task_inos.contains(&r.ino));
    }
    rows.sort_by_key(|r| r.ino);

    if json {
        let mut out = String::from("{\n   \"namespaces\": [\n");
        for (ri, r) in rows.iter().enumerate() {
            if ri == 0 {
                out.push_str("      {\n");
            } else {
                out.push_str(",{\n");
            }
            for (ci, col) in cols.iter().enumerate() {
                let val = format_ns_cell(r, col);
                let key = col.to_ascii_lowercase();
                let comma = if ci + 1 < cols.len() { "," } else { "" };
                if is_json_number_col(col) {
                    out.push_str(&format!("         \"{key}\": {val}{comma}\n"));
                } else {
                    out.push_str(&format!("         \"{key}\": \"{val}\"{comma}\n"));
                }
            }
            out.push_str("      }");
        }
        out.push_str("\n   ]\n}\n");
        return emit_out(sys, prog, out.as_bytes());
    }

    if rows.is_empty() && noheadings {
        return 0;
    }

    let table: Vec<Vec<String>> = rows
        .iter()
        .map(|r| cols.iter().map(|c| format_ns_cell(r, c)).collect())
        .collect();
    let mut out = String::new();
    if raw {
        if !noheadings {
            out.push_str(&cols.join(" "));
            out.push('\n');
        }
        for row in &table {
            out.push_str(&row.join(" "));
            out.push('\n');
        }
        return emit_out(sys, prog, out.as_bytes());
    }

    let widths: Vec<usize> = (0..cols.len())
        .map(|ci| {
            let wmax = table.iter().map(|r| r[ci].len()).max().unwrap_or(0);
            scols_column_width(wmax, cols[ci].len(), 0, noheadings)
        })
        .collect();
    if !noheadings {
        for (ci, h) in cols.iter().enumerate() {
            if ci > 0 {
                out.push(' ');
            }
            let right = is_json_number_col(h);
            if ci + 1 == cols.len() && !right {
                out.push_str(h);
            } else if right {
                out.push_str(&format!("{h:>w$}", w = widths[ci]));
            } else {
                out.push_str(&format!("{h:<w$}", w = widths[ci]));
            }
        }
        out.push('\n');
    }
    for row in &table {
        for (ci, cell) in row.iter().enumerate() {
            if ci > 0 {
                out.push(' ');
            }
            let right = is_json_number_col(&cols[ci]);
            if ci + 1 == cols.len() && !right {
                out.push_str(cell);
            } else if right {
                out.push_str(&format!("{cell:>w$}", w = widths[ci]));
            } else {
                out.push_str(&format!("{cell:<w$}", w = widths[ci]));
            }
        }
        out.push('\n');
    }
    emit_out(sys, prog, out.as_bytes())
}
