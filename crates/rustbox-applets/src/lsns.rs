// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{format_ul_version, parse_ul_pid_or_err};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct};

const SPECS: [OptSpec<'static>; 16] = [
    OptSpec::flag("json", b'J'),
    OptSpec::flag("list", b'l'),
    OptSpec::flag("noheadings", b'n'),
    OptSpec::req("output", b'o'),
    OptSpec::long_flag("output-all", 256),
    OptSpec::flag("persistent", b'P'),
    OptSpec::req("task", b'p'),
    OptSpec::req("filter", b'Q'),
    OptSpec::flag("raw", b'r'),
    OptSpec::flag("notruncate", b'u'),
    OptSpec::flag("nowrap", b'W'),
    OptSpec::req("type", b't'),
    OptSpec::opt("tree", b'T'),
    OptSpec::flag("list-columns", b'H'),
    OptSpec::short_flag(b'h'),
    OptSpec::short_flag(b'V'),
];

const NS_TYPES: [&str; 8] = ["user", "mnt", "uts", "ipc", "pid", "cgroup", "net", "time"];

use crate::common::emit_out;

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
    if let Ok(mut raw) = sys.read_file(cmd_path.as_bytes()) {
        if !raw.is_empty() {
            for b in &mut raw {
                if *b == 0 {
                    *b = b' ';
                }
            }
            let decoded = String::from_utf8_lossy(&raw);
            let t = String::from(decoded.trim_end_matches(' '));
            if !t.is_empty() {
                return t;
            }
        }
    }
    let comm_path = format!("/proc/{pid}/comm");
    sys.read_file(comm_path.as_bytes())
        .map(|d| String::from(String::from_utf8_lossy(&d).trim_end_matches(['\r', '\n'])))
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
                return emit_out(sys, prog, &format_help(prog));
            }
            OptEvent::Version => {
                return emit_out(sys, prog, &format_ul_version(prog));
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
                    return emit_out(sys, prog, &format_help(prog));
                }
                86 => {
                    return emit_out(sys, prog, &format_ul_version(prog));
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

    let headers: Vec<&str> = cols.iter().map(String::as_str).collect();
    let table: Vec<Vec<String>> = ns_map
        .into_values()
        .filter(|r| !collect_task || task_inos.contains(&r.ino))
        .map(|r| cols.iter().map(|c| format_ns_cell(&r, c)).collect())
        .collect();
    let numeric: Vec<bool> = cols.iter().map(|c| is_json_number_col(c)).collect();

    if json {
        let out = rustbox_core::util_linux::scols_render_json_table("namespaces", &headers, &numeric, &table);
        return emit_out(sys, prog, out.as_bytes());
    }

    if table.is_empty() && noheadings {
        return 0;
    }

    let out = rustbox_core::util_linux::scols_render_table(&headers, &numeric, &[], &table, noheadings, raw);
    emit_out(sys, prog, out.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::FileStat;
    use rustbox_sys::mock::MockSys;

    fn setup_lsns_mock(cmdline: Option<&[u8]>, comm: Option<&[u8]>) -> MockSys {
        let mut sys = MockSys::default();
        sys.dirs.push(b"/proc".to_vec());
        sys.dirs.push(b"/proc/100".to_vec());
        sys.files.insert(
            b"/etc/passwd".to_vec(),
            b"alice:x:1000:1000::/home/alice:/bin/sh\n".to_vec(),
        );
        sys.files.insert(
            b"/proc/100/status".to_vec(),
            b"Name:\tevil\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\n".to_vec(),
        );
        if let Some(c) = cmdline {
            sys.files.insert(b"/proc/100/cmdline".to_vec(), c.to_vec());
        }
        if let Some(c) = comm {
            sys.files.insert(b"/proc/100/comm".to_vec(), c.to_vec());
        }
        sys.stats.insert(
            b"/proc/100/ns/mnt".to_vec(),
            FileStat {
                ino: 4026531840,
                mode: 0o100644,
                ..Default::default()
            },
        );
        sys
    }

    #[test]
    fn task_filter_preserves_inode_and_type_order() {
        let mut sys = setup_lsns_mock(None, None);
        sys.dirs.push(b"/proc/200".to_vec());
        for (path, ino) in [
            (b"/proc/100/ns/mnt".as_slice(), 7),
            (b"/proc/100/ns/ipc", 7),
            (b"/proc/100/ns/net", 3),
            (b"/proc/200/ns/user", 5),
        ] {
            sys.stats.insert(path.to_vec(), FileStat { ino, ..Default::default() });
        }
        assert_eq!(run(b"lsns", &[b"-p", b"100", b"-nro", b"NS,TYPE"], &mut sys), 0);
        assert_eq!(sys.stdout, b"3 net\n7 ipc\n7 mnt\n");
    }

    #[test]
    fn f05_lsns_sanitizes_control_bytes_in_aligned_and_raw_and_preserves_json() {
        let malicious_cmd = b"app\x00\x1b[31mRED\nFAKE_ROW\r\x07\x7f\xc2\x9b31m\x00";

        // 1. Aligned mode
        let mut sys = setup_lsns_mock(Some(malicious_cmd), None);
        assert_eq!(run(b"lsns", &[b"-t", b"mnt"], &mut sys), 0);
        let aligned = String::from_utf8(sys.stdout.clone()).unwrap();
        assert_eq!(aligned.lines().count(), 2, "must not allow forged newline rows: {aligned:?}");
        assert!(
            !aligned.chars().any(|c| c != '\n' && ((c as u32) < 0x20 || c == '\x7f' || c.is_control())),
            "aligned output emitted raw control character: {aligned:?}"
        );
        assert!(aligned.contains("\\x1b[31mRED\\x0aFAKE_ROW\\x0d\\x07\\x7f\\xc2\\x9b31m"));

        // 2. --raw mode
        let mut sys = setup_lsns_mock(Some(malicious_cmd), None);
        assert_eq!(run(b"lsns", &[b"-t", b"mnt", b"--raw"], &mut sys), 0);
        let raw_out = String::from_utf8(sys.stdout.clone()).unwrap();
        assert_eq!(raw_out.lines().count(), 2, "raw output must not allow forged rows: {raw_out:?}");
        assert!(
            !raw_out.chars().any(|c| c != '\n' && ((c as u32) < 0x20 || c == '\x7f' || c.is_control())),
            "raw output emitted raw control character: {raw_out:?}"
        );
        assert!(raw_out.contains("app\\x20\\x1b[31mRED\\x0aFAKE_ROW\\x0d\\x07\\x7f\\xc2\\x9b31m"));

        // 3. --json mode stays valid JSON with proper JSON escaping
        let mut sys = setup_lsns_mock(Some(malicious_cmd), None);
        assert_eq!(run(b"lsns", &[b"-t", b"mnt", b"--json"], &mut sys), 0);
        let json_out = String::from_utf8(sys.stdout.clone()).unwrap();
        assert!(json_out.contains("\\u001b[31mRED\\nFAKE_ROW\\r\\u0007\\u007f\\u009b31m"));

        // 4. /proc/<pid>/comm fallback also sanitized
        let mut sys = setup_lsns_mock(None, Some(b"\x1b]0;pwn\x07\n"));
        assert_eq!(run(b"lsns", &[b"-t", b"mnt"], &mut sys), 0);
        let comm_out = String::from_utf8(sys.stdout.clone()).unwrap();
        assert_eq!(comm_out.lines().count(), 2);
        assert!(comm_out.contains("\\x1b]0;pwn\\x07"));
    }

    #[test]
    fn f05_lsns_ordinary_printable_command_alignment_preserved() {
        let mut sys = setup_lsns_mock(Some(b"/usr/bin/env\x00FOO=1\x00"), None);
        assert_eq!(run(b"lsns", &[b"-t", b"mnt"], &mut sys), 0);
        let out = String::from_utf8(sys.stdout.clone()).unwrap();
        assert_eq!(
            out,
            "        NS TYPE NPROCS PID USER  COMMAND\n4026531840 mnt       1 100 alice /usr/bin/env FOO=1\n"
        );
    }
}
