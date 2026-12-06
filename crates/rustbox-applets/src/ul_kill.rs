// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::util_linux::{format_ul_try_help, format_ul_warn, format_ul_warnx};
use rustbox_sys::Sys;

use crate::common::{emit_stderr, write_stdout_checked};

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

const SYS_SIGS: [(i32, &str); 36] = [
    (1, "HUP"),
    (2, "INT"),
    (3, "QUIT"),
    (4, "ILL"),
    (5, "TRAP"),
    (6, "ABRT"),
    (6, "IOT"),
    (7, "BUS"),
    (8, "FPE"),
    (9, "KILL"),
    (10, "USR1"),
    (11, "SEGV"),
    (12, "USR2"),
    (13, "PIPE"),
    (14, "ALRM"),
    (15, "TERM"),
    (16, "STKFLT"),
    (17, "CHLD"),
    (17, "CLD"),
    (18, "CONT"),
    (19, "STOP"),
    (20, "TSTP"),
    (21, "TTIN"),
    (22, "TTOU"),
    (23, "URG"),
    (24, "XCPU"),
    (25, "XFSZ"),
    (26, "VTALRM"),
    (27, "PROF"),
    (28, "WINCH"),
    (29, "IO"),
    (29, "POLL"),
    (30, "PWR"),
    (31, "SYS"),
    (34, "RTMIN"),
    (64, "RTMAX"),
];

fn signame_to_num(s: &[u8]) -> Option<i32> {
    if let Ok(t) = core::str::from_utf8(s) {
        if let Ok(n) = t.parse::<i32>() {
            return if (0..=64).contains(&n) { Some(n) } else { None };
        }
    }
    let body = s.strip_prefix(b"SIG").or_else(|| s.strip_prefix(b"sig")).unwrap_or(s);
    for &(num, name) in &SYS_SIGS {
        if body.eq_ignore_ascii_case(name.as_bytes()) {
            return Some(num);
        }
    }
    if body.len() > 6 && body[..6].eq_ignore_ascii_case(b"RTMIN+") {
        if let Ok(off) = core::str::from_utf8(&body[6..]).ok()?.parse::<i32>() {
            if (0..=30).contains(&off) {
                return Some(34 + off);
            }
        }
    }
    if body.len() > 6 && body[..6].eq_ignore_ascii_case(b"RTMAX-") {
        if let Ok(off) = core::str::from_utf8(&body[6..]).ok()?.parse::<i32>() {
            if (0..=30).contains(&off) {
                return Some(64 - off);
            }
        }
    }
    None
}

fn num_to_signame(n: i32) -> Option<&'static str> {
    for &(num, name) in &SYS_SIGS {
        if num == n {
            return Some(name);
        }
    }
    None
}

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [options] <pid>|<pid>:<pidfd_ino>|<name>...\n\nForcibly terminate a process.\n\nOptions:\n -a, --all              do not restrict the name-to-pid conversion to processes\n                          with the same uid as the present process\n -s, --signal <signal>  send this <signal> instead of SIGTERM\n -q, --queue <value>    use sigqueue(2), not kill(2), and pass <value> as data\n     --timeout <milliseconds> <follow-up signal>\n                        wait up to timeout and send follow-up signal\n -p, --pid              print pids without signaling them\n -l, --list[=<signal>|=0x<sigmask>]\n                        list signal names, convert a signal number to a name,\n                          or convert a signal mask to names\n -L, --table            list signal names and numbers\n -r, --require-handler  do not send signal if signal handler is not present\n -d, --show-process-state <pid>\n                        show signal related fields in /proc/<pid>/status\n     --verbose          print pids that will be signaled\n\n -h, --help             display this help\n -V, --version          display version\n\nFor more details see kill(1).\n"
    )
    .into_bytes()
}

fn format_version(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!("{p} from util-linux 2.42.4 (with: sigqueue, pidfd, pidfdino)\n").into_bytes()
}

fn print_signals_table(sys: &dyn Sys, fd: i32) -> Vec<u8> {
    let width = if sys.is_tty(fd) {
        sys.tiocgwinsz_fd(fd)
            .map(|(_, c)| (c as usize).saturating_sub(1))
            .unwrap_or(10)
    } else {
        10
    };
    let mut out = Vec::new();
    let mut lpos = 0usize;
    for &(num, name) in &SYS_SIGS {
        let cell = format!("{num:2} {name:<8}");
        if lpos > 0 && lpos + cell.len() > width {
            out.push(b'\n');
            lpos = 0;
        } else if lpos > 0 {
            out.push(b' ');
            lpos += 1;
        }
        out.extend_from_slice(cell.as_bytes());
        lpos += cell.len();
    }
    out.push(b'\n');
    out
}

fn print_signals_list(sys: &dyn Sys) -> Vec<u8> {
    let mut out = Vec::new();
    let tty = sys.is_tty(1);
    let width = if tty {
        sys.tiocgwinsz_fd(1)
            .map(|(_, c)| (c as usize).saturating_sub(1))
            .unwrap_or(79)
    } else {
        0
    };
    let mut lpos = 0usize;
    let mut push_tok = |tok: &str| {
        if !tty {
            out.extend_from_slice(tok.as_bytes());
            out.push(b'\n');
        } else {
            if lpos > 0 && lpos + tok.len() >= width {
                out.push(b'\n');
                lpos = 0;
            } else if lpos > 0 {
                out.push(b' ');
                lpos += 1;
            }
            out.extend_from_slice(tok.as_bytes());
            lpos += tok.len();
        }
    };
    for &(num, name) in &SYS_SIGS {
        if num == 34 || num == 64 {
            continue;
        }
        push_tok(name);
    }
    push_tok("RT<N>");
    push_tok("RTMIN+<N>");
    push_tok("RTMAX-<N>");
    if tty {
        out.push(b'\n');
    }
    out
}

fn print_signal_name(n: i32) -> String {
    if let Some(name) = num_to_signame(n) {
        if n != 34 && n != 64 {
            return format!("{name}\n");
        }
    }
    if (34..=64).contains(&n) {
        return format!("RT{}\n", n - 34);
    }
    format!("{n}\n")
}

fn lookup_pids_by_name(sys: &dyn Sys, target: &[u8], all_users: bool) -> Vec<i32> {
    let Ok(entries) = sys.read_dir(b"/proc") else {
        return Vec::new();
    };
    let my_uid = sys.getuid();
    let mut pids = Vec::new();
    for (name, _) in entries {
        let Ok(pid_str) = core::str::from_utf8(&name) else {
            continue;
        };
        if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = pid_str.parse::<i32>() else {
            continue;
        };
        let mut comm_path = b"/proc/".to_vec();
        comm_path.extend_from_slice(&name);
        comm_path.extend_from_slice(b"/comm");
        let Ok(comm) = sys.read_file(&comm_path) else {
            continue;
        };
        let comm_trim = comm.strip_suffix(b"\n").unwrap_or(&comm);
        if comm_trim != target {
            continue;
        }
        if !all_users {
            let mut proc_dir = b"/proc/".to_vec();
            proc_dir.extend_from_slice(&name);
            if let Ok(st) = sys.stat(&proc_dir, true) {
                if st.uid != my_uid {
                    continue;
                }
            }
        }
        pids.push(pid);
    }
    pids
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);

    let mut sig: i32 = 15; // SIGTERM
    let mut sig_set = false;
    let mut all_users = false;
    let mut print_pid_only = false;
    let mut show_state = false;
    let mut queue_val: Option<i32> = None;
    let mut targets: Vec<&[u8]> = Vec::new();
    let mut do_list = false;
    let mut list_arg: Option<&[u8]> = None;
    let mut do_table = false;

    let mut i = 0;
    let mut after_dd = false;
    while i < args.len() {
        let a = args[i];
        if after_dd || !a.starts_with(b"-") || a == b"-" {
            targets.push(a);
            i += 1;
            continue;
        }
        if a == b"--" {
            after_dd = true;
            i += 1;
            continue;
        }
        if a == b"-h" || a == b"--help" {
            return emit_out(sys, prog, &format_help(prog));
        }
        if a == b"-V" || a == b"--version" {
            return emit_out(sys, prog, &format_version(prog));
        }
        if a == b"-L" || a == b"--table" {
            do_table = true;
            i += 1;
            continue;
        }
        if a == b"-l" || a == b"--list" {
            do_list = true;
            i += 1;
            if i < args.len() && !args[i].starts_with(b"-") {
                list_arg = Some(args[i]);
                i += 1;
            }
            continue;
        }
        if let Some(v) = a.strip_prefix(b"--list=") {
            do_list = true;
            list_arg = Some(v);
            i += 1;
            continue;
        }
        if a == b"-a" || a == b"--all" {
            all_users = true;
            i += 1;
            continue;
        }
        if a == b"-p" || a == b"--pid" {
            print_pid_only = true;
            i += 1;
            continue;
        }
        if a == b"-d" || a == b"--show-process-state" {
            show_state = true;
            i += 1;
            continue;
        }
        if let Some(v) = a.strip_prefix(b"--show-process-state=") {
            show_state = true;
            targets.push(v);
            i += 1;
            continue;
        }
        if a == b"-s" || a == b"--signal" {
            if i + 1 >= args.len() {
                emit_stderr(sys, &format_ul_warnx(prog, b"option requires an argument -- 's'"));
                return 1;
            }
            i += 1;
            let Some(n) = signame_to_num(args[i]) else {
                let m = format!(
                    "unknown signal {}; valid signals:",
                    String::from_utf8_lossy(args[i])
                );
                let mut err = format_ul_warnx(prog, m.as_bytes());
                err.extend_from_slice(&print_signals_table(sys, 2));
                emit_stderr(sys, &err);
                return 1;
            };
            sig = n;
            sig_set = true;
            i += 1;
            continue;
        }
        if let Some(v) = a.strip_prefix(b"--signal=") {
            let Some(n) = signame_to_num(v) else {
                let m = format!(
                    "unknown signal {}; valid signals:",
                    String::from_utf8_lossy(v)
                );
                let mut err = format_ul_warnx(prog, m.as_bytes());
                err.extend_from_slice(&print_signals_table(sys, 2));
                emit_stderr(sys, &err);
                return 1;
            };
            sig = n;
            sig_set = true;
            i += 1;
            continue;
        }
        if a == b"-q" || a == b"--queue" {
            if i + 1 >= args.len() {
                emit_stderr(sys, &format_ul_warnx(prog, b"option requires an argument -- 'q'"));
                return 1;
            }
            i += 1;
            let Ok(v) = core::str::from_utf8(args[i]).ok().and_then(|s| s.parse::<i32>().ok()).ok_or(()) else {
                emit_stderr(sys, &format_ul_warnx(prog, b"failed to parse queue value"));
                return 1;
            };
            queue_val = Some(v);
            i += 1;
            continue;
        }
        if a.starts_with(b"-") && !a.starts_with(b"--") {
            if sig_set {
                targets.push(a);
                i += 1;
                after_dd = true;
                continue;
            }
            let spec = &a[1..];
            if let Some(n) = signame_to_num(spec) {
                sig = n;
                sig_set = true;
                i += 1;
                continue;
            }
        }
        let mut m = b"invalid option -- '".to_vec();
        m.extend_from_slice(a);
        m.push(b'\'');
        let mut msg = format_ul_warnx(prog, &m);
        msg.extend_from_slice(&format_ul_try_help(prog));
        emit_stderr(sys, &msg);
        return 1;
    }

    if do_table {
        let out = print_signals_table(sys, 1);
        return emit_out(sys, prog, &out);
    }
    if do_list {
        if let Some(arg) = list_arg {
            if let Some(hex) = arg.strip_prefix(b"0x") {
                let Ok(txt) = core::str::from_utf8(hex) else {
                    emit_stderr(sys, &format_ul_warnx(prog, b"invalid sigmask format"));
                    return 1;
                };
                let Ok(mask) = u64::from_str_radix(txt, 16) else {
                    emit_stderr(sys, &format_ul_warnx(prog, b"invalid sigmask format"));
                    return 1;
                };
                let mut out = Vec::new();
                for bit in 0..64u64 {
                    if (mask & (1u64 << bit)) != 0 {
                        out.extend_from_slice(print_signal_name((bit + 1) as i32).as_bytes());
                    }
                }
                return emit_out(sys, prog, &out);
            }
            if let Ok(t) = core::str::from_utf8(arg) {
                if let Ok(mut num) = t.parse::<i32>() {
                    if num >= 65 && (num & 128) != 0 {
                        num -= 128;
                    }
                    if !(0..=64).contains(&num) {
                        let m = format!("unknown signal: {t}");
                        emit_stderr(sys, &format_ul_warnx(prog, m.as_bytes()));
                        return 1;
                    }
                    return emit_out(sys, prog, print_signal_name(num).as_bytes());
                }
            }
            if let Some(n) = signame_to_num(arg) {
                return emit_out(sys, prog, print_signal_name(n).as_bytes());
            }
            let mut m = b"unknown signal: ".to_vec();
            m.extend_from_slice(arg);
            emit_stderr(sys, &format_ul_warnx(prog, &m));
            return 1;
        }
        let out = print_signals_list(sys);
        return emit_out(sys, prog, &out);
    }

    if targets.is_empty() {
        let mut msg = format_ul_warnx(prog, b"not enough arguments");
        msg.extend_from_slice(&format_ul_try_help(prog));
        emit_stderr(sys, &msg);
        return 1;
    }

    if show_state {
        const SIGFIELDS: [(&str, &str); 5] = [
            ("SigPnd:\t", "Pending (thread)"),
            ("ShdPnd:\t", "Pending (process)"),
            ("SigBlk:\t", "Blocked"),
            ("SigIgn:\t", "Ignored"),
            ("SigCgt:\t", "Caught"),
        ];
        let mut out = String::new();
        for t in &targets {
            let Some(pid) = core::str::from_utf8(t).ok().and_then(|s| s.parse::<i32>().ok()) else {
                let m = format!("invalid PID argument: '{}'", String::from_utf8_lossy(t));
                emit_stderr(sys, &format_ul_warnx(prog, m.as_bytes()));
                return 1;
            };
            let status_path = format!("/proc/{pid}/status");
            let data = match sys.read_file(status_path.as_bytes()) {
                Ok(d) => d,
                Err(e) => {
                    let m = format!("cannot open /proc/{pid}/status");
                    emit_stderr(sys, &format_ul_warn(prog, m.as_bytes(), e));
                    return 1;
                }
            };
            let txt = String::from_utf8_lossy(&data);
            for line in txt.lines() {
                for &(key, label) in &SIGFIELDS {
                    if let Some(val) = line.strip_prefix(key) {
                        let trimmed = val.trim();
                        if let Ok(sigmask) = u64::from_str_radix(trimmed, 16) {
                            if sigmask != 0 {
                                out.push_str(label);
                                out.push_str(": ");
                                for bit in 0..64u64 {
                                    if (sigmask & (1u64 << bit)) != 0 {
                                        let nm = print_signal_name((bit + 1) as i32);
                                        out.push_str(nm.trim_end_matches('\n'));
                                        out.push(' ');
                                    }
                                }
                                out.push('\n');
                            }
                        }
                    }
                }
            }
        }
        return emit_out(sys, prog, out.as_bytes());
    }

    let parse_pid_ino = |raw: &[u8]| -> Option<(i32, Option<u64>)> {
        let s = core::str::from_utf8(raw).ok()?;
        if let Some((p, i_s)) = s.split_once(':') {
            let pid = p.parse::<i32>().ok()?;
            let ino = i_s.parse::<u64>().ok()?;
            Some((pid, Some(ino)))
        } else {
            Some((s.parse::<i32>().ok()?, None))
        }
    };

    let mut rc = 0;
    for t in targets {
        if let Some((pid, pidfd_ino)) = parse_pid_ino(t) {
            if print_pid_only {
                let line = format!("{pid}\n");
                let _ = emit_out(sys, prog, line.as_bytes());
            } else if let Some(expected_ino) = pidfd_ino.filter(|&v| v > 0) {
                const PID_FS_MAGIC: u64 = 0x5049_4446;
                let pfd = match sys.pidfd_open_pid(pid) {
                    Ok(fd) => fd,
                    Err(e) => {
                        let m = format!("failed to obtain a valid file descriptor for PID {pid}");
                        emit_stderr(sys, &format_ul_warn(prog, m.as_bytes(), e));
                        return 1;
                    }
                };
                match sys.fstatfs_type(pfd) {
                    Ok(PID_FS_MAGIC) => {}
                    _ => {
                        let _ = sys.close_fd(pfd);
                        let m = format!("failed to obtain a valid file descriptor for PID {pid}");
                        emit_stderr(sys, &format_ul_warn(prog, m.as_bytes(), 95));
                        return 1;
                    }
                }
                let ok_ino = sys.fstat_fd(pfd).map(|st| st.ino == expected_ino).unwrap_or(false);
                if !ok_ino {
                    let _ = sys.close_fd(pfd);
                    let m = format!("failed to obtain a valid file descriptor for PID {pid}");
                    emit_stderr(sys, &format_ul_warn(prog, m.as_bytes(), 3));
                    return 1;
                }
                let sres = sys.pidfd_send_sig(pfd, sig, queue_val);
                let _ = sys.close_fd(pfd);
                if let Err(e) = sres {
                    emit_stderr(sys, &format_ul_warn(prog, b"pidfd_send_signal() failed", e));
                    return 1;
                }
            } else {
                let res = match queue_val {
                    Some(v) => sys.kill_sigqueue(pid, sig, v),
                    None => sys.kill_signal(pid, sig),
                };
                if let Err(e) = res {
                    let m = format!("sending signal to {} failed", String::from_utf8_lossy(t));
                    emit_stderr(sys, &format_ul_warn(prog, m.as_bytes(), e));
                    rc = 1;
                }
            }
        } else {
            let pids = lookup_pids_by_name(sys, t, all_users);
            if pids.is_empty() {
                let mut m = b"cannot find process \"".to_vec();
                m.extend_from_slice(t);
                m.push(b'"');
                emit_stderr(sys, &format_ul_warnx(prog, &m));
                rc = 1;
                continue;
            }
            for pid in pids {
                if print_pid_only {
                    let line = format!("{pid}\n");
                    let _ = emit_out(sys, prog, line.as_bytes());
                } else {
                    let res = match queue_val {
                        Some(v) => sys.kill_sigqueue(pid, sig, v),
                        None => sys.kill_signal(pid, sig),
                    };
                    if let Err(e) = res {
                        let m = format!("sending signal to {pid} failed");
                        emit_stderr(sys, &format_ul_warn(prog, m.as_bytes(), e));
                        rc = 1;
                    }
                }
            }
        }
    }

    rc
}
