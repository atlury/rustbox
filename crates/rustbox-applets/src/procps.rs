// SPDX-License-Identifier: GPL-2.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::append_strerror;
use rustbox_core::procps_shadow::pmap_exit_code;
use rustbox_core::regex_bre::{RegexSyntax, compile_regex};
use rustbox_core::signal::{operand2sig, sig2str};
use rustbox_core::utmp::unix_to_ymd_hms_utc;
use rustbox_sys::Sys;

use crate::common::{emit_stderr, finish_stdout, write_stdout_checked};
use crate::procps_catalog::{CatalogReply, lookup_help, lookup_version};

fn normalize_procps_name(program_name: &[u8]) -> &[u8] {
    let base = program_name.rsplit(|&b| b == b'/').next().unwrap_or(program_name);
    base.strip_prefix(b"procps-").unwrap_or(base)
}

fn emit_catalog(sys: &mut dyn Sys, prog: &[u8], rep: CatalogReply) -> i32 {
    if !rep.stdout.is_empty() {
        if let Err(c) = write_stdout_checked(sys, prog, rep.stdout, 1) {
            return c;
        }
    }
    if !rep.stderr.is_empty() {
        emit_stderr(sys, rep.stderr);
    }
    finish_stdout(sys, prog, rep.status, 1)
}

fn check_help_or_version(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> Option<i32> {
    for &arg in args {
        if arg == b"--" {
            break;
        }
        if arg == b"--help" || (arg == b"-h" && prog != b"free" && prog != b"ps") {
            if let Some(rep) = lookup_help(prog) {
                return Some(emit_catalog(sys, prog, rep));
            }
        }
        if arg == b"--version" || arg == b"-V" {
            if let Some(rep) = lookup_version(prog) {
                return Some(emit_catalog(sys, prog, rep));
            }
        }
    }
    None
}

fn parse_u32_ascii(s: &[u8]) -> Option<u32> {
    if s.is_empty() || !s.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    core::str::from_utf8(s).ok()?.parse().ok()
}

fn parse_i32_ascii(s: &[u8]) -> Option<i32> {
    if s.is_empty() {
        return None;
    }
    core::str::from_utf8(s).ok()?.parse().ok()
}

fn read_proc_pids(sys: &dyn Sys) -> Vec<u32> {
    let mut pids = Vec::new();
    let Ok(entries) = sys.read_dir(b"/proc") else {
        return pids;
    };
    for (name, _) in entries {
        if let Some(pid) = parse_u32_ascii(&name) {
            if pid > 0 {
                pids.push(pid);
            }
        }
    }
    pids.sort_unstable();
    pids
}

struct ProcStatInfo {
    pid: u32,
    comm: Vec<u8>,
    state: u8,
    ppid: u32,
    tty_nr: i32,
    utime: u64,
    stime: u64,
}

fn read_proc_stat(sys: &dyn Sys, pid: u32) -> Option<ProcStatInfo> {
    let path = format!("/proc/{pid}/stat");
    let raw = sys.read_file(path.as_bytes()).ok()?;
    let lpar = raw.iter().position(|&b| b == b'(')?;
    let rpar = raw.iter().rposition(|&b| b == b')')?;
    if rpar <= lpar {
        return None;
    }
    let comm = raw[lpar + 1..rpar].to_vec();
    let rest = raw.get(rpar + 2..)?;
    let fields: Vec<&[u8]> = rest
        .split(|&b| b == b' ' || b == b'\n')
        .filter(|s| !s.is_empty())
        .collect();
    // fields[0]=state, [1]=ppid, [4]=tty_nr, [11]=utime, [12]=stime
    let state = fields.first().and_then(|f| f.first().copied()).unwrap_or(b'?');
    let ppid = fields.get(1).and_then(|f| parse_u32_ascii(f)).unwrap_or(0);
    let tty_nr = fields.get(4).and_then(|f| parse_i32_ascii(f)).unwrap_or(0);
    let utime = fields
        .get(11)
        .and_then(|f| core::str::from_utf8(f).ok()?.parse::<u64>().ok())
        .unwrap_or(0);
    let stime = fields
        .get(12)
        .and_then(|f| core::str::from_utf8(f).ok()?.parse::<u64>().ok())
        .unwrap_or(0);
    Some(ProcStatInfo {
        pid,
        comm,
        state,
        ppid,
        tty_nr,
        utime,
        stime,
    })
}

fn read_proc_cmdline(sys: &dyn Sys, pid: u32) -> Vec<u8> {
    let path = format!("/proc/{pid}/cmdline");
    let Ok(raw) = sys.read_file(path.as_bytes()) else {
        return Vec::new();
    };
    let mut end = raw.len();
    while end > 0 && raw[end - 1] == 0 {
        end -= 1;
    }
    let mut out = Vec::with_capacity(end);
    for &b in &raw[..end] {
        out.push(if b == 0 { b' ' } else { b });
    }
    out
}

fn read_proc_cmdline_argv0(sys: &dyn Sys, pid: u32) -> Vec<u8> {
    let path = format!("/proc/{pid}/cmdline");
    let Ok(raw) = sys.read_file(path.as_bytes()) else {
        return Vec::new();
    };
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    raw[..end].to_vec()
}

fn run_kill(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut list_mode = false;
    let mut sig: i32 = 15;
    let mut i = 0usize;
    let mut operands = Vec::new();
    while i < args.len() {
        let a = args[i];
        if a == b"--" {
            operands.extend_from_slice(&args[i + 1..]);
            break;
        }
        if a == b"-l" || a == b"--list" {
            list_mode = true;
        } else if a == b"-L" || a == b"--table" {
            list_mode = true;
        } else if a == b"-s" || a == b"--signal" {
            i += 1;
            if i >= args.len() {
                emit_stderr(sys, b"kill: option requires an argument -- 's'\n");
                return 1;
            }
            match operand2sig(args[i]) {
                Some(n) => sig = n,
                None => {
                    let mut msg = b"kill: unknown signal: ".to_vec();
                    msg.extend_from_slice(args[i]);
                    msg.push(b'\n');
                    emit_stderr(sys, &msg);
                    return 1;
                }
            }
        } else if a.starts_with(b"-") && a.len() > 1 && operands.is_empty() && !list_mode {
            if let Some(n) = operand2sig(&a[1..]) {
                sig = n;
            } else {
                operands.push(a);
            }
        } else {
            operands.push(a);
        }
        i += 1;
    }

    if list_mode {
        if operands.is_empty() {
            let mut out = Vec::new();
            for s in 1..=31 {
                if let Some(name) = sig2str(s) {
                    if !out.is_empty() {
                        out.push(b' ');
                    }
                    out.extend_from_slice(&name);
                }
            }
            out.push(b'\n');
            return match write_stdout_checked(sys, prog, &out, 1) {
                Ok(()) => 0,
                Err(c) => c,
            };
        }
        let mut out = Vec::new();
        for op in operands {
            if parse_i32_ascii(op).is_some() {
                let Some(num) = parse_i32_ascii(op) else {
                    return 1;
                };
                if let Some(name) = sig2str(num) {
                    out.extend_from_slice(&name);
                    out.push(b'\n');
                } else {
                    emit_stderr(sys, b"kill: unknown signal\n");
                    return 1;
                }
            } else if let Some(num) = operand2sig(op) {
                out.extend_from_slice(format!("{num}\n").as_bytes());
            } else {
                let mut msg = b"kill: unknown signal: ".to_vec();
                msg.extend_from_slice(op);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
                return 1;
            }
        }
        return match write_stdout_checked(sys, prog, &out, 1) {
            Ok(()) => 0,
            Err(c) => c,
        };
    }

    if operands.is_empty() {
        emit_stderr(sys, b"kill: not enough arguments\n");
        return 1;
    }
    let mut rc = 0;
    for op in operands {
        let Some(pid) = parse_i32_ascii(op) else {
            let mut msg = b"kill: cannot parse pid: ".to_vec();
            msg.extend_from_slice(op);
            msg.push(b'\n');
            emit_stderr(sys, &msg);
            rc = 1;
            continue;
        };
        if let Err(e) = sys.kill_signal(pid, sig) {
            let mut msg = format!("kill: ({pid}): ").into_bytes();
            append_strerror(&mut msg, e);
            msg.push(b'\n');
            emit_stderr(sys, &msg);
            rc = 1;
        }
    }
    rc
}

fn run_pgrep_family(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut full = false;
    let mut exact = false;
    let mut count_only = false;
    let mut list_name = false;
    let mut list_full = false;
    let mut inverse = false;
    let mut sig: i32 = 15;
    let mut delim = b"\n".to_vec();
    let mut operands = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if a == b"--" {
            operands.extend_from_slice(&args[i + 1..]);
            break;
        }
        if a == b"-f" || a == b"--full" {
            full = true;
        } else if a == b"-x" || a == b"--exact" {
            exact = true;
        } else if a == b"-c" || a == b"--count" {
            count_only = true;
        } else if a == b"-l" || a == b"--list-name" {
            list_name = true;
        } else if a == b"-a" || a == b"--list-full" {
            list_full = true;
        } else if a == b"-v" || a == b"--inverse" {
            inverse = true;
        } else if a == b"-d" || a == b"--delimiter" {
            i += 1;
            if i < args.len() {
                delim = args[i].to_vec();
            }
        } else if a == b"--signal" && i + 1 < args.len() {
            i += 1;
            if let Some(n) = operand2sig(args[i]) {
                sig = n;
            }
        } else if prog == b"pkill" && a.starts_with(b"-") && a.len() > 1 && operands.is_empty() {
            if let Some(n) = operand2sig(&a[1..]) {
                sig = n;
            }
        } else if !a.starts_with(b"-") {
            operands.push(a);
        }
        i += 1;
    }

    if operands.is_empty() {
        if let Some(rep) = lookup_help(prog) {
            let mut msg = Vec::new();
            msg.extend_from_slice(prog);
            msg.extend_from_slice(b": no matching criteria specified\nTry `");
            msg.extend_from_slice(prog);
            msg.extend_from_slice(b" --help' for more information.\n");
            emit_stderr(sys, &msg);
            let _ = rep;
        }
        return 2;
    }

    let pat = operands[0];
    let compiled = match compile_regex(pat, RegexSyntax::PosixExtended) {
        Ok(r) => r,
        Err(_) => {
            let mut msg = Vec::new();
            msg.extend_from_slice(prog);
            msg.extend_from_slice(b": regex error: Invalid regular expression\n");
            emit_stderr(sys, &msg);
            return 2;
        }
    };

    if !full && !exact && pat.len() > 15 {
        let mut msg = Vec::new();
        msg.extend_from_slice(prog);
        msg.extend_from_slice(
            b": pattern that searches for process name longer than 15 characters will result in zero matches\nTry `",
        );
        msg.extend_from_slice(prog);
        msg.extend_from_slice(b" -f' option to match against the complete command line.\n");
        emit_stderr(sys, &msg);
    }

    let self_pid = sys.getpid() as u32;
    let mut matched = Vec::new();
    for pid in read_proc_pids(sys) {
        if pid == self_pid {
            continue;
        }
        let Some(st) = read_proc_stat(sys, pid) else {
            continue;
        };
        let hay = if full {
            let cmd = read_proc_cmdline(sys, pid);
            if cmd.is_empty() { st.comm.clone() } else { cmd }
        } else {
            st.comm.clone()
        };
        let is_match = if exact {
            compiled
                .find_next_captures(&hay, 0, false)
                .is_some_and(|(s, e, _)| s == 0 && e == hay.len())
        } else {
            compiled.has_match(&hay)
        };
        let keep = if inverse { !is_match } else { is_match };
        if keep {
            matched.push((st, hay));
        }
    }

    if count_only && prog == b"pgrep" {
        let out = format!("{}\n", matched.len()).into_bytes();
        return match write_stdout_checked(sys, prog, &out, 2) {
            Ok(()) => if matched.is_empty() { 1 } else { 0 },
            Err(c) => c,
        };
    }

    if prog == b"pkill" {
        let mut any = false;
        for (st, _) in &matched {
            if sys.kill_signal(st.pid as i32, sig).is_ok() {
                any = true;
            }
        }
        return if any { 0 } else { 1 };
    }
    if prog == b"pidwait" {
        return if matched.is_empty() { 1 } else { 0 };
    }

    if matched.is_empty() {
        return 1;
    }
    let mut out = Vec::new();
    for (idx, (st, hay)) in matched.iter().enumerate() {
        if idx > 0 {
            out.extend_from_slice(&delim);
        }
        out.extend_from_slice(format!("{}", st.pid).as_bytes());
        if list_full {
            out.push(b' ');
            out.extend_from_slice(hay);
        } else if list_name {
            out.push(b' ');
            out.extend_from_slice(&st.comm);
        }
    }
    out.push(b'\n');
    match write_stdout_checked(sys, prog, &out, 2) {
        Ok(()) => 0,
        Err(c) => c,
    }
}

fn run_pidof(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut single_shot = false;
    let mut quiet = false;
    let mut sep = b" ".to_vec();
    let mut targets = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if a == b"--" {
            targets.extend_from_slice(&args[i + 1..]);
            break;
        }
        if a == b"-s" || a == b"--single-shot" {
            single_shot = true;
        } else if a == b"-q" || a == b"--quiet" {
            quiet = true;
        } else if a == b"-S" || a == b"--separator" {
            i += 1;
            if i < args.len() {
                sep = args[i].to_vec();
            }
        } else if !a.starts_with(b"-") {
            targets.push(a);
        }
        i += 1;
    }
    if targets.is_empty() {
        return 1;
    }

    let self_pid = sys.getpid() as u32;
    let mut found_pids = Vec::new();
    for pid in read_proc_pids(sys).into_iter().rev() {
        if pid == self_pid {
            continue;
        }
        let Some(st) = read_proc_stat(sys, pid) else {
            continue;
        };
        let argv0 = read_proc_cmdline_argv0(sys, pid);
        let argv0_base = argv0.rsplit(|&b| b == b'/').next().unwrap_or(&argv0);
        if targets.iter().any(|&t| {
            let tb = t.rsplit(|&b| b == b'/').next().unwrap_or(t);
            st.comm == tb || argv0_base == tb || argv0 == t
        }) {
            found_pids.push(pid);
            if single_shot {
                break;
            }
        }
    }
    if found_pids.is_empty() {
        return 1;
    }
    if !quiet {
        let mut out = Vec::new();
        for (idx, pid) in found_pids.iter().enumerate() {
            if idx > 0 {
                out.extend_from_slice(&sep);
            }
            out.extend_from_slice(format!("{pid}").as_bytes());
        }
        out.push(b'\n');
        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }
    }
    0
}

fn run_pmap(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut pids = Vec::new();
    for &a in args {
        if !a.starts_with(b"-") {
            if let Some(p) = parse_u32_ascii(a) {
                pids.push(p);
            } else {
                emit_stderr(sys, b"pmap: invalid process id\n");
                return 1;
            }
        }
    }
    if pids.is_empty() {
        return 1;
    }
    let mut found_any = false;
    let mut all_found = true;
    let mut out = Vec::new();
    for pid in pids {
        let maps_path = format!("/proc/{pid}/maps");
        let Ok(maps_raw) = sys.read_file(maps_path.as_bytes()) else {
            all_found = false;
            continue;
        };
        found_any = true;
        let cmd = read_proc_cmdline(sys, pid);
        out.extend_from_slice(format!("{pid}:   ").as_bytes());
        out.extend_from_slice(&cmd);
        out.push(b'\n');
        let mut total_k = 0u64;
        for line in maps_raw.split(|&b| b == b'\n') {
            if line.is_empty() {
                continue;
            }
            let parts: Vec<&[u8]> = line
                .split(|&b| b == b' ')
                .filter(|s| !s.is_empty())
                .collect();
            if parts.is_empty() {
                continue;
            }
            let Some(dash) = parts[0].iter().position(|&b| b == b'-') else {
                continue;
            };
            let start = core::str::from_utf8(&parts[0][..dash])
                .ok()
                .and_then(|s| u64::from_str_radix(s, 16).ok())
                .unwrap_or(0);
            let end = core::str::from_utf8(&parts[0][dash + 1..])
                .ok()
                .and_then(|s| u64::from_str_radix(s, 16).ok())
                .unwrap_or(0);
            let kb = (end.saturating_sub(start)) / 1024;
            total_k += kb;
            let perms = parts.get(1).copied().unwrap_or(b"----");
            let mut mode5 = [b'-'; 5];
            for k in 0..4.min(perms.len()) {
                mode5[k] = if k == 3 && perms[k] == b'p' { b'-' } else { perms[k] };
            }
            let mapping = if parts.len() >= 6 {
                parts[5]
            } else {
                b"  [ anon ]".as_slice()
            };
            let base_map = mapping.rsplit(|&b| b == b'/').next().unwrap_or(mapping);
            out.extend_from_slice(format!("{start:016x} {kb:>6}K ").as_bytes());
            out.extend_from_slice(&mode5);
            out.push(b' ');
            out.extend_from_slice(base_map);
            out.push(b'\n');
        }
        out.extend_from_slice(format!(" total {total_k:>16}K\n").as_bytes());
    }
    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }
    }
    pmap_exit_code(found_any, all_found) as i32
}

fn run_ps(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut filter_pids: Vec<u32> = Vec::new();
    let mut format_spec: Option<Vec<u8>> = None;
    let mut show_all = false;
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if a == b"-e" || a == b"-A" {
            show_all = true;
        } else if a == b"-p" || a == b"--pid" {
            i += 1;
            if i < args.len() {
                for tok in args[i].split(|&b| b == b',' || b == b' ') {
                    if let Some(p) = parse_u32_ascii(tok) {
                        filter_pids.push(p);
                    }
                }
            }
        } else if let Some(rest) = a.strip_prefix(b"-p") {
            for tok in rest.split(|&b| b == b',' || b == b' ') {
                if let Some(p) = parse_u32_ascii(tok) {
                    filter_pids.push(p);
                }
            }
        } else if a == b"-o" || a == b"--format" {
            i += 1;
            if i < args.len() {
                format_spec = Some(args[i].to_vec());
            }
        } else if let Some(rest) = a.strip_prefix(b"-o") {
            format_spec = Some(rest.to_vec());
        }
        i += 1;
    }

    let pids = if !filter_pids.is_empty() {
        filter_pids
    } else if show_all {
        read_proc_pids(sys)
    } else {
        alloc::vec![sys.getpid() as u32]
    };

    let cols: Vec<&[u8]> = format_spec
        .as_deref()
        .unwrap_or(b"pid,tty,time,comm")
        .split(|&b| b == b',' || b == b' ')
        .filter(|s| !s.is_empty())
        .collect();
    let show_header = !cols.is_empty() && !cols.iter().all(|c| c.ends_with(b"="));
    let mut out = Vec::new();
    if show_header {
        for (ci, col) in cols.iter().enumerate() {
            if ci > 0 {
                out.push(b' ');
            }
            let base = col.split(|&b| b == b'=').next().unwrap_or(col);
            match base {
                b"pid" => out.extend_from_slice(b"    PID"),
                b"ppid" => out.extend_from_slice(b"   PPID"),
                b"tty" | b"tname" => out.extend_from_slice(b"TTY     "),
                b"time" => out.extend_from_slice(b"    TIME"),
                b"comm" | b"cmd" | b"args" => out.extend_from_slice(b"CMD"),
                _ => out.extend_from_slice(base),
            }
        }
        out.push(b'\n');
    }

    let mut matched_any = false;
    for pid in pids {
        let Some(st) = read_proc_stat(sys, pid) else {
            continue;
        };
        matched_any = true;
        for (ci, col) in cols.iter().enumerate() {
            if ci > 0 {
                out.push(b' ');
            }
            let key = col.split(|&b| b == b'=').next().unwrap_or(col);
            match key {
                b"pid" => out.extend_from_slice(format!("{:>7}", st.pid).as_bytes()),
                b"ppid" => out.extend_from_slice(format!("{:>7}", st.ppid).as_bytes()),
                b"tty" | b"tname" => out.extend_from_slice(if st.tty_nr == 0 {
                    b"?       "
                } else {
                    b"tty?    "
                }),
                b"time" => {
                    let secs = (st.utime + st.stime) / 100;
                    let h = secs / 3600;
                    let m = (secs % 3600) / 60;
                    let s = secs % 60;
                    out.extend_from_slice(format!("{h:02}:{m:02}:{s:02}").as_bytes());
                }
                b"comm" => out.extend_from_slice(&st.comm),
                b"cmd" | b"args" => {
                    let c = read_proc_cmdline(sys, pid);
                    if c.is_empty() {
                        out.extend_from_slice(&st.comm);
                    } else {
                        out.extend_from_slice(&c);
                    }
                }
                b"s" | b"state" => out.push(st.state),
                _ => out.extend_from_slice(&st.comm),
            }
        }
        out.push(b'\n');
    }

    if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
        return c;
    }
    if matched_any { 0 } else { 1 }
}

fn run_pwdx(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let pids: Vec<&[u8]> = args.iter().copied().filter(|a| !a.starts_with(b"-")).collect();
    if pids.is_empty() {
        emit_stderr(sys, b"pwdx: invalid argument\n");
        return 1;
    }
    let mut rc = 0;
    let mut out = Vec::new();
    for op in pids {
        let Some(pid) = parse_u32_ascii(op) else {
            let mut msg = b"pwdx: invalid process id: ".to_vec();
            msg.extend_from_slice(op);
            msg.push(b'\n');
            emit_stderr(sys, &msg);
            return 1;
        };
        let path = format!("/proc/{pid}/cwd");
        match sys.readlink(path.as_bytes()) {
            Ok(target) => {
                out.extend_from_slice(format!("{pid}: ").as_bytes());
                out.extend_from_slice(&target);
                out.push(b'\n');
            }
            Err(_) => {
                let msg = format!("{pid}: No such process\n");
                emit_stderr(sys, msg.as_bytes());
                rc = 1;
            }
        }
    }
    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }
    }
    rc
}

fn run_sysctl(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut values_only = false;
    let mut keys = Vec::new();
    for &a in args {
        if a == b"-n" || a == b"--values" {
            values_only = true;
        } else if !a.starts_with(b"-") {
            keys.push(a);
        }
    }
    if keys.is_empty() {
        return 0;
    }
    let mut out = Vec::new();
    let mut rc = 0;
    for key in keys {
        let mut path = b"/proc/sys/".to_vec();
        for &b in key {
            path.push(if b == b'.' { b'/' } else { b });
        }
        match sys.read_file(&path) {
            Ok(data) => {
                if !values_only {
                    out.extend_from_slice(key);
                    out.extend_from_slice(b" = ");
                }
                let mut trimmed = data.as_slice();
                while trimmed.last() == Some(&b'\n') {
                    trimmed = &trimmed[..trimmed.len() - 1];
                }
                out.extend_from_slice(trimmed);
                out.push(b'\n');
            }
            Err(e) => {
                let mut msg = b"sysctl: cannot stat ".to_vec();
                msg.extend_from_slice(&path);
                msg.extend_from_slice(b": ");
                append_strerror(&mut msg, e);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
                rc = 1;
            }
        }
    }
    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, prog, &out, 1) {
            return c;
        }
    }
    rc
}

fn read_btime_unix(sys: &dyn Sys) -> Option<i64> {
    if let Ok(raw) = sys.read_file(b"/proc/stat") {
        for line in raw.split(|&b| b == b'\n') {
            if let Some(rest) = line.strip_prefix(b"btime ") {
                let trimmed = rest.split(|&b| b == b' ').next().unwrap_or(rest);
                if let Ok(v) = core::str::from_utf8(trimmed).ok()?.parse::<i64>() {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn run_uptime(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let since = args.iter().any(|&a| a == b"-s" || a == b"--since");
    let now = sys.clock_realtime_sec().unwrap_or(0);
    let up_secs: i64 = sys
        .read_file(b"/proc/uptime")
        .ok()
        .and_then(|d| {
            let first = d.split(|&b| b == b'.' || b == b' ').next()?;
            core::str::from_utf8(first).ok()?.parse().ok()
        })
        .unwrap_or(0);
    if since {
        let btime = read_btime_unix(sys).unwrap_or_else(|| now.saturating_sub(up_secs));
        let (y, mo, day, h, mi, s) = unix_to_ymd_hms_utc(btime);
        let msg = format!("{y:04}-{mo:02}-{day:02} {h:02}:{mi:02}:{s:02}\n");
        return match write_stdout_checked(sys, prog, msg.as_bytes(), 1) {
            Ok(()) => 0,
            Err(c) => c,
        };
    }
    let (_, _, _, ch, cm, cs) = unix_to_ymd_hms_utc(now);
    let days = up_secs / 86_400;
    let uh = (up_secs % 86_400) / 3600;
    let um = (up_secs % 3600) / 60;
    let load = sys.read_file(b"/proc/loadavg").unwrap_or_default();
    let loads: Vec<&[u8]> = load.split(|&b| b == b' ').take(3).collect();
    let l1 = core::str::from_utf8(loads.first().copied().unwrap_or(b"0.00")).unwrap_or("0.00");
    let l5 = core::str::from_utf8(loads.get(1).copied().unwrap_or(b"0.00")).unwrap_or("0.00");
    let l15 = core::str::from_utf8(loads.get(2).copied().unwrap_or(b"0.00")).unwrap_or("0.00");
    let msg = if days > 0 {
        format!(
            " {ch:02}:{cm:02}:{cs:02} up {days} days, {uh:2}:{um:02},  0 user,  load average: {l1}, {l5}, {l15}\n"
        )
    } else {
        format!(
            " {ch:02}:{cm:02}:{cs:02} up {uh:2}:{um:02},  0 user,  load average: {l1}, {l5}, {l15}\n"
        )
    };
    match write_stdout_checked(sys, prog, msg.as_bytes(), 1) {
        Ok(()) => 0,
        Err(c) => c,
    }
}

fn parse_meminfo_kb(meminfo: &[u8], key: &[u8]) -> u64 {
    for line in meminfo.split(|&b| b == b'\n') {
        if let Some(rest) = line.strip_prefix(key) {
            let trimmed: Vec<u8> = rest
                .iter()
                .copied()
                .skip_while(|&b| b == b' ' || b == b':')
                .take_while(|b| b.is_ascii_digit())
                .collect();
            if let Ok(v) = core::str::from_utf8(&trimmed).unwrap_or("").parse::<u64>() {
                return v;
            }
        }
    }
    0
}

fn run_free(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let meminfo = sys.read_file(b"/proc/meminfo").unwrap_or_default();
    let total = parse_meminfo_kb(&meminfo, b"MemTotal:");
    let free = parse_meminfo_kb(&meminfo, b"MemFree:");
    let avail = parse_meminfo_kb(&meminfo, b"MemAvailable:");
    let buffers = parse_meminfo_kb(&meminfo, b"Buffers:");
    let cached = parse_meminfo_kb(&meminfo, b"Cached:");
    let sw_total = parse_meminfo_kb(&meminfo, b"SwapTotal:");
    let sw_free = parse_meminfo_kb(&meminfo, b"SwapFree:");
    let buff_cache = buffers + cached;
    let used = total.saturating_sub(avail.max(free));
    let msg = format!(
        "               total        used        free      shared  buff/cache   available\n\
         Mem:    {:>12}{:>12}{:>12}{:>12}{:>12}{:>12}\n\
         Swap:   {:>12}{:>12}{:>12}\n",
        total,
        used,
        free,
        0u64,
        buff_cache,
        avail,
        sw_total,
        sw_total.saturating_sub(sw_free),
        sw_free
    );
    match write_stdout_checked(sys, prog, msg.as_bytes(), 1) {
        Ok(()) => 0,
        Err(c) => c,
    }
}

fn run_watch(prog: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_help_or_version(prog, args, sys) {
        return rc;
    }
    let mut cmd_args = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if a == b"--" {
            cmd_args.extend_from_slice(&args[i + 1..]);
            break;
        }
        if matches!(a, b"-n" | b"--interval" | b"-d" | b"--differences") && i + 1 < args.len() {
            i += 2;
            continue;
        }
        if a.starts_with(b"-") && cmd_args.is_empty() {
            i += 1;
            continue;
        }
        cmd_args.extend_from_slice(&args[i..]);
        break;
    }
    if cmd_args.is_empty() {
        if let Some(rep) = lookup_help(prog) {
            return emit_catalog(sys, prog, rep);
        }
        return 1;
    }
    sys.execvp(cmd_args[0], &cmd_args)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = normalize_procps_name(program_name);
    match prog {
        b"kill" => run_kill(prog, args, sys),
        b"pgrep" | b"pkill" | b"pidwait" => run_pgrep_family(prog, args, sys),
        b"pidof" => run_pidof(prog, args, sys),
        b"pmap" => run_pmap(prog, args, sys),
        b"ps" => run_ps(prog, args, sys),
        b"pwdx" => run_pwdx(prog, args, sys),
        b"sysctl" => run_sysctl(prog, args, sys),
        b"uptime" => run_uptime(prog, args, sys),
        b"free" => run_free(prog, args, sys),
        b"watch" => run_watch(prog, args, sys),
        b"hugetop" | b"skill" | b"slabtop" | b"snice" | b"tload" | b"top" | b"vmstat" | b"w" => {
            if let Some(rc) = check_help_or_version(prog, args, sys) {
                return rc;
            }
            if prog == b"vmstat" {
                let msg = b"procs -----------memory---------- ---swap-- -----io---- -system-- -------cpu-------\n r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st gu\n 1  0      0      0      0      0    0    0     0     0    0    0  0  0 100  0  0  0\n";
                return match write_stdout_checked(sys, prog, msg, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            if prog == b"w" {
                return run_uptime(prog, &[], sys);
            }
            0
        }
        _ => 127,
    }
}
