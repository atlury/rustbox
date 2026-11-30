// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    cpulist_create, cpulist_parse, cpumask_create, cpumask_parse, format_ul_errexec,
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx, parse_ul_s32_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const PF_NO_SETAFFINITY: u64 = 0x0400_0000;

const SPECS: [OptSpec<'static>; 5] = [
    OptSpec {
        long: "all-tasks",
        short: Some(b'a'),
        arg_kind: OptArgKind::None,
        val: b'a' as i32,
    },
    OptSpec {
        long: "pid",
        short: Some(b'p'),
        arg_kind: OptArgKind::None,
        val: b'p' as i32,
    },
    OptSpec {
        long: "cpu-list",
        short: Some(b'c'),
        arg_kind: OptArgKind::None,
        val: b'c' as i32,
    },
    OptSpec {
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
    OptSpec {
        long: "version",
        short: Some(b'V'),
        arg_kind: OptArgKind::None,
        val: b'V' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] [mask | cpu-list] [pid|cmd [args...]]\n\n\nShow or change the CPU affinity of a process.\n\nOptions:\n -a, --all-tasks         operate on all the tasks (threads) for a given pid\n -p, --pid               operate on existing given pid\n -c, --cpu-list          display and specify cpus in list format\n -h, --help              display this help\n -V, --version           display version\n\nThe default behavior is to run a new command:\n    ",
    );
    out.extend_from_slice(short);
    out.extend_from_slice(b" 03 sshd -b 1024\nYou can retrieve the mask of an existing task:\n    ");
    out.extend_from_slice(short);
    out.extend_from_slice(b" -p 700\nOr set it:\n    ");
    out.extend_from_slice(short);
    out.extend_from_slice(b" -p 03 700\nList format uses a comma-separated list instead of a mask:\n    ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" -pc 0,3,7-11 700\nRanges in list format can take a stride argument:\n    e.g. 0-31:2 is equivalent to mask 0x55555555\n\nFor more details see taskset(1).\n",
    );
    out
}

fn words_from_le_bytes(bytes: &[u8]) -> Vec<u64> {
    let nwords = bytes.len().div_ceil(8).max(1);
    let mut out = vec![0u64; nwords];
    for (i, chunk) in bytes.chunks(8).enumerate() {
        let mut buf = [0u8; 8];
        buf[..chunk.len()].copy_from_slice(chunk);
        out[i] = u64::from_le_bytes(buf);
    }
    out
}

fn words_to_le_bytes(words: &[u64], byte_len: usize) -> Vec<u8> {
    let mut out = vec![0u8; byte_len];
    for (i, &w) in words.iter().enumerate() {
        let off = i * 8;
        if off >= byte_len {
            break;
        }
        let le = w.to_le_bytes();
        let copy_len = (byte_len - off).min(8);
        out[off..off + copy_len].copy_from_slice(&le[..copy_len]);
    }
    out
}

fn get_max_number_of_cpus(sys: &dyn Sys) -> Option<usize> {
    let mut cpus = 2048usize;
    loop {
        let setsize = cpus.div_ceil(64) * 8;
        let mut buf = vec![0u8; setsize];
        match sys.sched_getaffinity_bytes(0, &mut buf) {
            Ok(n) => return Some(n * 8),
            Err(22) if cpus < 1024 * 1024 => {
                cpus *= 2;
            }
            Err(_) => return None,
        }
    }
}

fn print_affinity(
    program_name: &[u8],
    pid: i32,
    use_list: bool,
    is_new: bool,
    mask_bytes: &[u8],
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    let words = words_from_le_bytes(mask_bytes);
    let nbits = words.len() * 64;
    let rep = if use_list {
        cpulist_create(&words, nbits)
    } else {
        cpumask_create(&words, nbits)
    };
    let disp_pid = if pid != 0 { pid } else { sys.getpid() };
    let msg = match (use_list, is_new) {
        (true, true) => format!("pid {disp_pid}'s new affinity list: "),
        (true, false) => format!("pid {disp_pid}'s current affinity list: "),
        (false, true) => format!("pid {disp_pid}'s new affinity mask: "),
        (false, false) => format!("pid {disp_pid}'s current affinity mask: "),
    };
    let mut line = msg.into_bytes();
    line.extend_from_slice(&rep);
    line.push(b'\n');
    write_stdout_checked(sys, program_name, &line, 1)
}

fn proc_stat_has_no_setaffinity(pid: i32, sys: &dyn Sys) -> bool {
    let path = format!("/proc/{pid}/stat");
    let Ok(bytes) = sys.read_file(path.as_bytes()) else {
        return false;
    };
    let Some(rpar) = bytes.iter().rposition(|&b| b == b')') else {
        return false;
    };
    let mut rest = &bytes[rpar + 1..];
    if let Some(r) = rest.strip_prefix(b" ") {
        rest = r;
    }
    if let Some(flags_tok) = rest.split(|&b| b == b' ').filter(|s| !s.is_empty()).nth(6) {
        if let Ok(s) = core::str::from_utf8(flags_tok) {
            if let Ok(flags) = s.parse::<u64>() {
                return (flags & PF_NO_SETAFFINITY) != 0;
            }
        }
    }
    false
}

fn do_taskset(
    program_name: &[u8],
    pid: i32,
    get_only: bool,
    use_list: bool,
    setsize: usize,
    new_mask: &[u8],
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    if pid != 0 {
        let mut buf = vec![0u8; setsize];
        if let Err(errno) = sys.sched_getaffinity_bytes(pid, &mut buf) {
            let eff = if pid != 0 { pid } else { sys.getpid() };
            let msg = format!("failed to get pid {eff}'s affinity");
            emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
            return Err(1);
        }
        print_affinity(program_name, pid, use_list, false, &buf, sys)?;
    }
    if get_only {
        return Ok(());
    }
    if let Err(mut errno) = sys.sched_setaffinity_bytes(pid, new_mask) {
        if errno != 1 && proc_stat_has_no_setaffinity(pid, sys) {
            emit_stderr(
                sys,
                &format_ul_warnx(
                    program_name,
                    b"affinity cannot be set due to PF_NO_SETAFFINITY flag set",
                ),
            );
            errno = 22;
        }
        let eff = if pid != 0 { pid } else { sys.getpid() };
        let msg = format!("failed to set pid {eff}'s affinity");
        emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
        return Err(1);
    }
    if pid != 0 {
        let mut buf = vec![0u8; setsize];
        if let Err(errno) = sys.sched_getaffinity_bytes(pid, &mut buf) {
            let eff = if pid != 0 { pid } else { sys.getpid() };
            let msg = format!("failed to get pid {eff}'s affinity");
            emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
            return Err(1);
        }
        print_affinity(program_name, pid, use_list, true, &buf, sys)?;
    }
    Ok(())
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::StopAtFirstNonOpt,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut all_tasks = false;
    let mut use_list = false;
    let mut pid: i32 = 0;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, .. } => match val {
                x if x == b'h' as i32 => {
                    let text = help_text(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(code) => code,
                    };
                }
                x if x == b'V' as i32 => {
                    let text = format_ul_version(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(code) => code,
                    };
                }
                x if x == b'a' as i32 => all_tasks = true,
                x if x == b'c' as i32 => use_list = true,
                x if x == b'p' as i32 => {
                    let last = args.last().copied().unwrap_or(b"");
                    match parse_ul_s32_or_err(program_name, last, b"invalid PID argument") {
                        Ok(p) => {
                            pid = if p == 0 { sys.getpid() } else { p };
                        }
                        Err(err) => {
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    }
                }
                _ => {}
            },
        }
    }

    if (pid == 0 && parsed.operands.len() < 2)
        || (pid != 0 && (parsed.operands.is_empty() || parsed.operands.len() > 2))
    {
        emit_stderr(sys, &format_ul_warnx(program_name, b"bad usage"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let Some(ncpus) = get_max_number_of_cpus(sys) else {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"cannot determine NR_CPUS; aborting"),
        );
        return 1;
    };

    let nbits = ncpus.div_ceil(64).max(1) * 64;
    let setsize = nbits / 8;
    let get_only = parsed.operands.len() == 1;

    let new_mask = if get_only {
        vec![0u8; setsize]
    } else if use_list {
        let (words, rc) = cpulist_parse(parsed.operands[0], nbits, false);
        if rc != 0 {
            let mut msg = b"failed to parse CPU list: ".to_vec();
            msg.extend_from_slice(parsed.operands[0]);
            emit_stderr(sys, &format_ul_warnx(program_name, &msg));
            return 1;
        }
        words_to_le_bytes(&words, setsize)
    } else {
        match cpumask_parse(parsed.operands[0], nbits) {
            Ok(words) => words_to_le_bytes(&words, setsize),
            Err(()) => {
                let mut msg = b"failed to parse CPU mask: ".to_vec();
                msg.extend_from_slice(parsed.operands[0]);
                emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                return 1;
            }
        }
    };

    if all_tasks && pid != 0 {
        let task_dir = format!("/proc/{pid}/task");
        if let Ok(entries) = sys.read_dir(task_dir.as_bytes()) {
            for (name, _) in entries {
                if name == b"." || name == b".." {
                    continue;
                }
                if let Ok(s) = core::str::from_utf8(&name) {
                    if let Ok(tid) = s.parse::<i32>() {
                        if let Err(code) = do_taskset(
                            program_name,
                            tid,
                            get_only,
                            use_list,
                            setsize,
                            &new_mask,
                            sys,
                        ) {
                            return code;
                        }
                    }
                }
            }
        }
    } else if let Err(code) =
        do_taskset(program_name, pid, get_only, use_list, setsize, &new_mask, sys)
    {
        return code;
    }

    if pid == 0 {
        let cmd_argv = &parsed.operands[1..];
        let errno = sys.execvp(cmd_argv[0], cmd_argv);
        let (status, msg) = format_ul_errexec(program_name, cmd_argv[0], errno);
        emit_stderr(sys, &msg);
        return status;
    }

    0
}
