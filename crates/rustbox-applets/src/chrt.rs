// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_errexec, format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx,
    parse_ul_s32_or_err, parse_ul_u64_or_err,
};
use rustbox_sys::{SchedUclampAttr, Sys};

use crate::common::{current_locale, emit_stderr, write_stdout_checked};

const SCHED_OTHER: i32 = 0;
const SCHED_FIFO: i32 = 1;
const SCHED_RR: i32 = 2;
const SCHED_BATCH: i32 = 3;
const SCHED_IDLE: i32 = 5;
const SCHED_DEADLINE: i32 = 6;
const SCHED_EXT: i32 = 7;

const SCHED_RESET_ON_FORK: i32 = 0x4000_0000;
const SCHED_FLAG_RESET_ON_FORK: u64 = 1;

const SPECS: [OptSpec<'static>; 17] = [
    OptSpec {
        long: "all-tasks",
        short: Some(b'a'),
        arg_kind: OptArgKind::None,
        val: b'a' as i32,
    },
    OptSpec {
        long: "batch",
        short: Some(b'b'),
        arg_kind: OptArgKind::None,
        val: b'b' as i32,
    },
    OptSpec {
        long: "deadline",
        short: Some(b'd'),
        arg_kind: OptArgKind::None,
        val: b'd' as i32,
    },
    OptSpec {
        long: "ext",
        short: Some(b'e'),
        arg_kind: OptArgKind::None,
        val: b'e' as i32,
    },
    OptSpec {
        long: "fifo",
        short: Some(b'f'),
        arg_kind: OptArgKind::None,
        val: b'f' as i32,
    },
    OptSpec {
        long: "idle",
        short: Some(b'i'),
        arg_kind: OptArgKind::None,
        val: b'i' as i32,
    },
    OptSpec {
        long: "pid",
        short: Some(b'p'),
        arg_kind: OptArgKind::None,
        val: b'p' as i32,
    },
    OptSpec {
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
    OptSpec {
        long: "max",
        short: Some(b'm'),
        arg_kind: OptArgKind::None,
        val: b'm' as i32,
    },
    OptSpec {
        long: "other",
        short: Some(b'o'),
        arg_kind: OptArgKind::None,
        val: b'o' as i32,
    },
    OptSpec {
        long: "rr",
        short: Some(b'r'),
        arg_kind: OptArgKind::None,
        val: b'r' as i32,
    },
    OptSpec {
        long: "sched-runtime",
        short: Some(b'T'),
        arg_kind: OptArgKind::Required,
        val: b'T' as i32,
    },
    OptSpec {
        long: "sched-period",
        short: Some(b'P'),
        arg_kind: OptArgKind::Required,
        val: b'P' as i32,
    },
    OptSpec {
        long: "sched-deadline",
        short: Some(b'D'),
        arg_kind: OptArgKind::Required,
        val: b'D' as i32,
    },
    OptSpec {
        long: "reset-on-fork",
        short: Some(b'R'),
        arg_kind: OptArgKind::None,
        val: b'R' as i32,
    },
    OptSpec {
        long: "verbose",
        short: Some(b'v'),
        arg_kind: OptArgKind::None,
        val: b'v' as i32,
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
    let _ = short;
    b"Show or change the real-time scheduling attributes of a process.\n\nSet policy:\n chrt [options] [<priority>] <command> [<argument>...]\n chrt --pid <policy-option> [options] [<priority>] <PID>\n\nGet policy:\n chrt --pid <PID>\n\nPolicy options:\n -b, --batch          set policy to SCHED_BATCH\n -d, --deadline       set policy to SCHED_DEADLINE\n -e, --ext            set policy to SCHED_EXT\n -f, --fifo           set policy to SCHED_FIFO\n -i, --idle           set policy to SCHED_IDLE\n -o, --other          set policy to SCHED_OTHER\n -r, --rr             set policy to SCHED_RR (default)\n\nScheduling options:\n -R, --reset-on-fork       set reset-on-fork flag\n -T, --sched-runtime <ns>  runtime parameter for DEADLINE\n -P, --sched-period <ns>   period parameter for DEADLINE\n -D, --sched-deadline <ns> deadline parameter for DEADLINE\n\nOther options:\n -a, --all-tasks      operate on all the tasks (threads) for a given pid\n -m, --max            show min and max valid priorities\n -p, --pid            operate on existing given pid\n -v, --verbose        display status information\n\n -h, --help           display this help\n -V, --version        display version\n\nFor more details see chrt(1).\n".to_vec()
}

fn policy_name(policy: i32) -> &'static str {
    match policy & !SCHED_RESET_ON_FORK {
        SCHED_OTHER => "SCHED_OTHER",
        SCHED_FIFO => "SCHED_FIFO",
        SCHED_IDLE => "SCHED_IDLE",
        SCHED_RR => "SCHED_RR",
        SCHED_BATCH => "SCHED_BATCH",
        SCHED_DEADLINE => "SCHED_DEADLINE",
        SCHED_EXT => "SCHED_EXT",
        _ => "unknown",
    }
}

fn supports_custom_slice(policy: i32) -> bool {
    policy == SCHED_BATCH || policy == SCHED_OTHER
}

fn supports_runtime_param(policy: i32) -> bool {
    policy == SCHED_DEADLINE || supports_custom_slice(policy)
}

fn is_digit_str(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(|b| b.is_ascii_digit())
}

fn show_min_max(sys: &mut dyn Sys) -> Vec<u8> {
    let mut out = Vec::new();
    for plc in [
        SCHED_OTHER,
        SCHED_FIFO,
        SCHED_RR,
        SCHED_BATCH,
        SCHED_IDLE,
        SCHED_DEADLINE,
        SCHED_EXT,
    ] {
        let name = policy_name(plc);
        match sys.sched_get_prio_range(plc) {
            Ok((min, max)) => {
                out.extend_from_slice(format!("{name} min/max priority\t: {min}/{max}\n").as_bytes());
            }
            Err(_) => {
                out.extend_from_slice(format!("{name} not supported?\n").as_bytes());
            }
        }
    }
    out
}

fn show_sched_pid_info(
    program_name: &[u8],
    pid_arg: i32,
    altered: bool,
    sys: &mut dyn Sys,
) -> i32 {
    let pid = if pid_arg == 0 { sys.getpid() } else { pid_arg };
    let (policy, prio, reset_on_fork, runtime, deadline, period) =
        match sys.sched_getattr_pid(pid) {
            Ok(sa) => (
                sa.sched_policy as i32,
                sa.sched_priority as i32,
                (sa.sched_flags & SCHED_FLAG_RESET_ON_FORK) != 0,
                sa.sched_runtime,
                sa.sched_deadline,
                sa.sched_period,
            ),
            Err(38) => match sys.sched_getscheduler_pid(pid) {
                Ok((p, pr)) => (
                    p & !SCHED_RESET_ON_FORK,
                    pr,
                    (p & SCHED_RESET_ON_FORK) != 0,
                    0,
                    0,
                    0,
                ),
                Err((0, errno)) => {
                    let msg = format!("failed to get pid {pid}'s policy");
                    emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                    return 1;
                }
                Err((_, errno)) => {
                    let msg = format!("failed to get pid {pid}'s attributes");
                    emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                    return 1;
                }
            },
            Err(errno) => {
                let msg = format!("failed to get pid {pid}'s policy");
                emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                return 1;
            }
        };

    let state = if altered { "new" } else { "current" };
    let mut out = Vec::new();
    out.extend_from_slice(
        format!("pid {pid}'s {state} scheduling policy: {}", policy_name(policy)).as_bytes(),
    );
    if reset_on_fork {
        out.extend_from_slice(b"|SCHED_RESET_ON_FORK");
    }
    out.push(b'\n');
    out.extend_from_slice(format!("pid {pid}'s {state} scheduling priority: {prio}\n").as_bytes());
    if runtime != 0 && supports_custom_slice(policy) {
        out.extend_from_slice(format!("pid {pid}'s {state} runtime parameter: {runtime}\n").as_bytes());
    }
    if policy == SCHED_DEADLINE {
        out.extend_from_slice(
            format!("pid {pid}'s {state} runtime/deadline/period parameters: {runtime}/{deadline}/{period}\n").as_bytes(),
        );
    }
    if write_stdout_checked(sys, program_name, &out, 1).is_err() {
        return 1;
    }
    0
}

fn list_tids(pid: i32, sys: &dyn Sys) -> Result<Vec<i32>, i32> {
    let target = if pid == 0 { sys.getpid() } else { pid };
    let dir = format!("/proc/{target}/task");
    let entries = sys.read_dir(dir.as_bytes())?;
    let mut tids = Vec::new();
    for (name, _) in entries {
        if let Ok(s) = core::str::from_utf8(&name) {
            if let Ok(t) = s.parse::<i32>() {
                tids.push(t);
            }
        }
    }
    tids.sort_unstable();
    Ok(tids)
}

fn show_sched_info(
    program_name: &[u8],
    pid: i32,
    all_tasks: bool,
    altered: bool,
    sys: &mut dyn Sys,
) -> i32 {
    if all_tasks {
        let Ok(tids) = list_tids(pid, sys) else {
            emit_stderr(
                sys,
                &format_ul_warn(program_name, b"cannot obtain the list of tasks", 2),
            );
            return 1;
        };
        for tid in tids {
            if show_sched_pid_info(program_name, tid, altered, sys) != 0 {
                return 1;
            }
        }
        0
    } else {
        show_sched_pid_info(program_name, pid, altered, sys)
    }
}

fn set_sched_one(
    tid: i32,
    policy: i32,
    priority: i32,
    reset_on_fork: bool,
    runtime: u64,
    deadline: u64,
    period: u64,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    if !supports_runtime_param(policy) {
        let p = policy | if reset_on_fork { SCHED_RESET_ON_FORK } else { 0 };
        return sys.sched_setscheduler_pid(tid, p, priority);
    }
    let nice = sys.getpriority_who(0, tid as u32).unwrap_or(0);
    let attr = SchedUclampAttr {
        sched_policy: policy as u32,
        sched_flags: if reset_on_fork { SCHED_FLAG_RESET_ON_FORK } else { 0 },
        sched_nice: nice,
        sched_priority: priority as u32,
        sched_runtime: runtime,
        sched_deadline: deadline,
        sched_period: period,
        sched_util_min: 0,
        sched_util_max: 0,
    };
    sys.sched_setattr_pid(tid, &attr)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::StopAtFirstNonOpt,
        true,
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut pid: i32 = -1;
    let mut policy: i32 = SCHED_RR;
    let mut policy_given = false;
    let mut need_prio = false;
    let mut all_tasks = false;
    let mut reset_on_fork = false;
    let mut verbose = false;
    let mut runtime = 0u64;
    let mut period = 0u64;
    let mut deadline = 0u64;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                    0
                } else {
                    1
                };
            }
            OptEvent::Version => {
                let text = format_ul_version(program_name);
                return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                    0
                } else {
                    1
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'h' as i32 => {
                    let text = help_text(program_name);
                    return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                        0
                    } else {
                        1
                    };
                }
                x if x == b'V' as i32 => {
                    let text = format_ul_version(program_name);
                    return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                        0
                    } else {
                        1
                    };
                }
                x if x == b'a' as i32 => all_tasks = true,
                x if x == b'b' as i32 => {
                    policy = SCHED_BATCH;
                    policy_given = true;
                }
                x if x == b'd' as i32 => {
                    policy = SCHED_DEADLINE;
                    policy_given = true;
                }
                x if x == b'e' as i32 => {
                    policy = SCHED_EXT;
                    policy_given = true;
                }
                x if x == b'f' as i32 => {
                    policy = SCHED_FIFO;
                    policy_given = true;
                    need_prio = true;
                }
                x if x == b'i' as i32 => {
                    policy = SCHED_IDLE;
                    policy_given = true;
                }
                x if x == b'o' as i32 => {
                    policy = SCHED_OTHER;
                    policy_given = true;
                }
                x if x == b'r' as i32 => {
                    policy = SCHED_RR;
                    policy_given = true;
                    need_prio = true;
                }
                x if x == b'R' as i32 => reset_on_fork = true,
                x if x == b'm' as i32 => {
                    let text = show_min_max(sys);
                    return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                        0
                    } else {
                        1
                    };
                }
                x if x == b'p' as i32 => pid = 0,
                x if x == b'v' as i32 => verbose = true,
                x if x == b'T' as i32 => {
                    match parse_ul_u64_or_err(program_name, arg.unwrap_or_default(), b"invalid runtime argument") {
                        Ok(v) => runtime = v,
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return 1;
                        }
                    }
                }
                x if x == b'P' as i32 => {
                    match parse_ul_u64_or_err(program_name, arg.unwrap_or_default(), b"invalid period argument") {
                        Ok(v) => period = v,
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return 1;
                        }
                    }
                }
                x if x == b'D' as i32 => {
                    match parse_ul_u64_or_err(program_name, arg.unwrap_or_default(), b"invalid deadline argument") {
                        Ok(v) => deadline = v,
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return 1;
                        }
                    }
                }
                _ => return 1,
            },
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"too few arguments"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    if pid == 0 {
        let last = parsed.operands[parsed.operands.len() - 1];
        match parse_ul_s32_or_err(program_name, last, b"invalid PID argument") {
            Ok(v) => pid = v,
            Err(e) => {
                emit_stderr(sys, &e);
                return 1;
            }
        }
        if !policy_given && parsed.operands.len() == 1 {
            return show_sched_info(program_name, pid, all_tasks, false, sys);
        }
    }

    if policy == SCHED_RR {
        need_prio = true;
    }
    if pid > -1 && verbose && show_sched_info(program_name, pid, all_tasks, false, sys) != 0 {
        return 1;
    }

    let mut op_idx = 0usize;
    let priority = if parsed.operands.len() > 1 && (pid > -1 || is_digit_str(parsed.operands[0])) {
        let p = match parse_ul_s32_or_err(
            program_name,
            parsed.operands[0],
            b"invalid priority argument",
        ) {
            Ok(v) => v,
            Err(e) => {
                emit_stderr(sys, &e);
                return 1;
            }
        };
        op_idx = 1;
        p
    } else if need_prio && pid == -1 && is_digit_str(parsed.operands[0]) {
        emit_stderr(sys, &format_ul_warnx(program_name, b"no command or priority specified"));
        return 1;
    } else if need_prio {
        let msg = format!("policy {} requires a priority argument", policy_name(policy));
        emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
        return 1;
    } else {
        0
    };

    if runtime != 0 && !supports_runtime_param(policy) {
        emit_stderr(
            sys,
            &format_ul_warnx(
                program_name,
                b"--sched-runtime option is supported for SCHED_OTHER, SCHED_BATCH and SCHED_DEADLINE",
            ),
        );
        return 1;
    }
    if (deadline != 0 || period != 0) && policy != SCHED_DEADLINE {
        emit_stderr(
            sys,
            &format_ul_warnx(
                program_name,
                b"--sched-{deadline,period} options are supported for SCHED_DEADLINE only",
            ),
        );
        return 1;
    }
    if policy == SCHED_DEADLINE {
        if deadline == 0 {
            deadline = period;
        }
        if runtime == 0 {
            runtime = deadline;
        }
    }

    let pid_eff = if pid == -1 { 0 } else { pid };
    if let Ok((min_p, max_p)) = sys.sched_get_prio_range(policy) {
        if priority < min_p || priority > max_p {
            let msg = format!(
                "unsupported priority value for the policy: {priority}: see --max for valid range"
            );
            emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
            return 1;
        }
    }

    if all_tasks {
        let Ok(tids) = list_tids(pid_eff, sys) else {
            emit_stderr(
                sys,
                &format_ul_warn(program_name, b"cannot obtain the list of tasks", 2),
            );
            return 1;
        };
        for tid in tids {
            if let Err(errno) = set_sched_one(
                tid,
                policy,
                priority,
                reset_on_fork,
                runtime,
                deadline,
                period,
                sys,
            ) {
                let msg = format!("failed to set tid {tid}'s policy");
                emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                return 1;
            }
        }
    } else if let Err(errno) = set_sched_one(
        pid_eff,
        policy,
        priority,
        reset_on_fork,
        runtime,
        deadline,
        period,
        sys,
    ) {
        let msg = format!("failed to set pid {pid_eff}'s policy");
        emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
        return 1;
    }

    if verbose && show_sched_info(program_name, pid_eff, all_tasks, true, sys) != 0 {
        return 1;
    }

    if pid_eff == 0 {
        let mut cmd_args = &parsed.operands[op_idx..];
        if cmd_args.first().copied() == Some(b"--".as_slice()) {
            cmd_args = &cmd_args[1..];
        }
        let Some(&cmd) = cmd_args.first() else {
            emit_stderr(sys, &format_ul_warnx(program_name, b"no command specified"));
            return 1;
        };
        let errno = sys.execvp(cmd, cmd_args);
        let (status, msg) = format_ul_errexec(program_name, cmd, errno);
        emit_stderr(sys, &msg);
        return status;
    }
    0
}
