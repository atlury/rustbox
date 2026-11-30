// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_errexec, format_ul_version, format_ul_warn, parse_ul_pid_or_err,
    parse_ul_s32_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SCHED_FLAG_RESET_ON_FORK: u64 = 0x01;
const SCHED_FLAG_KEEP_POLICY: u64 = 0x08;
const SCHED_FLAG_KEEP_PARAMS: u64 = 0x10;
const SCHED_FLAG_UTIL_CLAMP_MIN: u64 = 0x20;
const SCHED_FLAG_UTIL_CLAMP_MAX: u64 = 0x40;

const PATH_PROC_UCLAMP_MIN: &[u8] = b"/proc/sys/kernel/sched_util_clamp_min";
const PATH_PROC_UCLAMP_MAX: &[u8] = b"/proc/sys/kernel/sched_util_clamp_max";

const SPECS: [OptSpec<'static>; 9] = [
    OptSpec {
        long: "all-tasks",
        short: Some(b'a'),
        arg_kind: OptArgKind::None,
        val: b'a' as i32,
    },
    OptSpec {
        long: "pid",
        short: Some(b'p'),
        arg_kind: OptArgKind::Required,
        val: b'p' as i32,
    },
    OptSpec {
        long: "system",
        short: Some(b's'),
        arg_kind: OptArgKind::None,
        val: b's' as i32,
    },
    OptSpec {
        long: "reset-on-fork",
        short: Some(b'R'),
        arg_kind: OptArgKind::None,
        val: b'R' as i32,
    },
    OptSpec {
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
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
    OptSpec {
        long: "",
        short: Some(b'm'),
        arg_kind: OptArgKind::Required,
        val: b'm' as i32,
    },
    OptSpec {
        long: "",
        short: Some(b'M'),
        arg_kind: OptArgKind::Required,
        val: b'M' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] --pid <pid> | <command> [<arg>...] | --system\n\nShow or change the utilization clamping attributes.\n\nOptions:\n -m <value>           minimum utilization value to set\n -M <value>           maximum utilization value to set\n -a, --all-tasks      operate on all the tasks (threads) for a given pid\n -p, --pid <pid>      operate on existing given pid\n -s, --system         operate on system\n -R, --reset-on-fork  set reset-on-fork flag\n -v, --verbose        display status information\n\n -h, --help           display this help\n -V, --version        display version\n\nUtilization value range is [0:1024]. Use special -1 value to reset to system's default.\n\nFor more details see uclampset(1).\n",
    );
    out
}

fn read_uclamp_sysfs(program_name: &[u8], path: &[u8], sys: &mut dyn Sys) -> Result<u32, i32> {
    let bytes = match sys.read_file(path) {
        Ok(b) => b,
        Err(errno) => {
            let mut msg = b"cannot read ".to_vec();
            msg.extend_from_slice(path);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return Err(1);
        }
    };
    let s = core::str::from_utf8(&bytes).unwrap_or("").trim();
    match s.parse::<u32>() {
        Ok(v) => Ok(v),
        Err(_) => {
            let mut msg = b"cannot read ".to_vec();
            msg.extend_from_slice(path);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, 22));
            Err(1)
        }
    }
}

fn write_uclamp_sysfs(program_name: &[u8], path: &[u8], val: u32, sys: &mut dyn Sys) -> Result<(), i32> {
    let fd = match sys.open_write_target(path, false) {
        Ok(fd) => fd,
        Err(errno) => {
            let mut msg = b"cannot write ".to_vec();
            msg.extend_from_slice(path);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return Err(1);
        }
    };
    let text = format!("{val}\n");
    let res = sys.write_fd(fd, text.as_bytes());
    let _ = sys.close_fd(fd);
    if let Err(errno) = res {
        let mut msg = b"cannot write ".to_vec();
        msg.extend_from_slice(path);
        emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
        return Err(1);
    }
    Ok(())
}

fn pid_comm(pid: i32, sys: &dyn Sys) -> Vec<u8> {
    let path = format!("/proc/{pid}/comm");
    if let Ok(mut bytes) = sys.read_file(path.as_bytes()) {
        while matches!(bytes.last(), Some(b'\n' | b'\r')) {
            bytes.pop();
        }
        if !bytes.is_empty() {
            return bytes;
        }
    }
    b"unknown".to_vec()
}

fn show_uclamp_pid(
    program_name: &[u8],
    pid: i32,
    cmd: Option<&[u8]>,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    let eff_pid = if pid == 0 { sys.getpid() } else { pid };
    let sa = match sys.sched_getattr_pid(eff_pid) {
        Ok(s) => s,
        Err(errno) => {
            let msg = format!("failed to get pid {eff_pid}'s uclamp values");
            emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
            return Err(1);
        }
    };
    let mut line = match cmd {
        Some(c) => c.to_vec(),
        None => pid_comm(eff_pid, sys),
    };
    let tail = format!(
        " ({eff_pid}) util_clamp: min: {} max: {}\n",
        sa.sched_util_min as i32, sa.sched_util_max as i32
    );
    line.extend_from_slice(tail.as_bytes());
    write_stdout_checked(sys, program_name, &line, 1)
}

fn show_uclamp_info(
    program_name: &[u8],
    system: bool,
    all_tasks: bool,
    pid: i32,
    cmd: Option<&[u8]>,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    if system {
        let min = read_uclamp_sysfs(program_name, PATH_PROC_UCLAMP_MIN, sys)?;
        let max = read_uclamp_sysfs(program_name, PATH_PROC_UCLAMP_MAX, sys)?;
        let line = format!("System util_clamp: min: {min} max: {max}\n");
        write_stdout_checked(sys, program_name, line.as_bytes(), 1)
    } else if all_tasks {
        let task_dir = format!("/proc/{pid}/task");
        let entries = match sys.read_dir(task_dir.as_bytes()) {
            Ok(e) => e,
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_ul_warn(program_name, b"cannot obtain the list of tasks", errno),
                );
                return Err(1);
            }
        };
        for (name, _) in entries {
            if name == b"." || name == b".." {
                continue;
            }
            if let Ok(s) = core::str::from_utf8(&name) {
                if let Ok(tid) = s.parse::<i32>() {
                    show_uclamp_pid(program_name, tid, None, sys)?;
                }
            }
        }
        Ok(())
    } else {
        show_uclamp_pid(program_name, pid, cmd, sys)
    }
}

fn set_uclamp_one(
    program_name: &[u8],
    pid: i32,
    util_min: Option<u32>,
    util_max: Option<u32>,
    reset_on_fork: bool,
    sys: &mut dyn Sys,
) -> Result<(), Option<i32>> {
    let mut sa = match sys.sched_getattr_pid(pid) {
        Ok(s) => s,
        Err(errno) => {
            let msg = format!("failed to get pid {pid}'s uclamp values");
            emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
            return Err(None);
        }
    };
    if let Some(m) = util_min {
        sa.sched_util_min = m;
    }
    if let Some(m) = util_max {
        sa.sched_util_max = m;
    }
    sa.sched_flags = SCHED_FLAG_KEEP_POLICY
        | SCHED_FLAG_KEEP_PARAMS
        | SCHED_FLAG_UTIL_CLAMP_MIN
        | SCHED_FLAG_UTIL_CLAMP_MAX;
    if reset_on_fork {
        sa.sched_flags |= SCHED_FLAG_RESET_ON_FORK;
    }
    sys.sched_setattr_pid(pid, &sa).map_err(Some)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if args.is_empty() {
        let text = help_text(program_name);
        return match write_stdout_checked(sys, program_name, &text, 1) {
            Ok(()) => 0,
            Err(code) => code,
        };
    }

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
    let mut pid: i32 = -1;
    let mut system = false;
    let mut reset_on_fork = false;
    let mut verbose = false;
    let mut util_min: Option<u32> = None;
    let mut util_max: Option<u32> = None;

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
            OptEvent::Option { val, arg } => match val {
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
                x if x == b'p' as i32 => {
                    match parse_ul_pid_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"invalid PID argument",
                    ) {
                        Ok(p) => pid = p,
                        Err(err) => {
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    }
                }
                x if x == b's' as i32 => system = true,
                x if x == b'R' as i32 => reset_on_fork = true,
                x if x == b'v' as i32 => verbose = true,
                x if x == b'm' as i32 => {
                    match parse_ul_s32_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"invalid util_min argument",
                    ) {
                        Ok(v) => util_min = Some(v as u32),
                        Err(err) => {
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    }
                }
                x if x == b'M' as i32 => {
                    match parse_ul_s32_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"invalid util_max argument",
                    ) {
                        Ok(v) => util_max = Some(v as u32),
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

    if all_tasks && pid == -1 {
        emit_stderr(sys, &format_ul_warn(program_name, b"missing -p option", 22));
        return 1;
    }

    if util_min.is_none() && util_max.is_none() {
        if !system && pid == -1 {
            let text = help_text(program_name);
            return match write_stdout_checked(sys, program_name, &text, 1) {
                Ok(()) => 0,
                Err(code) => code,
            };
        }
        return match show_uclamp_info(program_name, system, all_tasks, pid, None, sys) {
            Ok(()) => 0,
            Err(code) => code,
        };
    }

    let cmd: Option<&[u8]> = if !system && pid == -1 {
        if parsed.operands.is_empty() {
            emit_stderr(sys, &format_ul_warn(program_name, b"no cmd to execute", 22));
            return 1;
        }
        Some(parsed.operands[0])
    } else {
        None
    };

    if pid == -1 {
        pid = 0;
    }

    if system {
        let min = match util_min {
            Some(v) => v,
            None => match read_uclamp_sysfs(program_name, PATH_PROC_UCLAMP_MIN, sys) {
                Ok(v) => v,
                Err(code) => return code,
            },
        };
        let max = match util_max {
            Some(v) => v,
            None => match read_uclamp_sysfs(program_name, PATH_PROC_UCLAMP_MAX, sys) {
                Ok(v) => v,
                Err(code) => return code,
            },
        };
        if min > max {
            emit_stderr(
                sys,
                &format_ul_warn(program_name, b"util_min must be <= util_max", 22),
            );
            return 1;
        }
        if write_uclamp_sysfs(program_name, PATH_PROC_UCLAMP_MIN, min, sys).is_err()
            || write_uclamp_sysfs(program_name, PATH_PROC_UCLAMP_MAX, max, sys).is_err()
        {
            return 1;
        }
    } else if all_tasks {
        let task_dir = format!("/proc/{pid}/task");
        let entries = match sys.read_dir(task_dir.as_bytes()) {
            Ok(e) => e,
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_ul_warn(program_name, b"cannot obtain the list of tasks", errno),
                );
                return 1;
            }
        };
        for (name, _) in entries {
            if name == b"." || name == b".." {
                continue;
            }
            if let Ok(s) = core::str::from_utf8(&name) {
                if let Ok(tid) = s.parse::<i32>() {
                    match set_uclamp_one(
                        program_name,
                        tid,
                        util_min,
                        util_max,
                        reset_on_fork,
                        sys,
                    ) {
                        Ok(()) => {}
                        Err(None) => return 1,
                        Err(Some(errno)) => {
                            let msg = format!("failed to set tid {tid}'s uclamp values");
                            emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                            return 1;
                        }
                    }
                }
            }
        }
    } else {
        match set_uclamp_one(program_name, pid, util_min, util_max, reset_on_fork, sys) {
            Ok(()) => {}
            Err(None) => return 1,
            Err(Some(errno)) => {
                let msg = format!("failed to set pid {pid}'s uclamp values");
                emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                return 1;
            }
        }
    }

    if verbose {
        if let Err(code) = show_uclamp_info(program_name, system, all_tasks, pid, cmd, sys) {
            return code;
        }
    }

    if let Some(cmd_bin) = cmd {
        let errno = sys.execvp(cmd_bin, &parsed.operands);
        let (status, msg) = format_ul_errexec(program_name, cmd_bin, errno);
        emit_stderr(sys, &msg);
        return status;
    }

    0
}
