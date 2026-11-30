// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_exclusive_err, format_ul_version, format_ul_warn, format_ul_warnx,
    parse_ul_pid_str, parse_ul_s64_range_or_err, parse_ul_timespec_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const EXIT_TIMEOUT_EXPIRED: i32 = 3;
const TIMEOUT_SOCKET_IDX: u64 = u64::MAX;
const STATFS_PIDFS_MAGIC: u64 = 0x5049_4446;

const SPECS: [OptSpec<'static>; 6] = [
    OptSpec {
        long: "verbose",
        short: Some(b'v'),
        arg_kind: OptArgKind::None,
        val: b'v' as i32,
    },
    OptSpec {
        long: "timeout",
        short: Some(b't'),
        arg_kind: OptArgKind::Required,
        val: b't' as i32,
    },
    OptSpec {
        long: "exited",
        short: Some(b'e'),
        arg_kind: OptArgKind::None,
        val: b'e' as i32,
    },
    OptSpec {
        long: "count",
        short: Some(b'c'),
        arg_kind: OptArgKind::Required,
        val: b'c' as i32,
    },
    OptSpec {
        long: "version",
        short: Some(b'V'),
        arg_kind: OptArgKind::None,
        val: b'V' as i32,
    },
    OptSpec {
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] PID[:inode]...\n\nOptions:\n -v, --verbose           be more verbose\n -t, --timeout=<timeout> wait at most timeout seconds\n -e, --exited            allow exited PIDs\n -c, --count=<count>     number of process exits to wait for\n\n -h, --help              display this help\n -V, --version           display version\n\nFor more details see waitpid(1).\n",
    );
    out
}

fn open_valid_pidfd(pid: i32, pidfd_ino: u64, sys: &mut dyn Sys) -> Result<i32, i32> {
    let pfd = sys.pidfd_open_pid(pid)?;
    match sys.fstatfs_type(pfd) {
        Ok(STATFS_PIDFS_MAGIC) => {}
        _ => {
            let _ = sys.close_fd(pfd);
            return Err(95);
        }
    }
    if pidfd_ino != 0 {
        match sys.fstat_fd(pfd) {
            Ok(st) if st.ino == pidfd_ino => {}
            _ => {
                let _ = sys.close_fd(pfd);
                return Err(3);
            }
        }
    }
    Ok(pfd)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut verbose = false;
    let mut allow_exited = false;
    let mut timeout: Option<(i64, i64)> = None;
    let mut count: usize = 0;
    let mut saw_c = false;
    let mut saw_e = false;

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
                x if x == b'v' as i32 => verbose = true,
                x if x == b'e' as i32 => {
                    if saw_c {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"count", b"exited"),
                        );
                        return 1;
                    }
                    saw_e = true;
                    allow_exited = true;
                }
                x if x == b'c' as i32 => {
                    if saw_e {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"exited", b"count"),
                        );
                        return 1;
                    }
                    saw_c = true;
                    match parse_ul_s64_range_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"invalid count",
                        1,
                        i64::MAX,
                    ) {
                        Ok(n) => count = n as usize,
                        Err(err) => {
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    }
                }
                x if x == b't' as i32 => {
                    match parse_ul_timespec_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"invalid timeout",
                    ) {
                        Ok(ts) => timeout = Some(ts),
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

    let n_pids = parsed.operands.len();
    if n_pids == 0 {
        emit_stderr(sys, &format_ul_warnx(program_name, b"no PIDs specified"));
        return 1;
    }

    if count != 0 && count > n_pids {
        let msg = format!("can't wait for {count} of {n_pids} PIDs");
        emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
        return 1;
    }

    struct ProcInfo {
        pid: i32,
        pidfd: i32,
    }

    let mut proc_infos = Vec::with_capacity(n_pids);
    for &op in &parsed.operands {
        match parse_ul_pid_str(op, false, false) {
            Ok((pid, ino)) => {
                let fd = if ino != 0 {
                    match open_valid_pidfd(pid, ino, sys) {
                        Ok(fd) => fd,
                        Err(errno) => {
                            if allow_exited && errno == 3 {
                                if verbose {
                                    let msg = format!("pidfd inode {ino} not found for PID {pid}\nPID {pid} has exited, skipping");
                                    emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                                }
                                -1
                            } else {
                                if verbose && errno == 3 {
                                    let msg = format!("pidfd inode {ino} not found for PID {pid}");
                                    emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                                }
                                let msg = format!("could not open PID {pid}");
                                emit_stderr(
                                    sys,
                                    &format_ul_warn(program_name, msg.as_bytes(), errno),
                                );
                                return 1;
                            }
                        }
                    }
                } else {
                    match sys.pidfd_open_pid(pid) {
                        Ok(fd) => fd,
                        Err(errno) => {
                            if allow_exited && errno == 3 {
                                if verbose {
                                    let msg = format!("PID {pid} has exited, skipping");
                                    emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                                }
                                -1
                            } else {
                                let msg = format!("could not open PID {pid}");
                                emit_stderr(
                                    sys,
                                    &format_ul_warn(program_name, msg.as_bytes(), errno),
                                );
                                return 1;
                            }
                        }
                    }
                };
                proc_infos.push(ProcInfo { pid, pidfd: fd });
            }
            Err(errno) => {
                let mut msg = b"failed to parse PID argument '".to_vec();
                msg.extend_from_slice(op);
                msg.push(b'\'');
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                return 1;
            }
        }
    }

    let timeoutfd = match timeout {
        Some((sec, nsec)) if sec != 0 || nsec != 0 => {
            match sys.timerfd_open_monotonic(sec, nsec) {
                Ok(fd) => Some(fd),
                Err((m, errno)) => {
                    emit_stderr(sys, &format_ul_warn(program_name, m, errno));
                    return 1;
                }
            }
        }
        _ => None,
    };

    let epfd = match sys.epoll_create_cloexec() {
        Ok(fd) => fd,
        Err(errno) => {
            emit_stderr(
                sys,
                &format_ul_warn(program_name, b"could not create epoll", errno),
            );
            return 1;
        }
    };

    if let Some(tfd) = timeoutfd {
        if let Err(errno) = sys.epoll_add_in(epfd, tfd, TIMEOUT_SOCKET_IDX) {
            emit_stderr(
                sys,
                &format_ul_warn(program_name, b"could not add timerfd", errno),
            );
            return 1;
        }
    }

    let mut active_pids = 0usize;
    for (idx, pi) in proc_infos.iter().enumerate() {
        if pi.pidfd < 0 {
            continue;
        }
        if let Err(errno) = sys.epoll_add_in(epfd, pi.pidfd, idx as u64) {
            emit_stderr(
                sys,
                &format_ul_warn(program_name, b"could not add listener", errno),
            );
            return 1;
        }
        active_pids += 1;
    }

    if count != 0 {
        active_pids = active_pids.min(count);
    }

    while active_pids > 0 {
        let tag = match sys.epoll_wait_one(epfd) {
            Ok(t) => t,
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_ul_warn(program_name, b"failure during wait", errno),
                );
                return 1;
            }
        };
        if tag == TIMEOUT_SOCKET_IDX {
            if verbose {
                let _ = write_stdout_checked(sys, program_name, b"Timeout expired\n", 1);
            }
            if let Some(tfd) = timeoutfd {
                let _ = sys.close_fd(tfd);
            }
            let _ = sys.close_fd(epfd);
            return EXIT_TIMEOUT_EXPIRED;
        }
        let idx = tag as usize;
        if let Some(pi) = proc_infos.get(idx) {
            if verbose {
                let msg = format!("PID {} finished\n", pi.pid);
                if let Err(code) = write_stdout_checked(sys, program_name, msg.as_bytes(), 1) {
                    return code;
                }
            }
            let _ = sys.epoll_del_fd(epfd, pi.pidfd);
            let _ = sys.close_fd(pi.pidfd);
        }
        active_pids -= 1;
    }

    if let Some(tfd) = timeoutfd {
        let _ = sys.close_fd(tfd);
    }
    let _ = sys.close_fd(epfd);
    0
}
