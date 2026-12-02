// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx, parse_ul_s32_or_err,
    parse_ul_size_or_err, parse_ul_timespec_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, write_stdout_checked};

const EX_USAGE: i32 = 64;
const EX_UNAVAILABLE: i32 = 69;

const LOCK_SH: i32 = 1;
const LOCK_EX: i32 = 2;
const LOCK_UN: i32 = 8;

const OPT_FCNTL: i32 = 128;
const OPT_START: i32 = 129;
const OPT_LENGTH: i32 = 130;
const OPT_VERBOSE: i32 = 131;

const SPECS: [OptSpec<'static>; 17] = [
    OptSpec {
        long: "shared",
        short: Some(b's'),
        arg_kind: OptArgKind::None,
        val: b's' as i32,
    },
    OptSpec {
        long: "exclusive",
        short: Some(b'x'),
        arg_kind: OptArgKind::None,
        val: b'x' as i32,
    },
    OptSpec {
        long: "",
        short: Some(b'e'),
        arg_kind: OptArgKind::None,
        val: b'x' as i32,
    },
    OptSpec {
        long: "unlock",
        short: Some(b'u'),
        arg_kind: OptArgKind::None,
        val: b'u' as i32,
    },
    OptSpec {
        long: "nb",
        short: Some(b'n'),
        arg_kind: OptArgKind::None,
        val: b'n' as i32,
    },
    OptSpec {
        long: "nonblocking",
        short: Some(b'n'),
        arg_kind: OptArgKind::None,
        val: b'n' as i32,
    },
    OptSpec {
        long: "timeout",
        short: Some(b'w'),
        arg_kind: OptArgKind::Required,
        val: b'w' as i32,
    },
    OptSpec {
        long: "wait",
        short: Some(b'w'),
        arg_kind: OptArgKind::Required,
        val: b'w' as i32,
    },
    OptSpec {
        long: "conflict-exit-code",
        short: Some(b'E'),
        arg_kind: OptArgKind::Required,
        val: b'E' as i32,
    },
    OptSpec {
        long: "close",
        short: Some(b'o'),
        arg_kind: OptArgKind::None,
        val: b'o' as i32,
    },
    OptSpec {
        long: "command",
        short: Some(b'c'),
        arg_kind: OptArgKind::Required,
        val: b'c' as i32,
    },
    OptSpec {
        long: "no-fork",
        short: Some(b'F'),
        arg_kind: OptArgKind::None,
        val: b'F' as i32,
    },
    OptSpec {
        long: "fcntl",
        short: None,
        arg_kind: OptArgKind::None,
        val: OPT_FCNTL,
    },
    OptSpec {
        long: "start",
        short: None,
        arg_kind: OptArgKind::Required,
        val: OPT_START,
    },
    OptSpec {
        long: "length",
        short: None,
        arg_kind: OptArgKind::Required,
        val: OPT_LENGTH,
    },
    OptSpec {
        long: "verbose",
        short: None,
        arg_kind: OptArgKind::None,
        val: OPT_VERBOSE,
    },
    OptSpec {
        long: "version",
        short: Some(b'V'),
        arg_kind: OptArgKind::None,
        val: b'V' as i32,
    },
];

const SPECS_WITH_HELP: [OptSpec<'static>; 18] = [
    SPECS[0],
    SPECS[1],
    SPECS[2],
    SPECS[3],
    SPECS[4],
    SPECS[5],
    SPECS[6],
    SPECS[7],
    SPECS[8],
    SPECS[9],
    SPECS[10],
    SPECS[11],
    SPECS[12],
    SPECS[13],
    SPECS[14],
    SPECS[15],
    SPECS[16],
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
    out.extend_from_slice(b" [options] <file>|<directory> <command> [<argument>...]\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(b" [options] <file>|<directory> -c <command>\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] <file descriptor number>\n\nManage file locks from shell scripts.\n\nOptions:\n -s, --shared             get a shared lock\n -x, --exclusive          get an exclusive lock (default)\n -u, --unlock             remove a lock\n -n, --nb, --nonblocking  fail rather than wait\n -w, --timeout <secs>     wait for a limited amount of time\n -E, --conflict-exit-code <number>  exit code after conflict or timeout\n -o, --close              close file descriptor before running command\n -c, --command <command>  run a single command string through the shell\n -F, --no-fork            execute command without forking\n     --wait               same as --timeout\n     --fcntl              use fcntl(F_OFD_SETLK) rather than flock()\n     --start <offset>     starting offset for lock (implies --fcntl)\n     --length <number>    number of bytes to lock (implies --fcntl)\n     --verbose            increase verbosity\n\n -h, --help               display this help\n -V, --version            display version\n\nFor more details see flock(1).\n",
    );
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if args.is_empty() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"requires file descriptor, file or directory"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return EX_USAGE;
    }

    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS_WITH_HELP,
        GetoptMode::StopAtFirstNonOpt,
        true,
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return EX_USAGE;
        }
    };

    let mut lock_type = LOCK_EX;
    let mut block = true;
    let mut timeout: Option<(i64, i64)> = None;
    let mut conflict_exit_code = 1i32;
    let mut close_before_exec = false;
    let mut no_fork = false;
    let mut use_fcntl_ofd = false;
    let mut start: i64 = 0;
    let mut length: i64 = 0;
    let mut verbose = false;
    let mut cmd_from_opt: Option<&[u8]> = None;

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
                x if x == b's' as i32 => lock_type = LOCK_SH,
                x if x == b'x' as i32 => lock_type = LOCK_EX,
                x if x == b'u' as i32 => lock_type = LOCK_UN,
                x if x == b'n' as i32 => block = false,
                x if x == b'o' as i32 => close_before_exec = true,
                x if x == b'F' as i32 => no_fork = true,
                x if x == OPT_FCNTL => use_fcntl_ofd = true,
                x if x == OPT_VERBOSE => verbose = true,
                x if x == b'w' as i32 => {
                    let raw = arg.unwrap_or_default();
                    match parse_ul_timespec_or_err(program_name, raw, b"invalid timeout") {
                        Ok((sec, nsec)) => {
                            let usec = nsec / 1000;
                            if sec == 0 && usec == 0 {
                                block = false;
                                timeout = None;
                            } else {
                                timeout = Some((sec, usec));
                            }
                        }
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return EX_USAGE;
                        }
                    }
                }
                x if x == b'E' as i32 => {
                    match parse_ul_s32_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"invalid exit code",
                    ) {
                        Ok(c) if (0..=255).contains(&c) => conflict_exit_code = c,
                        Ok(_) => {
                            emit_stderr(
                                sys,
                                &format_ul_warnx(program_name, b"exit code out of range (expected 0..255)"),
                            );
                            return EX_USAGE;
                        }
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return EX_USAGE;
                        }
                    }
                }
                x if x == b'c' as i32 => cmd_from_opt = arg,
                x if x == OPT_START => {
                    use_fcntl_ofd = true;
                    match parse_ul_size_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"invalid start offset",
                    ) {
                        Ok(v) => start = v as i64,
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return EX_USAGE;
                        }
                    }
                }
                x if x == OPT_LENGTH => {
                    use_fcntl_ofd = true;
                    match parse_ul_size_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"invalid length",
                    ) {
                        Ok(v) => length = v as i64,
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return EX_USAGE;
                        }
                    }
                }
                _ => return EX_USAGE,
            },
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"requires file descriptor, file or directory"),
        );
        emit_stderr(sys, &format_ul_try_help(program_name));
        return EX_USAGE;
    }

    if no_fork && close_before_exec {
        emit_stderr(
            sys,
            &format_ul_warnx(
                program_name,
                b"the --no-fork and --close options are incompatible",
            ),
        );
        return EX_USAGE;
    }

    let mut shell_cmd: Option<&[u8]> = cmd_from_opt;
    let mut exec_argv: Vec<&[u8]> = Vec::new();
    let mut is_fd_only = false;

    if let Some(_cmd) = shell_cmd {
        if parsed.operands.len() != 1 {
            emit_stderr(
                sys,
                &format_ul_warnx(
                    program_name,
                    b"the --command option is incompatible with multiple arguments",
                ),
            );
            return EX_USAGE;
        }
    } else if parsed.operands.len() == 1 {
        is_fd_only = true;
    } else if parsed.operands.len() == 3
        && (parsed.operands[1] == b"-c" || parsed.operands[1] == b"--command")
    {
        shell_cmd = Some(parsed.operands[2]);
    } else if parsed.operands.len() == 2
        && (parsed.operands[1] == b"-c" || parsed.operands[1] == b"--command")
    {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"option -c requires an argument"),
        );
        return EX_USAGE;
    } else {
        exec_argv.extend_from_slice(&parsed.operands[1..]);
    }

    let mut opened_fd: Option<i32> = None;
    let fd = if is_fd_only {
        match parse_ul_s32_or_err(program_name, parsed.operands[0], b"bad file descriptor") {
            Ok(fd_num) if fd_num >= 0 => fd_num,
            _ => {
                emit_stderr(sys, &format_ul_warnx(program_name, b"bad file descriptor"));
                return 1;
            }
        }
    } else {
        let mode_kind = if use_fcntl_ofd && lock_type != LOCK_SH {
            2u8 // O_RDWR
        } else {
            0u8 // O_RDONLY
        };
        let target = parsed.operands[0];
        match sys.open_flock_file(target, mode_kind) {
            Ok((new_fd, _)) => {
                opened_fd = Some(new_fd);
                new_fd
            }
            Err(errno) => {
                let mut msg = b"cannot open lock file ".to_vec();
                msg.extend_from_slice(target);
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                return match errno {
                    12 | 23 | 24 | 28 => 71,
                    13 | 30 => 66,
                    _ => EX_UNAVAILABLE,
                };
            }
        }
    };

    if verbose {
        let msg = format!("{}: getting lock took 0.000000 seconds\n", String::from_utf8_lossy(short_program_name(program_name)));
        let _ = msg;
    }

    if let Err(errno) = sys.acquire_file_lock(
        fd,
        use_fcntl_ofd,
        lock_type,
        !block,
        start,
        length,
        if block { timeout } else { None },
    ) {
        if let Some(ofd) = opened_fd {
            let _ = sys.close_fd(ofd);
        }
        if errno == 11 || errno == 110 {
            if verbose {
                let kind = if !block { "nonblocking" } else { "timed out" };
                emit_stderr(
                    sys,
                    &format_ul_warnx(program_name, format!("failed to get lock ({kind})").as_bytes()),
                );
            }
            return conflict_exit_code;
        }
        emit_stderr(
            sys,
            &format_ul_warn(
                program_name,
                if use_fcntl_ofd {
                    b"fcntl"
                } else {
                    b"flock"
                },
                errno,
            ),
        );
        return 1;
    }

    let sh_owned = if shell_cmd.is_some() {
        Some(match sys.env_var(b"SHELL") {
            Some(v) if !v.is_empty() => v,
            _ => b"/bin/sh".to_vec(),
        })
    } else {
        None
    };

    let status = if let Some(cmd_str) = shell_cmd {
        let sh = sh_owned.as_deref().unwrap_or(b"/bin/sh");
        let sh_argv = [sh, b"-c", cmd_str];
        if no_fork {
            let e = sys.execvp(sh, &sh_argv);
            emit_stderr(sys, &format_ul_warn(program_name, sh, e));
            let _ = e;
            return EX_UNAVAILABLE;
        }
        match sys.fork_exec_wait_flock(
            if close_before_exec { Some(fd) } else { None },
            sh,
            &sh_argv,
            program_name,
        ) {
            Ok(rc) => rc,
            Err(errno) => {
                emit_stderr(sys, &format_ul_warn(program_name, b"fork failed", errno));
                71
            }
        }
    } else if !exec_argv.is_empty() {
        let cmd = exec_argv[0];
        if no_fork {
            let e = sys.execvp(cmd, &exec_argv);
            emit_stderr(sys, &format_ul_warn(program_name, cmd, e));
            return EX_UNAVAILABLE;
        }
        match sys.fork_exec_wait_flock(
            if close_before_exec { Some(fd) } else { None },
            cmd,
            &exec_argv,
            program_name,
        ) {
            Ok(rc) => rc,
            Err(errno) => {
                emit_stderr(sys, &format_ul_warn(program_name, b"fork failed", errno));
                71
            }
        }
    } else {
        0
    };

    if let Some(ofd) = opened_fd {
        let _ = sys.close_fd(ofd);
    }
    status
}
