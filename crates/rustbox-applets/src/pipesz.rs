// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_errexec, format_ul_exclusive_err, format_ul_version, format_ul_warn,
    format_ul_warnx, parse_ul_s32_or_err, parse_ul_size_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const PROC_PIPE_MAX_SIZE: &[u8] = b"/proc/sys/fs/pipe-max-size";

const SPECS: [OptSpec<'static>; 12] = [
    OptSpec {
        long: "check",
        short: Some(b'c'),
        arg_kind: OptArgKind::None,
        val: b'c' as i32,
    },
    OptSpec {
        long: "fd",
        short: Some(b'n'),
        arg_kind: OptArgKind::Required,
        val: b'n' as i32,
    },
    OptSpec {
        long: "file",
        short: Some(b'f'),
        arg_kind: OptArgKind::Required,
        val: b'f' as i32,
    },
    OptSpec {
        long: "get",
        short: Some(b'g'),
        arg_kind: OptArgKind::None,
        val: b'g' as i32,
    },
    OptSpec {
        long: "help",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
    OptSpec {
        long: "quiet",
        short: Some(b'q'),
        arg_kind: OptArgKind::None,
        val: b'q' as i32,
    },
    OptSpec {
        long: "set",
        short: Some(b's'),
        arg_kind: OptArgKind::Required,
        val: b's' as i32,
    },
    OptSpec {
        long: "stdin",
        short: Some(b'i'),
        arg_kind: OptArgKind::None,
        val: b'i' as i32,
    },
    OptSpec {
        long: "stdout",
        short: Some(b'o'),
        arg_kind: OptArgKind::None,
        val: b'o' as i32,
    },
    OptSpec {
        long: "stderr",
        short: Some(b'e'),
        arg_kind: OptArgKind::None,
        val: b'e' as i32,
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

fn read_default_pipe_max(sys: &dyn Sys) -> Result<i32, i32> {
    let bytes = sys.read_file(PROC_PIPE_MAX_SIZE)?;
    let s = core::str::from_utf8(&bytes).map_err(|_| 22)?.trim();
    s.parse::<i32>().map_err(|_| 22)
}

fn help_text(program_name: &[u8], sys: &mut dyn Sys) -> Vec<u8> {
    let def_sz = match read_default_pipe_max(sys) {
        Ok(v) => v as u32,
        Err(errno) => {
            let mut msg = b"cannot parse ".to_vec();
            msg.extend_from_slice(PROC_PIPE_MAX_SIZE);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            u32::MAX
        }
    };
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(b" [options] [--set <size>] [--] [command]\n ");
    out.extend_from_slice(short);
    let body = format!(
        " [options] --get\n\nSet or examine pipe buffer sizes and optionally execute command.\n\nOptions:\n -g, --get          examine pipe buffers\n -s, --set <size>   the buffer size to be used (default: {def_sz})\n\n -f, --file <path>  act on a file\n -n, --fd <num>     act on a file descriptor\n -i, --stdin        act on standard input\n -o, --stdout       act on standard output\n -e, --stderr       act on standard error\n\n -c, --check        do not continue after an error\n -q, --quiet        do not warn of non-fatal errors\n -v, --verbose      provide detailed output\n\n -h, --help         display this help\n -V, --version      display version\n\nFor more details see pipesz(1).\n"
    );
    out.extend_from_slice(body.as_bytes());
    out
}

fn do_get(
    program_name: &[u8],
    fd: i32,
    name: &[u8],
    opt_check: bool,
    opt_quiet: bool,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    let sz = match sys.fcntl_pipe_getsz(fd) {
        Ok(s) => s,
        Err(errno) => {
            let mut msg = b"cannot get pipe buffer size of ".to_vec();
            msg.extend_from_slice(name);
            if opt_check {
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                return Err(1);
            } else if !opt_quiet {
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            }
            return Ok(());
        }
    };
    let used = sys.ioctl_fionread(fd).unwrap_or(0);
    let mut line = name.to_vec();
    line.extend_from_slice(format!("\t{sz}\t{used}\n").as_bytes());
    write_stdout_checked(sys, program_name, &line, 1)
}

fn do_set(
    program_name: &[u8],
    fd: i32,
    name: &[u8],
    opt_size: i32,
    opt_check: bool,
    opt_quiet: bool,
    opt_verbose: bool,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    match sys.fcntl_pipe_setsz(fd, opt_size) {
        Ok(sz) => {
            if opt_verbose {
                let mut msg = name.to_vec();
                msg.extend_from_slice(format!(" pipe buffer size set to {sz}").as_bytes());
                emit_stderr(sys, &format_ul_warnx(program_name, &msg));
            }
            Ok(())
        }
        Err(errno) => {
            let mut msg = b"cannot set pipe buffer size of ".to_vec();
            msg.extend_from_slice(name);
            if opt_check {
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                Err(1)
            } else {
                if !opt_quiet {
                    emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                }
                Ok(())
            }
        }
    }
}

fn do_fd(
    program_name: &[u8],
    fd: i32,
    opt_get: bool,
    opt_size: i32,
    opt_check: bool,
    opt_quiet: bool,
    opt_verbose: bool,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    let name = format!("fd {fd}");
    if opt_get {
        do_get(program_name, fd, name.as_bytes(), opt_check, opt_quiet, sys)
    } else {
        do_set(
            program_name,
            fd,
            name.as_bytes(),
            opt_size,
            opt_check,
            opt_quiet,
            opt_verbose,
            sys,
        )
    }
}

fn do_file(
    program_name: &[u8],
    path: &[u8],
    opt_get: bool,
    opt_size: i32,
    opt_check: bool,
    opt_quiet: bool,
    opt_verbose: bool,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    let fd = match sys.open_file_read(path) {
        Ok(fd) => fd,
        Err(errno) => {
            let mut msg = b"cannot open ".to_vec();
            msg.extend_from_slice(path);
            if opt_check {
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                return Err(1);
            } else if !opt_quiet {
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            }
            return Ok(());
        }
    };
    let res = if opt_get {
        do_get(program_name, fd, path, opt_check, opt_quiet, sys)
    } else {
        do_set(
            program_name,
            fd,
            path,
            opt_size,
            opt_check,
            opt_quiet,
            opt_verbose,
            sys,
        )
    };
    let _ = sys.close_fd(fd);
    res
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

    // Pass 1: honor --help / --version first, matching pipesz.c
    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name, sys);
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
            OptEvent::Option { val, .. } if val == b'h' as i32 => {
                let text = help_text(program_name, sys);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, .. } if val == b'V' as i32 => {
                let text = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            _ => {}
        }
    }

    let mut opt_check = false;
    let mut opt_get = false;
    let mut opt_quiet = false;
    let mut opt_verbose = false;
    let mut opt_size: Option<i32> = None;
    let mut n_opt_size = 0usize;
    let mut n_opt_pipe = 0usize;
    let mut saw_g = false;
    let mut saw_s = false;

    enum Target<'a> {
        Fd(i32),
        File(&'a [u8]),
    }
    let mut targets: Vec<Target<'_>> = Vec::new();

    for ev in &parsed.events {
        if let OptEvent::Option { val, arg } = *ev {
            match val {
                x if x == b'c' as i32 => opt_check = true,
                x if x == b'g' as i32 => {
                    if saw_s {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"set", b"get"),
                        );
                        return 1;
                    }
                    saw_g = true;
                    opt_get = true;
                }
                x if x == b's' as i32 => {
                    if saw_g {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"get", b"set"),
                        );
                        return 1;
                    }
                    saw_s = true;
                    match parse_ul_size_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"invalid size",
                    ) {
                        Ok(sz) => {
                            opt_size = Some(if sz >= i32::MAX as u64 {
                                i32::MAX
                            } else {
                                sz as i32
                            });
                            n_opt_size += 1;
                        }
                        Err(err) => {
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    }
                }
                x if x == b'e' as i32 => {
                    n_opt_pipe += 1;
                    targets.push(Target::Fd(2));
                }
                x if x == b'i' as i32 => {
                    n_opt_pipe += 1;
                    targets.push(Target::Fd(0));
                }
                x if x == b'o' as i32 => {
                    n_opt_pipe += 1;
                    targets.push(Target::Fd(1));
                }
                x if x == b'f' as i32 => {
                    n_opt_pipe += 1;
                    targets.push(Target::File(arg.unwrap_or_default()));
                }
                x if x == b'n' as i32 => {
                    match parse_ul_s32_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"invalid fd argument",
                    ) {
                        Ok(fd) => {
                            n_opt_pipe += 1;
                            targets.push(Target::Fd(fd));
                        }
                        Err(err) => {
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    }
                }
                x if x == b'q' as i32 => opt_quiet = true,
                x if x == b'v' as i32 => opt_verbose = true,
                _ => {}
            }
        }
    }

    if opt_get {
        if !parsed.operands.is_empty() {
            emit_stderr(
                sys,
                &format_ul_warnx(program_name, b"cannot specify a command with --get"),
            );
            return 1;
        }
        if opt_verbose && write_stdout_checked(sys, program_name, b"pipe\tsize\tunread\n", 1).is_err()
        {
            return 1;
        }
        if n_opt_pipe == 0 {
            return match do_fd(program_name, 0, true, 0, opt_check, opt_quiet, opt_verbose, sys) {
                Ok(()) => 0,
                Err(code) => code,
            };
        }
        for tgt in targets {
            let res = match tgt {
                Target::Fd(fd) => do_fd(program_name, fd, true, 0, opt_check, opt_quiet, opt_verbose, sys),
                Target::File(p) => do_file(program_name, p, true, 0, opt_check, opt_quiet, opt_verbose, sys),
            };
            if let Err(code) = res {
                return code;
            }
        }
        return 0;
    }

    let size = match opt_size {
        Some(v) => v,
        None => match read_default_pipe_max(sys) {
            Ok(v) if v >= 0 => v,
            Ok(_) => {
                let mut msg = b"cannot parse ".to_vec();
                msg.extend_from_slice(PROC_PIPE_MAX_SIZE);
                if opt_check {
                    emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                    return 1;
                } else if !opt_quiet {
                    emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                }
                -1
            }
            Err(errno) => {
                let mut msg = b"cannot parse ".to_vec();
                msg.extend_from_slice(PROC_PIPE_MAX_SIZE);
                if opt_check {
                    emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                    return 1;
                } else if !opt_quiet {
                    emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                }
                -1
            }
        },
    };

    if size >= 0 {
        if !opt_quiet && n_opt_size > 1 {
            emit_stderr(
                sys,
                &format_ul_warnx(program_name, b"using last specified size"),
            );
        }
        if n_opt_pipe == 0 {
            if let Err(code) = do_fd(program_name, 1, false, size, opt_check, opt_quiet, opt_verbose, sys) {
                return code;
            }
        } else {
            for tgt in targets {
                let res = match tgt {
                    Target::Fd(fd) => do_fd(program_name, fd, false, size, opt_check, opt_quiet, opt_verbose, sys),
                    Target::File(p) => do_file(program_name, p, false, size, opt_check, opt_quiet, opt_verbose, sys),
                };
                if let Err(code) = res {
                    return code;
                }
            }
        }
    }

    if let Some(&cmd) = parsed.operands.first() {
        let errno = sys.execvp(cmd, &parsed.operands);
        let (status, msg) = format_ul_errexec(program_name, cmd, errno);
        emit_stderr(sys, &msg);
        return status;
    }

    0
}
