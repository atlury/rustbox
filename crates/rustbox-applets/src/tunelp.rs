// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx,
    parse_ul_s64_range_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const EXIT_LP_BADVAL: i32 = 3;
const EXIT_LP_IO_ERR: i32 = 4;

const LPCHAR: u64 = 0x0601;
const LPTIME: u64 = 0x0602;
const LPABORT: u64 = 0x0604;
const LPSETIRQ: u64 = 0x0605;
const LPGETIRQ: u64 = 0x0606;
const LPWAIT: u64 = 0x0608;
const LPCAREFUL: u64 = 0x0609;
const LPABORTOPEN: u64 = 0x060a;
const LPGETSTATUS: u64 = 0x060b;
const LPRESET: u64 = 0x060c;

const LP_PBUSY: i32 = 0x80;
const LP_PACK: i32 = 0x40;
const LP_POUTPA: i32 = 0x20;
const LP_PSELECD: i32 = 0x10;
const LP_PERRORP: i32 = 0x08;

const SPECS: [OptSpec<'static>; 15] = [
    OptSpec {
        long: "irq",
        short: Some(b'i'),
        arg_kind: OptArgKind::Required,
        val: b'i' as i32,
    },
    OptSpec {
        long: "time",
        short: Some(b't'),
        arg_kind: OptArgKind::Required,
        val: b't' as i32,
    },
    OptSpec {
        long: "chars",
        short: Some(b'c'),
        arg_kind: OptArgKind::Required,
        val: b'c' as i32,
    },
    OptSpec {
        long: "wait",
        short: Some(b'w'),
        arg_kind: OptArgKind::Required,
        val: b'w' as i32,
    },
    OptSpec {
        long: "abort",
        short: Some(b'a'),
        arg_kind: OptArgKind::Required,
        val: b'a' as i32,
    },
    OptSpec {
        long: "check-status",
        short: Some(b'o'),
        arg_kind: OptArgKind::Required,
        val: b'o' as i32,
    },
    OptSpec {
        long: "careful",
        short: Some(b'C'),
        arg_kind: OptArgKind::Required,
        val: b'C' as i32,
    },
    OptSpec {
        long: "status",
        short: Some(b's'),
        arg_kind: OptArgKind::None,
        val: b's' as i32,
    },
    OptSpec {
        long: "reset",
        short: Some(b'r'),
        arg_kind: OptArgKind::None,
        val: b'r' as i32,
    },
    OptSpec {
        long: "print-irq",
        short: Some(b'q'),
        arg_kind: OptArgKind::Required,
        val: b'q' as i32,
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
    OptSpec {
        long: "",
        short: Some(b'v'),
        arg_kind: OptArgKind::None,
        val: b'v' as i32,
    },
    OptSpec {
        long: "",
        short: Some(b'T'),
        arg_kind: OptArgKind::Required,
        val: b'T' as i32,
    },
    OptSpec {
        long: "",
        short: None,
        arg_kind: OptArgKind::None,
        val: 0,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options] <device>\n\nSet various parameters for the line printer.\n\nOptions:\n -i, --irq <num>              specify parallel port irq\n -t, --time <ms>              driver wait time in milliseconds\n -c, --chars <num>            number of output characters before sleep\n -w, --wait <us>              strobe wait in micro seconds\n -a, --abort <on|off>         abort on error\n -o, --check-status <on|off>  check printer status before printing\n -C, --careful <on|off>       extra checking to status check\n -s, --status                 query printer status\n -r, --reset                  reset the port\n -q, --print-irq <on|off>     display current irq setting\n\n -h, --help                   display this help\n -V, --version                display version\n\nFor more details see tunelp(8).\n",
    );
    out
}

fn parse_switch_on_off(program_name: &[u8], arg: &[u8], sys: &mut dyn Sys) -> Result<i64, i32> {
    if arg.eq_ignore_ascii_case(b"on") {
        Ok(1)
    } else if arg.eq_ignore_ascii_case(b"off") {
        Ok(0)
    } else {
        let mut msg = b"unsupported argument: ".to_vec();
        msg.extend_from_slice(arg);
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        Err(EXIT_LP_BADVAL)
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if args.is_empty() {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"not enough arguments"),
        );
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS[..14],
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

    let mut cmds: Vec<(u64, i64)> = Vec::new();
    let mut show_irq = 1i64;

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
                x if x == b'v' as i32 || x == b'V' as i32 => {
                    let text = format_ul_version(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(code) => code,
                    };
                }
                x if x == b'i' as i32 || x == b't' as i32 || x == b'c' as i32 || x == b'w' as i32 => {
                    let op = match x {
                        y if y == b'i' as i32 => LPSETIRQ,
                        y if y == b't' as i32 => LPTIME,
                        y if y == b'c' as i32 => LPCHAR,
                        _ => LPWAIT,
                    };
                    match parse_ul_s64_range_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"argument error",
                        i64::MIN,
                        i64::MAX,
                    ) {
                        Ok(v) => cmds.push((op, v)),
                        Err(err) => {
                            emit_stderr(sys, &err);
                            return EXIT_LP_BADVAL;
                        }
                    }
                }
                x if x == b'a' as i32 || x == b'o' as i32 || x == b'C' as i32 => {
                    let op = match x {
                        y if y == b'a' as i32 => LPABORT,
                        y if y == b'o' as i32 => LPABORTOPEN,
                        _ => LPCAREFUL,
                    };
                    match parse_switch_on_off(program_name, arg.unwrap_or_default(), sys) {
                        Ok(v) => cmds.push((op, v)),
                        Err(code) => return code,
                    }
                }
                x if x == b'q' as i32 => {
                    match parse_switch_on_off(program_name, arg.unwrap_or_default(), sys) {
                        Ok(v) => show_irq = v,
                        Err(code) => return code,
                    }
                }
                x if x == b's' as i32 => {
                    show_irq = 0;
                    cmds.push((LPGETSTATUS, 0));
                }
                x if x == b'r' as i32 => {
                    cmds.push((LPRESET, 0));
                }
                _ => {
                    emit_stderr(sys, &format_ul_try_help(program_name));
                    return 1;
                }
            },
        }
    }

    if parsed.operands.len() != 1 {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"no device specified"),
        );
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let filename = parsed.operands[0];
    let fd = match sys.open_tunelp_fd(filename) {
        Ok(fd) => fd,
        Err(errno) => {
            emit_stderr(sys, &format_ul_warn(program_name, filename, errno));
            return 1;
        }
    };

    let st = match sys.fstat_fd(fd) {
        Ok(s) => s,
        Err(errno) => {
            let _ = sys.close_fd(fd);
            let mut msg = filename.to_vec();
            msg.extend_from_slice(b": stat() failed");
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return 1;
        }
    };
    if (st.mode & 0o170000) != 0o020000 {
        let _ = sys.close_fd(fd);
        let mut msg = filename.to_vec();
        msg.extend_from_slice(b" not an lp device");
        emit_stderr(sys, &format_ul_warnx(program_name, &msg));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let offset = match sys.ioctl_int_out(fd, LPGETIRQ, 0) {
        Err(22) => 0x0600u64,
        _ => 0,
    };

    for (op, val) in cmds {
        if op == LPGETSTATUS {
            let sentinel = 0xdead_beefu32 as i32;
            match sys.ioctl_int_out(fd, LPGETSTATUS - offset, sentinel) {
                Err(_) => emit_stderr(sys, &format_ul_warnx(program_name, b"LPGETSTATUS error")),
                Ok((retval, mut status)) => {
                    if status == sentinel {
                        status = retval;
                    }
                    let mut line = filename.to_vec();
                    line.extend_from_slice(format!(" status is {status}").as_bytes());
                    if (status & LP_PBUSY) == 0 {
                        line.extend_from_slice(b", busy");
                    }
                    if (status & LP_PACK) == 0 {
                        line.extend_from_slice(b", ready");
                    }
                    if (status & LP_POUTPA) != 0 {
                        line.extend_from_slice(b", out of paper");
                    }
                    if (status & LP_PSELECD) != 0 {
                        line.extend_from_slice(b", on-line");
                    }
                    if (status & LP_PERRORP) == 0 {
                        line.extend_from_slice(b", error");
                    }
                    line.push(b'\n');
                    let _ = write_stdout_checked(sys, program_name, &line, 1);
                }
            }
        } else if let Err(errno) = sys.ioctl_val(fd, op - offset, val) {
            emit_stderr(sys, &format_ul_warn(program_name, b"ioctl failed", errno));
        }
    }

    if show_irq != 0 {
        let sentinel = 0xdead_beefu32 as i32;
        match sys.ioctl_int_out(fd, LPGETIRQ - offset, sentinel) {
            Err(errno) => {
                let _ = sys.close_fd(fd);
                emit_stderr(sys, &format_ul_warn(program_name, b"LPGETIRQ error", errno));
                return EXIT_LP_IO_ERR;
            }
            Ok((retval, mut irq)) => {
                if irq == sentinel {
                    irq = retval;
                }
                let mut line = filename.to_vec();
                if irq != 0 {
                    line.extend_from_slice(format!(" using IRQ {irq}\n").as_bytes());
                } else {
                    line.extend_from_slice(b" using polling\n");
                }
                let _ = write_stdout_checked(sys, program_name, &line, 1);
            }
        }
    }

    let _ = sys.close_fd(fd);
    0
}
