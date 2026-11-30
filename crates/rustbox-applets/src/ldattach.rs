// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx,
    parse_ul_s32_or_err, parse_ul_u32_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const LDISC_TABLE: [(&[u8], i32); 19] = [
    (b"TTY", 0),
    (b"SLIP", 1),
    (b"MOUSE", 2),
    (b"PPP", 3),
    (b"STRIP", 4),
    (b"AX25", 5),
    (b"X25", 6),
    (b"6PACK", 7),
    (b"R3964", 9),
    (b"IRDA", 11),
    (b"HDLC", 13),
    (b"SYNC_PPP", 14),
    (b"SYNCPPP", 14),
    (b"HCI", 15),
    (b"GIGASET_M101", 16),
    (b"M101", 16),
    (b"GIGASET", 16),
    (b"PPS", 18),
    (b"GSM0710", 21),
];

const IFLAG_TABLE: [(&[u8], u32); 15] = [
    (b"IGNBRK", 1),
    (b"BRKINT", 2),
    (b"IGNPAR", 4),
    (b"PARMRK", 8),
    (b"INPCK", 16),
    (b"ISTRIP", 32),
    (b"INLCR", 64),
    (b"IGNCR", 128),
    (b"ICRNL", 256),
    (b"IUCLC", 512),
    (b"IXON", 1024),
    (b"IXANY", 2048),
    (b"IXOFF", 4096),
    (b"IMAXBEL", 8192),
    (b"IUTF8", 16384),
];

const SPECS: [OptSpec<'static>; 15] = [
    OptSpec {
        long: "debug",
        short: Some(b'd'),
        arg_kind: OptArgKind::None,
        val: b'd' as i32,
    },
    OptSpec {
        long: "speed",
        short: Some(b's'),
        arg_kind: OptArgKind::Required,
        val: b's' as i32,
    },
    OptSpec {
        long: "sevenbits",
        short: Some(b'7'),
        arg_kind: OptArgKind::None,
        val: b'7' as i32,
    },
    OptSpec {
        long: "eightbits",
        short: Some(b'8'),
        arg_kind: OptArgKind::None,
        val: b'8' as i32,
    },
    OptSpec {
        long: "noparity",
        short: Some(b'n'),
        arg_kind: OptArgKind::None,
        val: b'n' as i32,
    },
    OptSpec {
        long: "evenparity",
        short: Some(b'e'),
        arg_kind: OptArgKind::None,
        val: b'e' as i32,
    },
    OptSpec {
        long: "oddparity",
        short: Some(b'o'),
        arg_kind: OptArgKind::None,
        val: b'o' as i32,
    },
    OptSpec {
        long: "onestopbit",
        short: Some(b'1'),
        arg_kind: OptArgKind::None,
        val: b'1' as i32,
    },
    OptSpec {
        long: "twostopbits",
        short: Some(b'2'),
        arg_kind: OptArgKind::None,
        val: b'2' as i32,
    },
    OptSpec {
        long: "iflag",
        short: Some(b'i'),
        arg_kind: OptArgKind::Required,
        val: b'i' as i32,
    },
    OptSpec {
        long: "intro-command",
        short: Some(b'c'),
        arg_kind: OptArgKind::Required,
        val: b'c' as i32,
    },
    OptSpec {
        long: "pause",
        short: Some(b'p'),
        arg_kind: OptArgKind::Required,
        val: b'p' as i32,
    },
    OptSpec {
        long: "mtu",
        short: Some(b'm'),
        arg_kind: OptArgKind::Required,
        val: b'm' as i32,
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
        b" [options] <ldisc> <device>\n\nAttach a line discipline to a serial line.\n\nOptions:\n -d, --debug             print verbose messages to stderr\n -s, --speed <value>     set serial line speed\n -c, --intro-command <string> intro sent before ldattach\n -p, --pause <seconds>   pause between intro and ldattach\n -7, --sevenbits         set character size to 7 bits\n -8, --eightbits         set character size to 8 bits\n -n, --noparity          set parity to none\n -e, --evenparity        set parity to even\n -o, --oddparity         set parity to odd\n -1, --onestopbit        set stop bits to one\n -2, --twostopbits       set stop bits to two\n -i, --iflag [-]<iflag>  set input mode flag\n\n -h, --help              display this help\n -V, --version           display version\n\nOptions relevant to GSM0710:\n -m, --mtu <value>  set CMUX maximum frame size\n\nKnown <ldisc> names:\n  TTY           SLIP          MOUSE         PPP           STRIP       \n  AX25          X25           6PACK         R3964         IRDA        \n  HDLC          SYNC_PPP      SYNCPPP       HCI           GIGASET_M101\n  M101          GIGASET       PPS           GSM0710     \n\nKnown <iflag> names:\n  IGNBRK        BRKINT        IGNPAR        PARMRK        INPCK       \n  ISTRIP        INLCR         IGNCR         ICRNL         IUCLC       \n  IXON          IXANY         IXOFF         IMAXBEL       IUTF8       \n\nFor more details see ldattach(8).\n",
    );
    out
}

fn lookup_ldisc(arg: &[u8]) -> Option<i32> {
    for &(name, val) in &LDISC_TABLE {
        if arg.eq_ignore_ascii_case(name) {
            return Some(val);
        }
    }
    if !arg.is_empty() && arg.iter().all(|b| b.is_ascii_digit()) {
        if let Ok(s) = core::str::from_utf8(arg) {
            if let Ok(v) = s.parse::<i32>() {
                return Some(v);
            }
        }
    }
    None
}

fn parse_iflag_arg(arg: &[u8]) -> Option<(bool, u32)> {
    let (neg, body) = match arg.strip_prefix(b"-") {
        Some(rest) => (true, rest),
        None => (false, arg),
    };
    for &(name, val) in &IFLAG_TABLE {
        if body.eq_ignore_ascii_case(name) {
            return Some((neg, val));
        }
    }
    None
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

    let mut debug = false;
    let mut speed: i32 = 0;
    let mut bits: u8 = 0;
    let mut parity: u8 = 0;
    let mut stop: u8 = 0;
    let mut set_iflag: u32 = 0;
    let mut clr_iflag: u32 = 0;
    let mut intro: Option<&[u8]> = None;
    let mut pause_secs: u32 = 5;
    let mut gsm_mtu: u32 = 127;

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
                x if x == b'd' as i32 => debug = true,
                x if x == b's' as i32 => {
                    match parse_ul_s32_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"invalid speed argument",
                    ) {
                        Ok(s) => speed = s,
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return 1;
                        }
                    }
                }
                x if x == b'7' as i32 || x == b'8' as i32 => bits = x as u8,
                x if x == b'n' as i32 || x == b'e' as i32 || x == b'o' as i32 => parity = x as u8,
                x if x == b'1' as i32 || x == b'2' as i32 => stop = x as u8,
                x if x == b'i' as i32 => {
                    let raw = arg.unwrap_or_default();
                    let Some((neg, mask)) = parse_iflag_arg(raw) else {
                        let msg = format!(
                            "invalid iflag argument: '{}'",
                            String::from_utf8_lossy(raw)
                        );
                        emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
                        return 1;
                    };
                    if neg {
                        clr_iflag |= mask;
                    } else {
                        set_iflag |= mask;
                    }
                }
                x if x == b'c' as i32 => intro = arg,
                x if x == b'p' as i32 => {
                    match parse_ul_u32_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"invalid pause argument",
                    ) {
                        Ok(p) => pause_secs = p,
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return 1;
                        }
                    }
                }
                x if x == b'm' as i32 => {
                    match parse_ul_u32_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"invalid mtu argument",
                    ) {
                        Ok(m) => gsm_mtu = m,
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

    if parsed.operands.len() < 2 {
        emit_stderr(sys, &format_ul_warnx(program_name, b"not enough arguments"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let ldisc_arg = parsed.operands[0];
    let Some(ldisc) = lookup_ldisc(ldisc_arg) else {
        let msg = format!(
            "invalid line discipline argument: '{}'",
            String::from_utf8_lossy(ldisc_arg)
        );
        emit_stderr(sys, &format_ul_warnx(program_name, msg.as_bytes()));
        return 1;
    };

    let dev = parsed.operands[1];
    match sys.ldattach_run(
        dev,
        ldisc,
        speed,
        bits,
        parity,
        stop,
        set_iflag,
        clr_iflag,
        intro,
        pause_secs,
        gsm_mtu,
        debug,
        short_program_name(program_name),
    ) {
        Ok(()) => 0,
        Err((tag, errno)) => {
            match tag {
                0 => {
                    let mut msg = b"cannot open ".to_vec();
                    msg.extend_from_slice(dev);
                    emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                }
                1 => {
                    let mut msg = dev.to_vec();
                    msg.extend_from_slice(b" is not a serial line");
                    emit_stderr(sys, &format_ul_warnx(program_name, &msg));
                }
                2 => {
                    let mut msg = b"cannot get terminal attributes for ".to_vec();
                    msg.extend_from_slice(dev);
                    emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                }
                3 => {
                    let mut msg = b"cannot set terminal attributes for ".to_vec();
                    msg.extend_from_slice(dev);
                    emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                }
                4 => {
                    let mut msg = b"cannot write intro command to ".to_vec();
                    msg.extend_from_slice(dev);
                    emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                }
                5 => {
                    emit_stderr(
                        sys,
                        &format_ul_warn(program_name, b"cannot set line discipline", errno),
                    );
                }
                _ => {
                    emit_stderr(sys, &format_ul_warn(program_name, b"cannot fork", errno));
                }
            }
            1
        }
    }
}
