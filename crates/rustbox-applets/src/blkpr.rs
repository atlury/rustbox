// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 7] = [
    OptSpec {
        long: "command",
        short: Some(b'c'),
        arg_kind: OptArgKind::Required,
        val: b'c' as i32,
    },
    OptSpec {
        long: "key",
        short: Some(b'k'),
        arg_kind: OptArgKind::Required,
        val: b'k' as i32,
    },
    OptSpec {
        long: "oldkey",
        short: Some(b'K'),
        arg_kind: OptArgKind::Required,
        val: b'K' as i32,
    },
    OptSpec {
        long: "flag",
        short: Some(b'f'),
        arg_kind: OptArgKind::Required,
        val: b'f' as i32,
    },
    OptSpec {
        long: "type",
        short: Some(b't'),
        arg_kind: OptArgKind::Required,
        val: b't' as i32,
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
        b" [options] <device>\n\nManage persistent reservations on a device.\n\nOptions:\n -c, --command <cmd>      command for persistent reservations\n -k, --key <num>          key to operate on\n -K, --oldkey <num>       old key to operate on\n -f, --flag <flag>        command flag\n -t, --type <type>        command type\n\n -h, --help               display this help\n -V, --version            display version\n\nArguments:\n\n <cmd> is a command; available commands are:\n  * register:\n    This command registers a new reservation if the key argument\n    is non-null. If no existing reservation exists oldkey must be zero, if\n    an existing reservation should be replaced oldkey must contain the old\n    reservation key. If the key argument is 0 it unregisters the existing\n    reservation passed in oldkey.\n\n  * reserve:\n    This command reserves the device and thus restricts access for other devices\n    based on the type argument.  The key argument must be the existing\n    reservation key for the device as acquired by the register, preempt,\n    preempt-abort commands.\n\n  * release:\n    This command releases the reservation specified by key and flags and thus\n    removes any access restriction implied by it.\n\n  * preempt:\n    This command releases the existing reservation referred to by old_key and\n    replaces it with a new reservation of type for the reservation key key.\n\n  * preempt-abort:\n    This command works like preempt except that it also aborts any outstanding\n    command sent over a connection identified by oldkey.\n\n  * clear:\n    This command unregisters both key and any other reservation key registered\n    with the device and drops any existing reservation.\n\n <flag> is a command flag; available flags are:\n  * ignore-key:\n    Ignore the existing reservation key.  This is commonly supported for\n    register command, and some implementation may support the flag for reserve\n    command.\n\n <type> is a command type; available types are:\n  * write-exclusive:\n    Only the initiator that owns the reservation can write to the device. Any\n    initiator can read from the device.\n\n  * exclusive-access:\n    Only the initiator that owns the reservation can access the device.\n\n  * write-exclusive-reg-only:\n    Only initiators with a registered key can write to the device, any initiator\n    can read from the device.\n\n  * exclusive-access-reg-only:\n    Only initiators with a registered key can access the device.\n\n  * write-exclusive-all-regs:\n    Only initiators with a registered key can write to the device. Any\n    initiator can read from the device.  All initiators with a registered\n    key are considered reservation holders.  Please reference the SPC spec\n    on the meaning of a reservation holder if you want to use this type.\n\n  * exclusive-access-all-regs:\n    Only initiators with a registered key can access the device. All initiators\n    with a registered key are considered reservation holders. Please reference\n    the SPC spec on the meaning of a reservation holder if you want to use this\n    type.\n\nFor more details see blkpr(8).\n",
    );
    out
}

fn parse_blkpr_u64(program_name: &[u8], arg: &[u8], errmsg: &[u8]) -> Result<u64, Vec<u8>> {
    let mut s = arg;
    while let Some(&b) = s.first() {
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
            s = &s[1..];
        } else {
            break;
        }
    }
    let digits = s.strip_prefix(b"+").unwrap_or(s);
    let (radix, body) = if let Some(rest) = digits.strip_prefix(b"0x").or_else(|| digits.strip_prefix(b"0X")) {
        (16u64, rest)
    } else if digits.starts_with(b"0") && digits.len() > 1 {
        (8u64, &digits[1..])
    } else {
        (10u64, digits)
    };
    let mut val = 0u64;
    let mut overflow = false;
    let valid = !body.is_empty()
        && body.iter().all(|&b| {
            let d = match b {
                b'0'..=b'9' => Some((b - b'0') as u64),
                b'a'..=b'f' if radix == 16 => Some((b - b'a' + 10) as u64),
                b'A'..=b'F' if radix == 16 => Some((b - b'A' + 10) as u64),
                _ => None,
            };
            let Some(digit) = d else {
                return false;
            };
            if digit >= radix {
                return false;
            }
            if let Some(next) = val.checked_mul(radix).and_then(|v| v.checked_add(digit)) {
                val = next;
            } else {
                overflow = true;
            }
            true
        });
    if !valid {
        let mut msg = errmsg.to_vec();
        msg.extend_from_slice(b": '");
        msg.extend_from_slice(arg);
        msg.push(b'\'');
        return Err(format_ul_warn(program_name, &msg, 22));
    }
    if overflow {
        let mut msg = errmsg.to_vec();
        msg.extend_from_slice(b": '");
        msg.extend_from_slice(arg);
        msg.push(b'\'');
        return Err(format_ul_warn(program_name, &msg, 34));
    }
    Ok(val)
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

    let mut cmd_id: Option<u8> = None;
    let mut key: u64 = 0;
    let mut oldkey: u64 = 0;
    let mut pr_type: u32 = 0;
    let mut flags: u32 = 0;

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
                x if x == b'c' as i32 => {
                    let v = arg.unwrap_or_default();
                    let id = if v == b"register" {
                        0u8
                    } else if v == b"reserve" {
                        1u8
                    } else if v == b"release" {
                        2u8
                    } else if v == b"preempt" {
                        3u8
                    } else if v == b"preempt-abort" {
                        4u8
                    } else if v == b"clear" {
                        5u8
                    } else {
                        emit_stderr(sys, &format_ul_warn(program_name, b"unknown command", 22));
                        return 1;
                    };
                    cmd_id = Some(id);
                }
                x if x == b'k' as i32 => {
                    match parse_blkpr_u64(
                        program_name,
                        arg.unwrap_or_default(),
                        b"failed to parse key",
                    ) {
                        Ok(k) => key = k,
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return 1;
                        }
                    }
                }
                x if x == b'K' as i32 => {
                    match parse_blkpr_u64(
                        program_name,
                        arg.unwrap_or_default(),
                        b"failed to parse old key",
                    ) {
                        Ok(k) => oldkey = k,
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return 1;
                        }
                    }
                }
                x if x == b'f' as i32 => {
                    let v = arg.unwrap_or_default();
                    if v == b"ignore-key" {
                        flags |= 1;
                    } else {
                        emit_stderr(sys, &format_ul_warn(program_name, b"unknown flag", 22));
                        return 1;
                    }
                }
                x if x == b't' as i32 => {
                    let v = arg.unwrap_or_default();
                    pr_type = if v == b"write-exclusive" {
                        1
                    } else if v == b"exclusive-access" {
                        2
                    } else if v == b"write-exclusive-reg-only" {
                        3
                    } else if v == b"exclusive-access-reg-only" {
                        4
                    } else if v == b"write-exclusive-all-regs" {
                        5
                    } else if v == b"exclusive-access-all-regs" {
                        6
                    } else {
                        emit_stderr(sys, &format_ul_warn(program_name, b"unknown type", 22));
                        return 1;
                    };
                }
                _ => return 1,
            },
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"no device specified"));
        return 1;
    }
    if parsed.operands.len() > 1 {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"unexpected number of arguments"),
        );
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let path = parsed.operands[0];
    let fd = match sys.open_wr_only_existing(path) {
        Ok(fd) => fd,
        Err(errno) => {
            let mut msg = b"cannot open ".to_vec();
            msg.extend_from_slice(path);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return 1;
        }
    };

    let res = match cmd_id {
        Some(id) => sys.blkpr_ioctl(fd, id, key, oldkey, pr_type, flags),
        None => {
            let _ = sys.close_fd(fd);
            emit_stderr(sys, &format_ul_warnx(program_name, b"no command specified"));
            return 1;
        }
    };
    let _ = sys.close_fd(fd);

    if let Err(errno) = res {
        emit_stderr(sys, &format_ul_warn(program_name, b"pr ioctl failed", errno));
        return 1;
    }
    0
}
