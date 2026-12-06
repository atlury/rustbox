// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx, parse_ul_s32_or_err,
    parse_ul_u64_or_err, uuid_variant_code, uuid_version_nibble,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const UUIDD_SOCKET_PATH: &[u8] = b"/run/uuidd/request";
const OP_GETPID: u8 = 0;
const OP_GET_OP: u8 = 1;
const OP_TIME_UUID: u8 = 2;
const OP_RANDOM_UUID: u8 = 3;
const OP_BULK_TIME_UUID: u8 = 4;
const OP_BULK_RANDOM_UUID: u8 = 5;

fn usage(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(rustbox_core::diag::short_program_name(program_name))
        .unwrap_or("uuidd");
    format!(
        concat!(
            "\nUsage:\n {prog} [options]\n\n",
            "A daemon for generating UUIDs.\n\n",
            "Options:\n",
            " -p, --pid <path>        path to pid file\n",
            " -s, --socket <path>     path to socket\n",
            " -T, --timeout <sec>     specify inactivity timeout\n",
            " -k, --kill              kill running daemon\n",
            " -r, --random            test random-based generation\n",
            " -t, --time              test time-based generation\n",
            " -n, --uuids <num>       request number of uuids\n",
            " -P, --no-pid            do not create pid file\n",
            " -F, --no-fork           do not daemonize using double-fork\n",
            " -S, --socket-activation do not create listening socket\n",
            " -C, --cont-clock[=<number>[hd]]\n",
            "                         activate continuous clock handling\n",
            " -d, --debug             run in debugging mode\n",
            " -q, --quiet             turn on quiet mode\n\n",
            " -h, --help              display this help\n",
            " -V, --version           display version\n\n",
            "For more details see uuidd(8).\n"
        ),
        prog = prog
    )
    .into_bytes()
}

fn format_uuid_lower(uu: &[u8; 16]) -> Vec<u8> {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        uu[0], uu[1], uu[2], uu[3], uu[4], uu[5], uu[6], uu[7],
        uu[8], uu[9], uu[10], uu[11], uu[12], uu[13], uu[14], uu[15]
    )
    .into_bytes()
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const SPECS: [OptSpec<'static>; 15] = [
        OptSpec { long: "pid", short: Some(b'p'), arg_kind: OptArgKind::Required, val: b'p' as i32 },
        OptSpec { long: "socket", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
        OptSpec { long: "timeout", short: Some(b'T'), arg_kind: OptArgKind::Required, val: b'T' as i32 },
        OptSpec { long: "kill", short: Some(b'k'), arg_kind: OptArgKind::None, val: b'k' as i32 },
        OptSpec { long: "random", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
        OptSpec { long: "time", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
        OptSpec { long: "uuids", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
        OptSpec { long: "no-pid", short: Some(b'P'), arg_kind: OptArgKind::None, val: b'P' as i32 },
        OptSpec { long: "no-fork", short: Some(b'F'), arg_kind: OptArgKind::None, val: b'F' as i32 },
        OptSpec { long: "socket-activation", short: Some(b'S'), arg_kind: OptArgKind::None, val: b'S' as i32 },
        OptSpec { long: "cont-clock", short: Some(b'C'), arg_kind: OptArgKind::Optional, val: b'C' as i32 },
        OptSpec { long: "debug", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
        OptSpec { long: "quiet", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    ];

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut socket_path: Vec<u8> = UUIDD_SOCKET_PATH.to_vec();
    let mut pidfile_path: Option<Vec<u8>> = None;
    let mut no_pid = false;
    let mut no_fork = false;
    let mut timeout_secs: u32 = 0;
    let mut do_kill = false;
    let mut do_type: Option<u8> = None;
    let mut num_uuids: i32 = 0;
    let mut quiet = false;
    let mut debug = false;

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                return if write_stdout_checked(sys, program_name, &usage(program_name), 1).is_err() {
                    1
                } else {
                    0
                };
            }
            OptEvent::Version => {
                let ver = format_ul_version(program_name);
                return if write_stdout_checked(sys, program_name, &ver, 1).is_err() { 1 } else { 0 };
            }
            OptEvent::Option { val, arg } => match *val {
                x if x == b'h' as i32 => {
                    return if write_stdout_checked(sys, program_name, &usage(program_name), 1).is_err() {
                        1
                    } else {
                        0
                    };
                }
                x if x == b'V' as i32 => {
                    let ver = format_ul_version(program_name);
                    return if write_stdout_checked(sys, program_name, &ver, 1).is_err() { 1 } else { 0 };
                }
                x if x == b'p' as i32 => pidfile_path = Some(arg.as_deref().unwrap_or(b"").to_vec()),
                x if x == b'P' as i32 => no_pid = true,
                x if x == b'F' as i32 => no_fork = true,
                x if x == b's' as i32 => socket_path = arg.as_deref().unwrap_or(b"").to_vec(),
                x if x == b'T' as i32 => {
                    let a = arg.as_deref().unwrap_or(b"");
                    match parse_ul_u64_or_err(program_name, a, b"failed to parse --timeout") {
                        Ok(v) => timeout_secs = v.min(u64::from(u32::MAX)) as u32,
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return 1;
                        }
                    }
                }
                x if x == b'k' as i32 => do_kill = true,
                x if x == b'r' as i32 => {
                    if do_type.is_some() {
                        emit_stderr(sys, &format_ul_warnx(program_name, b"Both --time and --random specified."));
                        return 1;
                    }
                    do_type = Some(OP_RANDOM_UUID);
                }
                x if x == b't' as i32 => {
                    if do_type.is_some() {
                        emit_stderr(sys, &format_ul_warnx(program_name, b"Both --time and --random specified."));
                        return 1;
                    }
                    do_type = Some(OP_TIME_UUID);
                }
                x if x == b'n' as i32 => {
                    let a = arg.as_deref().unwrap_or(b"");
                    num_uuids = match parse_ul_s32_or_err(program_name, a, b"failed to parse --uuids") {
                        Ok(n) => n,
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return 1;
                        }
                    };
                }
                x if x == b'd' as i32 => debug = true,
                x if x == b'q' as i32 => quiet = true,
                _ => {}
            },
        }
    }

    if !parsed.operands.is_empty() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"unexpected options"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    if do_type.is_none() && num_uuids > 0 {
        do_type = Some(OP_RANDOM_UUID);
    }

    if let Some(op_base) = do_type {
        let mut req = Vec::with_capacity(5);
        let op = if num_uuids > 0 {
            if op_base == OP_RANDOM_UUID { OP_BULK_RANDOM_UUID } else { OP_BULK_TIME_UUID }
        } else {
            op_base
        };
        req.push(op);
        if num_uuids > 0 {
            req.extend_from_slice(&num_uuids.to_ne_bytes());
        }
        let max_reply = 4096usize;
        match sys.unix_stream_call_uuidd(&socket_path, &req, max_reply) {
            Ok(reply) => {
                if !quiet {
                    let mut out = Vec::new();
                    if op == OP_BULK_RANDOM_UUID {
                        if reply.len() >= 4 {
                            let n = i32::from_ne_bytes([reply[0], reply[1], reply[2], reply[3]])
                                .max(0) as usize;
                            out.extend_from_slice(b"List of UUIDs:\n");
                            for k in 0..n {
                                let off = 4 + k * 16;
                                if off + 16 > reply.len() {
                                    break;
                                }
                                let mut uu = [0u8; 16];
                                uu.copy_from_slice(&reply[off..off + 16]);
                                let _ = (uuid_variant_code(uu[8]), uuid_version_nibble(uu[6]));
                                out.push(b'\t');
                                out.extend_from_slice(&format_uuid_lower(&uu));
                                out.push(b'\n');
                            }
                        }
                    } else if op == OP_BULK_TIME_UUID {
                        if reply.len() >= 20 {
                            let mut base = [0u8; 16];
                            base.copy_from_slice(&reply[0..16]);
                            let n = i32::from_ne_bytes([reply[16], reply[17], reply[18], reply[19]])
                                .max(0) as usize;
                            let t_low = u64::from(u32::from_be_bytes([base[0], base[1], base[2], base[3]]));
                            let t_mid = u64::from(u16::from_be_bytes([base[4], base[5]]));
                            let hi_ver = u16::from_be_bytes([base[6], base[7]]);
                            let t_hi = u64::from(hi_ver & 0x0fff);
                            let ver = hi_ver & 0xf000;
                            let base_ticks = (t_hi << 48) | (t_mid << 32) | t_low;
                            out.extend_from_slice(b"List of UUIDs:\n");
                            for k in 0..n {
                                let tk = base_ticks.wrapping_add(k as u64);
                                let mut uu = base;
                                uu[0..4].copy_from_slice(&((tk & 0xffff_ffff) as u32).to_be_bytes());
                                uu[4..6].copy_from_slice(&(((tk >> 32) & 0xffff) as u16).to_be_bytes());
                                uu[6..8].copy_from_slice(&((((tk >> 48) & 0x0fff) as u16) | ver).to_be_bytes());
                                out.push(b'\t');
                                out.extend_from_slice(&format_uuid_lower(&uu));
                                out.push(b'\n');
                            }
                        }
                    } else if reply.len() >= 16 {
                        let mut uu = [0u8; 16];
                        uu.copy_from_slice(&reply[0..16]);
                        let _ = (uuid_variant_code(uu[8]), uuid_version_nibble(uu[6]));
                        out.extend_from_slice(&format_uuid_lower(&uu));
                        out.push(b'\n');
                    }
                    if !out.is_empty() && write_stdout_checked(sys, program_name, &out, 1).is_err() {
                        return 1;
                    }
                }
                return 0;
            }
            Err((stage, errno)) => {
                let msg = format!(
                    "error calling uuidd daemon ({})",
                    core::str::from_utf8(stage).unwrap_or("connect")
                );
                emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                return 1;
            }
        }
    }

    if do_kill {
        let req = [OP_GETPID];
        match sys.unix_stream_call_uuidd(&socket_path, &req, 64) {
            Ok(reply) => {
                let end = reply.iter().position(|&b| b == 0).unwrap_or(reply.len());
                if let Some(pid) = core::str::from_utf8(&reply[..end])
                    .ok()
                    .and_then(|s| s.trim().parse::<i32>().ok())
                {
                    if pid > 0 {
                        let _ = sys.kill_signal(pid, 15);
                        if !quiet {
                            let s = format!("Killed uuidd running at pid {pid}.\n");
                            let _ = write_stdout_checked(sys, program_name, s.as_bytes(), 1);
                        }
                    }
                }
                return 0;
            }
            Err((stage, errno)) => {
                if errno == 2 || errno == 111 {
                    return 0;
                }
                let msg = format!(
                    "error calling uuidd daemon ({})",
                    core::str::from_utf8(stage).unwrap_or("connect")
                );
                emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                return 1;
            }
        }
    }

    let _ = OP_GET_OP;
    let pfile = if no_pid { None } else { pidfile_path.as_deref() };
    match sys.uuidd_serve_daemon(&socket_path, pfile, timeout_secs, !debug && !no_fork, quiet, debug) {
        Ok(()) => 0,
        Err((msg, errno)) => {
            if !quiet {
                if errno == 17 {
                    emit_stderr(sys, &format_ul_warnx(program_name, msg));
                } else {
                    emit_stderr(sys, &format_ul_warn(program_name, msg, errno));
                }
            }
            1
        }
    }
}
