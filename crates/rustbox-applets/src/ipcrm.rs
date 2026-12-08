// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx, parse_ul_s32_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IpcKind {
    Shm,
    Msg,
    Sem,
}

impl IpcKind {
    fn code(self) -> u8 {
        match self {
            Self::Shm => 0,
            Self::Msg => 1,
            Self::Sem => 2,
        }
    }
}

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [options]\n {p} shm|msg|sem <id>...\n\nRemove certain IPC resources.\n\nOptions:\n -m, --shmem-id <id>           remove shared memory segment by id\n -M, --shmem-key <key>         remove shared memory segment by key\n     --posix-shmem <name>      remove POSIX shared memory segment by name\n -q, --queue-id <id>           remove message queue by id\n -Q, --queue-key <key>         remove message queue by key\n     --posix-mqueue <name>     remove POSIX message queue by name\n -s, --semaphore-id <id>       remove semaphore by id\n -S, --semaphore-key <key>     remove semaphore by key\n     --posix-semaphore <name>  remove POSIX semaphore by name\n -a, --all[=shm|pshm|msg|pmsg|sem|psem]\n                               remove all (in the specified category)\n -v, --verbose                 explain what is being done\n\n -h, --help                 display this help\n -V, --version              display version\n\nFor more details see ipcrm(1).\n"
    )
    .into_bytes()
}

fn parse_key(prog: &[u8], s: &[u8]) -> Result<i32, Vec<u8>> {
    let trimmed = s.trim_ascii();
    if trimmed.is_empty() {
        let mut msg = b"failed to parse argument: '".to_vec();
        msg.extend_from_slice(s);
        msg.push(b'\'');
        return Err(format_ul_warnx(prog, &msg));
    }
    let (neg, body) = if let Some(rest) = trimmed.strip_prefix(b"-") {
        (true, rest)
    } else if let Some(rest) = trimmed.strip_prefix(b"+") {
        (false, rest)
    } else {
        (false, trimmed)
    };
    let parsed = if let Some(hex) = body.strip_prefix(b"0x").or_else(|| body.strip_prefix(b"0X")) {
        u64::from_str_radix(core::str::from_utf8(hex).map_err(|_| ()).unwrap_or(""), 16).ok()
    } else if body.starts_with(b"0") && body.len() > 1 {
        u64::from_str_radix(core::str::from_utf8(body).map_err(|_| ()).unwrap_or(""), 8).ok()
    } else {
        core::str::from_utf8(body).ok().and_then(|t| t.parse::<u64>().ok())
    };
    let Some(v) = parsed else {
        let mut msg = b"failed to parse argument: '".to_vec();
        msg.extend_from_slice(s);
        msg.push(b'\'');
        return Err(format_ul_warnx(prog, &msg));
    };
    let key = if neg {
        (v as i64).wrapping_neg() as i32
    } else {
        v as i32
    };
    if key == 0 {
        let mut msg = b"key (".to_vec();
        msg.extend_from_slice(s);
        msg.extend_from_slice(b") matches IPC_PRIVATE");
        return Err(format_ul_warnx(prog, &msg));
    }
    Ok(key)
}

fn remove_id(sys: &mut dyn Sys, prog: &[u8], kind: IpcKind, id: i32, verbose: bool) -> i32 {
    if verbose {
        let what = match kind {
            IpcKind::Shm => "shared memory segment",
            IpcKind::Msg => "message queue",
            IpcKind::Sem => "semaphore",
        };
        let line = format!("removing {what} id `{id}'\n");
        let _ = emit_out(sys, prog, line.as_bytes());
    }
    match sys.sysv_ipc_rmid(kind.code(), id) {
        Ok(()) => 0,
        Err(e) => {
            let msg = match e {
                22 => format!("invalid id ({id})"),       // EINVAL
                43 => format!("already removed id ({id})"), // EIDRM
                1 | 13 => format!("permission denied for id ({id})"),
                _ => {
                    emit_stderr(sys, &format_ul_warn(prog, b"id failed", e));
                    return 1;
                }
            };
            emit_stderr(sys, &format_ul_warnx(prog, msg.as_bytes()));
            1
        }
    }
}

fn lookup_key_id(sys: &dyn Sys, kind: IpcKind, target_key: i32) -> Option<i32> {
    let maxid = sys.sysv_ipc_maxid(kind.code()).ok()?;
    for idx in 0..=maxid {
        if let Ok((id, key)) = sys.sysv_ipc_stat_id(kind.code(), idx) {
            if key == target_key {
                return Some(id);
            }
        }
    }
    None
}

fn remove_all_kind(sys: &mut dyn Sys, prog: &[u8], kind: IpcKind, verbose: bool) -> i32 {
    let Ok(maxid) = sys.sysv_ipc_maxid(kind.code()) else {
        return 0;
    };
    let mut rc = 0;
    for idx in 0..=maxid {
        if let Ok((id, _key)) = sys.sysv_ipc_stat_id(kind.code(), idx) {
            if remove_id(sys, prog, kind, id, verbose) != 0 {
                rc = 1;
            }
        }
    }
    rc
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);

    if args.is_empty() {
        let mut msg = format_ul_warnx(prog, b"bad usage");
        msg.extend_from_slice(&format_ul_try_help(prog));
        emit_stderr(sys, &msg);
        return 1;
    }

    // Check legacy syntax: ipcrm shm|msg|sem id...
    let mut verbose = false;
    if matches!(args[0], b"shm" | b"msg" | b"sem") {
        let kind = match args[0] {
            b"shm" => IpcKind::Shm,
            b"msg" => IpcKind::Msg,
            b"sem" => IpcKind::Sem,
            _ => unreachable!(),
        };
        if args.len() < 2 {
            let mut msg = format_ul_warnx(prog, b"bad usage");
            msg.extend_from_slice(&format_ul_try_help(prog));
            emit_stderr(sys, &msg);
            return 1;
        }
        let mut rc = 0;
        for &arg in &args[1..] {
            if arg == b"-v" || arg == b"--verbose" {
                verbose = true;
                continue;
            }
            match parse_ul_s32_or_err(prog, arg, b"failed to parse argument") {
                Ok(id) => {
                    if remove_id(sys, prog, kind, id, verbose) != 0 {
                        rc = 1;
                    }
                }
                Err(e) => {
                    emit_stderr(sys, &e);
                    return 1;
                }
            }
        }
        return rc;
    }

    #[derive(Clone)]
    enum Op<'a> {
        Id(IpcKind, &'a [u8]),
        Key(IpcKind, &'a [u8]),
        All(Option<IpcKind>),
        Posix(u8, &'a [u8]),
    }

    const OPT_PSHM: i32 = 256;
    const OPT_PMQ: i32 = 257;
    const OPT_PSEM: i32 = 258;

    let specs = [
        OptSpec { long: "shmem-id", short: Some(b'm'), arg_kind: OptArgKind::Required, val: b'm' as i32 },
        OptSpec { long: "shmem-key", short: Some(b'M'), arg_kind: OptArgKind::Required, val: b'M' as i32 },
        OptSpec { long: "queue-id", short: Some(b'q'), arg_kind: OptArgKind::Required, val: b'q' as i32 },
        OptSpec { long: "queue-key", short: Some(b'Q'), arg_kind: OptArgKind::Required, val: b'Q' as i32 },
        OptSpec { long: "semaphore-id", short: Some(b's'), arg_kind: OptArgKind::Required, val: b's' as i32 },
        OptSpec { long: "semaphore-key", short: Some(b'S'), arg_kind: OptArgKind::Required, val: b'S' as i32 },
        OptSpec { long: "all", short: Some(b'a'), arg_kind: OptArgKind::Optional, val: b'a' as i32 },
        OptSpec { long: "posix-shmem", short: None, arg_kind: OptArgKind::Required, val: OPT_PSHM },
        OptSpec { long: "posix-mqueue", short: None, arg_kind: OptArgKind::Required, val: OPT_PMQ },
        OptSpec { long: "posix-semaphore", short: None, arg_kind: OptArgKind::Required, val: OPT_PSEM },
        OptSpec { long: "verbose", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    ];

    let parsed = match parse_getopt_long(
        prog,
        args,
        &specs,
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

    let mut ops: Vec<Op<'_>> = Vec::new();
    let positionals = parsed.operands;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, prog, &format_help(prog)),
            OptEvent::Version => return emit_out(sys, prog, &format_ul_version(prog)),
            OptEvent::Option { val, arg } => match val {
                x if x == b'm' as i32 => {
                    if let Some(v) = arg {
                        ops.push(Op::Id(IpcKind::Shm, v));
                    }
                }
                x if x == b'M' as i32 => {
                    if let Some(v) = arg {
                        ops.push(Op::Key(IpcKind::Shm, v));
                    }
                }
                x if x == b'q' as i32 => {
                    if let Some(v) = arg {
                        ops.push(Op::Id(IpcKind::Msg, v));
                    }
                }
                x if x == b'Q' as i32 => {
                    if let Some(v) = arg {
                        ops.push(Op::Key(IpcKind::Msg, v));
                    }
                }
                x if x == b's' as i32 => {
                    if let Some(v) = arg {
                        ops.push(Op::Id(IpcKind::Sem, v));
                    }
                }
                x if x == b'S' as i32 => {
                    if let Some(v) = arg {
                        ops.push(Op::Key(IpcKind::Sem, v));
                    }
                }
                x if x == b'a' as i32 => match arg {
                    None => ops.push(Op::All(None)),
                    Some(v) => {
                        let kind = match v {
                            b"shm" => IpcKind::Shm,
                            b"msg" => IpcKind::Msg,
                            b"sem" => IpcKind::Sem,
                            _ => {
                                let mut m = b"unknown argument: ".to_vec();
                                m.extend_from_slice(v);
                                emit_stderr(sys, &format_ul_warnx(prog, &m));
                                return 1;
                            }
                        };
                        ops.push(Op::All(Some(kind)));
                    }
                },
                OPT_PSHM => {
                    if let Some(v) = arg {
                        ops.push(Op::Posix(0, v));
                    }
                }
                OPT_PSEM => {
                    if let Some(v) = arg {
                        ops.push(Op::Posix(1, v));
                    }
                }
                OPT_PMQ => {
                    if let Some(v) = arg {
                        ops.push(Op::Posix(2, v));
                    }
                }
                x if x == b'v' as i32 => verbose = true,
                x if x == b'h' as i32 => return emit_out(sys, prog, &format_help(prog)),
                x if x == b'V' as i32 => return emit_out(sys, prog, &format_ul_version(prog)),
                _ => {}
            },
        }
    }

    if !positionals.is_empty() || ops.is_empty() {
        let mut msg = format_ul_warnx(prog, b"bad usage");
        msg.extend_from_slice(&format_ul_try_help(prog));
        emit_stderr(sys, &msg);
        return 1;
    }

    let mut rc = 0;
    for op in ops {
        match op {
            Op::Id(kind, s) => {
                let mut err_label = b"failed to parse argument: '".to_vec();
                err_label.extend_from_slice(s);
                err_label.push(b'\'');
                // Parse via parse_ul_s32_or_err without prefixing colon twice if invalid;
                // Wait: util-linux prints `ipcrm: failed to parse argument: 'invalid'\n`.
                let Ok(txt) = core::str::from_utf8(s) else {
                    emit_stderr(sys, &format_ul_warnx(prog, &err_label));
                    return 1;
                };
                let Ok(id) = txt.parse::<i32>() else {
                    emit_stderr(sys, &format_ul_warnx(prog, &err_label));
                    return 1;
                };
                if remove_id(sys, prog, kind, id, verbose) != 0 {
                    rc = 1;
                }
            }
            Op::Key(kind, s) => match parse_key(prog, s) {
                Ok(key) => {
                    if let Some(id) = lookup_key_id(sys, kind, key) {
                        if remove_id(sys, prog, kind, id, verbose) != 0 {
                            rc = 1;
                        }
                    } else {
                        let mut msg = b"invalid key (".to_vec();
                        msg.extend_from_slice(s);
                        msg.push(b')');
                        emit_stderr(sys, &format_ul_warnx(prog, &msg));
                        rc = 1;
                    }
                }
                Err(e) => {
                    emit_stderr(sys, &e);
                    return 1;
                }
            },
            Op::All(None) => {
                for k in [IpcKind::Shm, IpcKind::Msg, IpcKind::Sem] {
                    if remove_all_kind(sys, prog, k, verbose) != 0 {
                        rc = 1;
                    }
                }
            }
            Op::All(Some(k)) => {
                if remove_all_kind(sys, prog, k, verbose) != 0 {
                    rc = 1;
                }
            }
            Op::Posix(kind, name) => {
                if verbose {
                    let line = format!("removing `{}`\n", String::from_utf8_lossy(name));
                    let _ = emit_out(sys, prog, line.as_bytes());
                }
                let stripped = name.strip_prefix(b"/").unwrap_or(name);
                if stripped.is_empty()
                    || stripped == b"."
                    || stripped == b".."
                    || stripped.contains(&b'/')
                    || stripped.contains(&0)
                {
                    let mut m = b"cannot remove ".to_vec();
                    m.extend_from_slice(name);
                    emit_stderr(sys, &format_ul_warn(prog, &m, 22));
                    rc = 1;
                    continue;
                }
                if let Err(e) = sys.posix_ipc_unlink(kind, name) {
                    let mut m = b"cannot remove ".to_vec();
                    m.extend_from_slice(name);
                    emit_stderr(sys, &format_ul_warn(prog, &m, e));
                    rc = 1;
                }
            }
        }
    }

    rc
}
