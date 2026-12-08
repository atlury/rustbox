// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx, parse_ul_s32_or_err,
    parse_ul_size_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const IPC_CREAT: i32 = 0o1000;

const SPECS: [OptSpec<'static>; 10] = [
    OptSpec {
        long: "shmem",
        short: Some(b'M'),
        arg_kind: OptArgKind::Required,
        val: b'M' as i32,
    },
    OptSpec {
        long: "posix-shmem",
        short: Some(b'm'),
        arg_kind: OptArgKind::Required,
        val: b'm' as i32,
    },
    OptSpec {
        long: "semaphore",
        short: Some(b'S'),
        arg_kind: OptArgKind::Required,
        val: b'S' as i32,
    },
    OptSpec {
        long: "posix-semaphore",
        short: Some(b's'),
        arg_kind: OptArgKind::None,
        val: b's' as i32,
    },
    OptSpec {
        long: "queue",
        short: Some(b'Q'),
        arg_kind: OptArgKind::None,
        val: b'Q' as i32,
    },
    OptSpec {
        long: "posix-mqueue",
        short: Some(b'q'),
        arg_kind: OptArgKind::None,
        val: b'q' as i32,
    },
    OptSpec {
        long: "mode",
        short: Some(b'p'),
        arg_kind: OptArgKind::Required,
        val: b'p' as i32,
    },
    OptSpec {
        long: "name",
        short: Some(b'n'),
        arg_kind: OptArgKind::Required,
        val: b'n' as i32,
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
        b" [options]\n\nCreate various IPC resources.\n\nOptions:\n -M, --shmem <size>       create shared memory segment of size <size>\n -m, --posix-shmem <size> create POSIX shared memory segment of size <size>\n -S, --semaphore <number> create semaphore array with <number> elements\n -s, --posix-semaphore    create POSIX semaphore\n -Q, --queue              create message queue\n -q, --posix-mqueue       create POSIX message queue\n -p, --mode <mode>        permission for the resource (default is 0644)\n -n, --name <name>        name of the POSIX resource\n\n -h, --help               display this help\n -V, --version            display version\n\nArguments:\n Values for <size> may be followed by a suffix: KiB, MiB,\n GiB, TiB, PiB, EiB, ZiB, or YiB (where the \"iB\" is optional).\n\n -n, --name <name> option is required for POSIX IPC\n\nFor more details see ipcmk(1).\n",
    );
    out
}

fn parse_octal_mode(arg: &[u8]) -> Result<i32, i32> {
    let mut s = arg;
    while let Some(&b) = s.first() {
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
            s = &s[1..];
        } else {
            break;
        }
    }
    let digits = s.strip_prefix(b"+").unwrap_or(s);
    if digits.is_empty() || !digits.iter().all(|b| (b'0'..=b'7').contains(b)) {
        return Err(0);
    }
    let mut val = 0u64;
    for &b in digits {
        val = val
            .checked_mul(8)
            .and_then(|v| v.checked_add((b - b'0') as u64))
            .ok_or(34)?;
    }
    Ok(val as i32)
}

fn random_ipc_key(sys: &mut dyn Sys) -> i32 {
    let mut bytes = [0u8; 4];
    let _ = sys.getrandom(&mut bytes);
    i32::from_ne_bytes(bytes)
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

    let mut permission: i32 = 0o644;
    let mut name: Option<Vec<u8>> = None;
    let mut size: u64 = 0;
    let mut nsems: i32 = 0;
    let mut ask_shm = false;
    let mut ask_pshm = false;
    let mut ask_sem = false;
    let mut ask_psem = false;
    let mut ask_msg = false;
    let mut ask_pmsg = false;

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
                x if x == b'M' as i32 => {
                    match parse_ul_size_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"failed to parse size",
                    ) {
                        Ok(sz) => {
                            size = sz;
                            ask_shm = true;
                        }
                        Err(err) => {
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    }
                }
                x if x == b'm' as i32 => {
                    match parse_ul_size_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"failed to parse size",
                    ) {
                        Ok(sz) => {
                            size = sz;
                            ask_pshm = true;
                        }
                        Err(err) => {
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    }
                }
                x if x == b'Q' as i32 => ask_msg = true,
                x if x == b'q' as i32 => ask_pmsg = true,
                x if x == b'S' as i32 => {
                    match parse_ul_s32_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"failed to parse elements",
                    ) {
                        Ok(n) => {
                            nsems = n;
                            ask_sem = true;
                        }
                        Err(err) => {
                            emit_stderr(sys, &err);
                            return 1;
                        }
                    }
                }
                x if x == b's' as i32 => ask_psem = true,
                x if x == b'p' as i32 => match parse_octal_mode(arg.unwrap_or_default()) {
                    Ok(m) => permission = m,
                    Err(errno) => {
                        emit_stderr(
                            sys,
                            &format_ul_warn(program_name, b"failed to parse mode", errno),
                        );
                        return 1;
                    }
                },
                x if x == b'n' as i32 => name = arg.map(|a| a.to_vec()),
                _ => {}
            },
        }
    }

    if !ask_shm && !ask_msg && !ask_sem && !ask_pshm && !ask_pmsg && !ask_psem {
        emit_stderr(sys, &format_ul_warnx(program_name, b"bad usage"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    if (ask_pshm || ask_pmsg || ask_psem) && name.is_none() {
        emit_stderr(
            sys,
            &format_ul_warnx(program_name, b"name is required for POSIX IPC"),
        );
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    if ask_shm {
        let key = random_ipc_key(sys);
        match sys.sysv_shmget(key, size as usize, permission | IPC_CREAT) {
            Ok(id) => {
                let line = format!("Shared memory id: {id}\n");
                if let Err(code) = write_stdout_checked(sys, program_name, line.as_bytes(), 1) {
                    return code;
                }
            }
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_ul_warn(program_name, b"create share memory failed", errno),
                );
                return 1;
            }
        }
    }

    if ask_pshm {
        let nm = name.as_deref().unwrap_or_default();
        let stripped = nm.strip_prefix(b"/").unwrap_or(nm);
        if stripped.is_empty()
            || stripped == b"."
            || stripped == b".."
            || stripped.contains(&b'/')
            || stripped.contains(&0)
        {
            emit_stderr(
                sys,
                &format_ul_warn(program_name, b"create POSIX shared memory failed", 22),
            );
            return 1;
        }
        let shm_dfd = sys.open_dir_at(rustbox_sys::AT_FDCWD, b"/dev/shm", true);
        let fd_res = match shm_dfd {
            Ok(dfd) => {
                let r = sys.open_create_at_nofollow(dfd, stripped, permission as u32, false, true);
                let _ = sys.close_fd(dfd);
                r
            }
            Err(38) => {
                let mut shm_path = b"/dev/shm/".to_vec();
                shm_path.extend_from_slice(stripped);
                sys.open_create_at_nofollow(
                    rustbox_sys::AT_FDCWD,
                    &shm_path,
                    permission as u32,
                    false,
                    true,
                )
            }
            Err(e) => Err(e),
        };
        let fd = match fd_res {
            Ok(fd) => fd,
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_ul_warn(program_name, b"create POSIX shared memory failed", errno),
                );
                return 1;
            }
        };
        if let Err(errno) = sys.ftruncate_fd(fd, size as i64) {
            let _ = sys.close_fd(fd);
            let _ = sys.posix_ipc_unlink(0, nm);
            emit_stderr(
                sys,
                &format_ul_warn(program_name, b"create POSIX shared memory failed", errno),
            );
            return 1;
        }
        if let Err(errno) = sys.close_fd(fd) {
            emit_stderr(
                sys,
                &format_ul_warn(program_name, b"create POSIX shared memory failed", errno),
            );
            return 1;
        }
        let mut line = b"POSIX shared memory name: ".to_vec();
        line.extend_from_slice(nm);
        line.push(b'\n');
        if let Err(code) = write_stdout_checked(sys, program_name, &line, 1) {
            return code;
        }
    }

    if ask_msg {
        let key = random_ipc_key(sys);
        match sys.sysv_msgget(key, permission | IPC_CREAT) {
            Ok(id) => {
                let line = format!("Message queue id: {id}\n");
                if let Err(code) = write_stdout_checked(sys, program_name, line.as_bytes(), 1) {
                    return code;
                }
            }
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_ul_warn(program_name, b"create message queue failed", errno),
                );
                return 1;
            }
        }
    }

    if ask_pmsg {
        let nm = name.as_deref().unwrap_or_default();
        if let Err(errno) = sys.posix_mq_create(nm, permission as u32) {
            emit_stderr(
                sys,
                &format_ul_warn(program_name, b"create POSIX message queue failed", errno),
            );
            return 1;
        }
        let mut line = b"POSIX message queue name: ".to_vec();
        line.extend_from_slice(nm);
        line.push(b'\n');
        if let Err(code) = write_stdout_checked(sys, program_name, &line, 1) {
            return code;
        }
    }

    if ask_sem {
        let key = random_ipc_key(sys);
        match sys.sysv_semget(key, nsems, permission | IPC_CREAT) {
            Ok(id) => {
                let line = format!("Semaphore id: {id}\n");
                if let Err(code) = write_stdout_checked(sys, program_name, line.as_bytes(), 1) {
                    return code;
                }
            }
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_ul_warn(program_name, b"create semaphore failed", errno),
                );
                return 1;
            }
        }
    }

    if ask_psem {
        let nm = name.as_deref().unwrap_or_default();
        let stripped = nm.strip_prefix(b"/").unwrap_or(nm);
        if stripped.is_empty()
            || stripped == b"."
            || stripped == b".."
            || stripped.contains(&b'/')
            || stripped.contains(&0)
        {
            emit_stderr(
                sys,
                &format_ul_warn(program_name, b"create POSIX semaphore failed", 22),
            );
            return 1;
        }
        let mut leaf = b"sem.".to_vec();
        leaf.extend_from_slice(stripped);
        let shm_dfd = sys.open_dir_at(rustbox_sys::AT_FDCWD, b"/dev/shm", true);
        let fd_res = match shm_dfd {
            Ok(dfd) => {
                let r = sys.open_create_at_nofollow(dfd, &leaf, permission as u32, false, true);
                let _ = sys.close_fd(dfd);
                r
            }
            Err(38) => {
                let mut sem_path = b"/dev/shm/sem.".to_vec();
                sem_path.extend_from_slice(stripped);
                sys.open_create_at_nofollow(
                    rustbox_sys::AT_FDCWD,
                    &sem_path,
                    permission as u32,
                    false,
                    true,
                )
            }
            Err(e) => Err(e),
        };
        let fd = match fd_res {
            Ok(fd) => fd,
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_ul_warn(program_name, b"create POSIX semaphore failed", errno),
                );
                return 1;
            }
        };
        let init_sem = [0u8; 32];
        if let Err(errno) = sys.write_fd(fd, &init_sem) {
            let _ = sys.close_fd(fd);
            let _ = sys.posix_ipc_unlink(1, nm);
            emit_stderr(
                sys,
                &format_ul_warn(program_name, b"create POSIX semaphore failed", errno),
            );
            return 1;
        }
        if let Err(errno) = sys.close_fd(fd) {
            emit_stderr(
                sys,
                &format_ul_warn(program_name, b"create POSIX semaphore failed", errno),
            );
            return 1;
        }
        let mut line = b"POSIX semaphore name: ".to_vec();
        line.extend_from_slice(nm);
        line.push(b'\n');
        if let Err(code) = write_stdout_checked(sys, program_name, &line, 1) {
            return code;
        }
    }

    0
}
