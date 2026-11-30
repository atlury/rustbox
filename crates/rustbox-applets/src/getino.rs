// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_exclusive_err, format_ul_try_help, format_ul_version, format_ul_warn,
    parse_ul_pid_str,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const STATFS_PIDFS_MAGIC: u64 = 0x5049_4446;

const OP_PIDFS: i32 = 256;
const OP_CGROUPNS: i32 = 257;
const OP_IPCNS: i32 = 258;
const OP_NETNS: i32 = 259;
const OP_MNTNS: i32 = 260;
const OP_PIDNS: i32 = 261;
const OP_TIMENS: i32 = 262;
const OP_USERNS: i32 = 263;
const OP_UTSNS: i32 = 264;

const SPECS: [OptSpec<'static>; 12] = [
    OptSpec {
        long: "pidfs",
        short: None,
        arg_kind: OptArgKind::None,
        val: OP_PIDFS,
    },
    OptSpec {
        long: "cgroupns",
        short: None,
        arg_kind: OptArgKind::None,
        val: OP_CGROUPNS,
    },
    OptSpec {
        long: "ipcns",
        short: None,
        arg_kind: OptArgKind::None,
        val: OP_IPCNS,
    },
    OptSpec {
        long: "netns",
        short: None,
        arg_kind: OptArgKind::None,
        val: OP_NETNS,
    },
    OptSpec {
        long: "mntns",
        short: None,
        arg_kind: OptArgKind::None,
        val: OP_MNTNS,
    },
    OptSpec {
        long: "pidns",
        short: None,
        arg_kind: OptArgKind::None,
        val: OP_PIDNS,
    },
    OptSpec {
        long: "timens",
        short: None,
        arg_kind: OptArgKind::None,
        val: OP_TIMENS,
    },
    OptSpec {
        long: "userns",
        short: None,
        arg_kind: OptArgKind::None,
        val: OP_USERNS,
    },
    OptSpec {
        long: "utsns",
        short: None,
        arg_kind: OptArgKind::None,
        val: OP_UTSNS,
    },
    OptSpec {
        long: "print-pid",
        short: Some(b'p'),
        arg_kind: OptArgKind::None,
        val: b'p' as i32,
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
        b" [options] PID[:inode]...\n\nPrint the unique inode number of a process's file descriptor or namespace.\n\nOptions:\n -p, --print-pid     enable PID:inode format printing\n     --cgroupns      act on the cgroup namespace\n     --ipcns         act on the ipc namespace\n     --mntns         act on the mount namespace\n     --netns         act on the net namespace\n     --pidfs         act on the pidfs file descriptor (default)\n     --pidns         act on the pid namespace\n     --timens        act on the time namespace\n     --userns        act on the user namespace\n     --utsns         act on the uts namespace\n\n -h, --help          display this help\n -V, --version       display version\n\nFor more details see getino(1).\n",
    );
    out
}

fn ns_meta(op: i32) -> Option<(&'static str, &'static str, u64)> {
    match op {
        OP_PIDFS => Some(("pidfs", "", 0)),
        OP_CGROUPNS => Some(("cgroupns", "cgroup", 0xff01)),
        OP_IPCNS => Some(("ipcns", "ipc", 0xff02)),
        OP_MNTNS => Some(("mntns", "mount", 0xff03)),
        OP_NETNS => Some(("netns", "network", 0xff04)),
        OP_PIDNS => Some(("pidns", "pid", 0xff05)),
        OP_TIMENS => Some(("timens", "time", 0xff07)),
        OP_USERNS => Some(("userns", "user", 0xff09)),
        OP_UTSNS => Some(("utsns", "uts", 0xff0a)),
        _ => None,
    }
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

    let mut print_pid = false;
    let mut op_flag = OP_PIDFS;
    let mut first_op_long: Option<&'static str> = None;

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
            OptEvent::Option { val, .. } => match val {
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
                x if x == b'p' as i32 => print_pid = true,
                _ => {
                    if let Some((long_name, _, _)) = ns_meta(val) {
                        if let Some(prev) = first_op_long {
                            if prev != long_name {
                                emit_stderr(
                                    sys,
                                    &format_ul_exclusive_err(
                                        program_name,
                                        prev.as_bytes(),
                                        long_name.as_bytes(),
                                    ),
                                );
                                return 1;
                            }
                        } else {
                            first_op_long = Some(long_name);
                        }
                        op_flag = val;
                    }
                }
            },
        }
    }

    if parsed.operands.is_empty() {
        let mut msg = short_program_name(program_name).to_vec();
        msg.extend_from_slice(b": no process specified\n");
        emit_stderr(sys, &msg);
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    for &op in &parsed.operands {
        let (pid, ino_expected) = match parse_ul_pid_str(op, false, false) {
            Ok(v) => v,
            Err(errno) => {
                let mut msg = b"invalid PID argument '".to_vec();
                msg.extend_from_slice(op);
                msg.push(b'\'');
                emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                return 1;
            }
        };

        let pidfd = match open_valid_pidfd(pid, ino_expected, sys) {
            Ok(fd) => fd,
            Err(errno) => {
                let msg = format!("failed to obtain a valid file descriptor for PID {pid}");
                emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                return 1;
            }
        };

        let target_fd = if op_flag == OP_PIDFS {
            pidfd
        } else {
            let (_, ns_name, ioctl_cmd) = ns_meta(op_flag).unwrap();
            let res = sys.pidfd_ns_ioctl(pidfd, ioctl_cmd);
            let _ = sys.close_fd(pidfd);
            match res {
                Ok(nsfd) => nsfd,
                Err(errno) => {
                    let msg = format!("failed to determine {ns_name} namespace for process {pid}");
                    emit_stderr(sys, &format_ul_warn(program_name, msg.as_bytes(), errno));
                    return 1;
                }
            }
        };

        let st = match sys.fstat_fd(target_fd) {
            Ok(s) => s,
            Err(errno) => {
                let _ = sys.close_fd(target_fd);
                emit_stderr(sys, &format_ul_warn(program_name, b"failed to fstat() pidfd", errno));
                return 1;
            }
        };
        let _ = sys.close_fd(target_fd);

        let line = if print_pid {
            format!("{pid}:{}\n", st.ino)
        } else {
            format!("{}\n", st.ino)
        };
        if let Err(code) = write_stdout_checked(sys, program_name, line.as_bytes(), 1) {
            return code;
        }
    }

    0
}
