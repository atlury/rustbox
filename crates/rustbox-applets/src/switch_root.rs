// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_errexec, format_ul_try_help, format_ul_version, format_ul_warn, format_ul_warnx,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const MNT_FORCE: i32 = 1;
const MNT_DETACH: i32 = 2;

const SPECS: [OptSpec<'static>; 2] = [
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
        b" [options] <newrootdir> <init> <args to init>\n\nSwitch to another filesystem as the root of the mount tree.\n\nOptions:\n -h, --help     display this help\n -V, --version  display version\n\nFor more details see switch_root(8).\n",
    );
    out
}

fn switchroot(program_name: &[u8], newroot: &[u8], sys: &mut dyn Sys) -> Result<(), ()> {
    let oldroot_stat = match sys.stat(b"/", true) {
        Ok(s) => s,
        Err(errno) => {
            emit_stderr(sys, &format_ul_warn(program_name, b"stat of / failed", errno));
            return Err(());
        }
    };
    let newroot_stat = match sys.stat(newroot, true) {
        Ok(s) => s,
        Err(errno) => {
            let mut msg = Vec::from(&b"stat of "[..]);
            msg.extend_from_slice(newroot);
            msg.extend_from_slice(b" failed");
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            return Err(());
        }
    };

    for um in [b"/dev".as_slice(), b"/proc", b"/sys", b"/run"] {
        let mut newmount = Vec::with_capacity(newroot.len() + um.len());
        newmount.extend_from_slice(newroot);
        newmount.extend_from_slice(um);

        if let Ok(sb) = sys.stat(um, true) {
            if sb.dev == oldroot_stat.dev {
                continue;
            }
        }
        let need_detach = match sys.stat(&newmount, true) {
            Ok(sb) => sb.dev != newroot_stat.dev,
            Err(_) => true,
        };
        if need_detach {
            let _ = sys.umount_flags(um, MNT_DETACH);
            continue;
        }
        if let Err(errno) = sys.mount_move(um, &newmount) {
            let mut msg = Vec::from(&b"failed to mount moving "[..]);
            msg.extend_from_slice(um);
            msg.extend_from_slice(b" to ");
            msg.extend_from_slice(&newmount);
            emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
            let mut fmsg = Vec::from(&b"forcing unmount of "[..]);
            fmsg.extend_from_slice(um);
            emit_stderr(sys, &format_ul_warnx(program_name, &fmsg));
            let _ = sys.umount_flags(um, MNT_FORCE);
        }
    }

    if let Err(errno) = sys.chdir(newroot) {
        let mut msg = Vec::from(&b"failed to change directory to "[..]);
        msg.extend_from_slice(newroot);
        emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
        return Err(());
    }

    let cfd = match sys.open_file_read(b"/") {
        Ok(fd) => fd,
        Err(errno) => {
            emit_stderr(sys, &format_ul_warn(program_name, b"cannot open /", errno));
            return Err(());
        }
    };

    if let Err(errno) = sys.mount_move(newroot, b"/") {
        let _ = sys.close_fd(cfd);
        let mut msg = Vec::from(&b"failed to mount moving "[..]);
        msg.extend_from_slice(newroot);
        msg.extend_from_slice(b" to /");
        emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
        return Err(());
    }

    if let Err(errno) = sys.chroot_dir(b".") {
        let _ = sys.close_fd(cfd);
        emit_stderr(
            sys,
            &format_ul_warn(program_name, b"failed to change root", errno),
        );
        return Err(());
    }

    if let Err(errno) = sys.chdir(b"/") {
        let _ = sys.close_fd(cfd);
        emit_stderr(
            sys,
            &format_ul_warn(program_name, b"cannot change directory to /", errno),
        );
        return Err(());
    }

    let _ = sys.cleanup_old_root_if_initramfs(cfd);
    Ok(())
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
            OptEvent::Option { val, .. } if val == b'h' as i32 => {
                let text = help_text(program_name);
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
            OptEvent::Option { .. } => {}
        }
    }

    if parsed.operands.len() < 2 {
        emit_stderr(sys, &format_ul_warnx(program_name, b"not enough arguments"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let newroot = parsed.operands[0];
    let init = parsed.operands[1];
    if newroot.is_empty() || init.is_empty() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"bad usage"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    if switchroot(program_name, newroot, sys).is_err() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"failed. Sorry."));
        return 1;
    }

    if let Err(errno) = sys.access_exec(init) {
        let mut msg = Vec::from(&b"cannot access "[..]);
        msg.extend_from_slice(init);
        emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
    }

    let errno = sys.execv_direct(init, &parsed.operands[1..]);
    let (status, err) = format_ul_errexec(program_name, init, errno);
    emit_stderr(sys, &err);
    status
}
