// SPDX-License-Identifier: GPL-3.0-or-later

//! Clean-room `#![no_std]` `which`, `poweroff`, `reboot`, and `halt` applets.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::{format_error, short_program_name};
use rustbox_sys::{
    LINUX_REBOOT_CMD_HALT, LINUX_REBOOT_CMD_POWER_OFF, LINUX_REBOOT_CMD_RESTART, Sys,
};

use crate::common::{emit_stderr, write_stdout_checked};

const WHICH_HELP: &[u8] = b"Usage: which [options] [--] COMMAND [...]\n\
Locate a command in PATH.\n\
\n\
  -a, --all       print all matching pathnames of each argument\n\
  -s, --silent    do not print matching pathnames\n\
  -v, -V, --version  output version information and exit\n\
  -h, --help      display this help and exit\n";

const WHICH_VERSION: &[u8] = b"which (rustbox) 2.21\n";

fn is_executable_file(sys: &dyn Sys, cand: &[u8]) -> bool {
    let Ok(st) = sys.stat(cand, true) else {
        return false;
    };
    if (st.mode & 0o170000) == 0o040000 {
        return false;
    }
    sys.euidaccess(cand, 1).is_ok()
}

pub fn run_which(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut show_all = false;
    let mut silent = false;
    let mut end_opts = false;
    let mut commands: Vec<&[u8]> = Vec::new();

    for &arg in args {
        if end_opts || !arg.starts_with(b"-") || arg == b"-" {
            commands.push(arg);
            continue;
        }
        if arg == b"--" {
            end_opts = true;
            continue;
        }
        if arg.starts_with(b"--") {
            match arg {
                b"--help" => return write_stdout_checked(sys, program_name, WHICH_HELP, 1).err().unwrap_or(0),
                b"--version" => return write_stdout_checked(sys, program_name, WHICH_VERSION, 1).err().unwrap_or(0),
                b"--all" => show_all = true,
                b"--silent" | b"--quiet" => silent = true,
                _ => {
                    let msg = format!(
                        "{}: unrecognized option '{}'\n",
                        String::from_utf8_lossy(short_program_name(program_name)),
                        String::from_utf8_lossy(arg)
                    );
                    emit_stderr(sys, msg.as_bytes());
                    return 2;
                }
            }
            continue;
        }
        for &ch in &arg[1..] {
            match ch {
                b'h' => return write_stdout_checked(sys, program_name, WHICH_HELP, 1).err().unwrap_or(0),
                b'v' | b'V' => return write_stdout_checked(sys, program_name, WHICH_VERSION, 1).err().unwrap_or(0),
                b'a' => show_all = true,
                b's' => silent = true,
                _ => {
                    let msg = format!(
                        "{}: invalid option -- '{}'\n",
                        String::from_utf8_lossy(short_program_name(program_name)),
                        ch as char
                    );
                    emit_stderr(sys, msg.as_bytes());
                    return 2;
                }
            }
        }
    }

    if commands.is_empty() {
        return 1;
    }

    let path_env = sys.env_var(b"PATH").unwrap_or_default();
    let mut all_found = true;

    for cmd in commands {
        if cmd.is_empty() {
            all_found = false;
            continue;
        }
        let mut found_this = false;
        if cmd.contains(&b'/') {
            if is_executable_file(sys, cmd) {
                found_this = true;
                if !silent {
                    let mut line = cmd.to_vec();
                    line.push(b'\n');
                    if let Err(rc) = write_stdout_checked(sys, program_name, &line, 1) {
                        return rc;
                    }
                }
            }
        } else {
            for dir in path_env.split(|&b| b == b':') {
                let eff_dir = if dir.is_empty() { b".".as_slice() } else { dir };
                let mut cand = Vec::with_capacity(eff_dir.len() + 1 + cmd.len());
                cand.extend_from_slice(eff_dir);
                if !eff_dir.ends_with(b"/") {
                    cand.push(b'/');
                }
                cand.extend_from_slice(cmd);
                if is_executable_file(sys, &cand) {
                    found_this = true;
                    if !silent {
                        cand.push(b'\n');
                        if let Err(rc) = write_stdout_checked(sys, program_name, &cand, 1) {
                            return rc;
                        }
                    }
                    if !show_all {
                        break;
                    }
                }
            }
        }
        if !found_this {
            all_found = false;
        }
    }

    if all_found { 0 } else { 1 }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BootMode {
    PowerOff,
    Reboot,
    Halt,
}

fn run_boot_cmd(
    program_name: &[u8],
    args: &[&[u8]],
    sys: &mut dyn Sys,
    default_mode: BootMode,
) -> i32 {
    let mut mode = default_mode;
    let mut no_sync = false;
    let mut wtmp_only = false;

    for &arg in args {
        if arg == b"--" {
            break;
        }
        if arg.starts_with(b"--") {
            match arg {
                b"--help" => {
                    let prog = String::from_utf8_lossy(short_program_name(program_name));
                    let msg = format!(
                        "Usage: {prog} [OPTIONS]\n\
\n\
  -p, --poweroff  Switch off the machine\n\
      --reboot    Reboot the machine\n\
      --halt      Halt the machine\n\
  -f, --force     Force immediate action\n\
  -n, --no-sync   Don't sync before halt/reboot/poweroff\n\
  -w, --wtmp-only Don't halt/reboot/poweroff, just return\n\
  -d, --no-wtmp   Don't write wtmp record\n\
  -q, --quiet     Suppress output\n\
  -h, --help      Display this help and exit\n\
      --version   Output version information and exit\n"
                    );
                    return write_stdout_checked(sys, program_name, msg.as_bytes(), 1)
                        .err()
                        .unwrap_or(0);
                }
                b"--version" => {
                    let prog = String::from_utf8_lossy(short_program_name(program_name));
                    let msg = format!("{prog} (rustbox) 1.0\n");
                    return write_stdout_checked(sys, program_name, msg.as_bytes(), 1)
                        .err()
                        .unwrap_or(0);
                }
                b"--poweroff" => mode = BootMode::PowerOff,
                b"--reboot" => mode = BootMode::Reboot,
                b"--halt" => mode = BootMode::Halt,
                b"--force" | b"--no-wtmp" | b"--quiet" | b"--verbose" | b"--no-wall" => {}
                b"--no-sync" => no_sync = true,
                b"--wtmp-only" => wtmp_only = true,
                _ => {
                    emit_stderr(sys, &format_error(program_name, None, arg));
                    return 1;
                }
            }
            continue;
        }
        if arg.starts_with(b"-") && arg.len() > 1 {
            for &ch in &arg[1..] {
                match ch {
                    b'h' => {
                        let prog = String::from_utf8_lossy(short_program_name(program_name));
                        let msg = format!("Usage: {prog} [-f] [-n] [-p] [-w] [-d]\n");
                        return write_stdout_checked(sys, program_name, msg.as_bytes(), 1)
                            .err()
                            .unwrap_or(0);
                    }
                    b'p' => mode = BootMode::PowerOff,
                    b'n' => no_sync = true,
                    b'w' => wtmp_only = true,
                    b'f' | b'd' | b'i' | b'q' | b'v' => {}
                    _ => {
                        emit_stderr(sys, &format_error(program_name, None, arg));
                        return 1;
                    }
                }
            }
        }
    }

    if wtmp_only {
        return 0;
    }
    if !no_sync {
        sys.sync_all();
    }

    let cmd = match mode {
        BootMode::PowerOff => LINUX_REBOOT_CMD_POWER_OFF,
        BootMode::Reboot => LINUX_REBOOT_CMD_RESTART,
        BootMode::Halt => LINUX_REBOOT_CMD_HALT,
    };
    if let Err(errno) = sys.reboot_action(cmd) {
        emit_stderr(sys, &format_error(program_name, Some(errno), b"reboot"));
        return 1;
    }
    0
}

pub fn run_poweroff(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_boot_cmd(program_name, args, sys, BootMode::PowerOff)
}

pub fn run_reboot(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_boot_cmd(program_name, args, sys, BootMode::Reboot)
}

pub fn run_halt(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_boot_cmd(program_name, args, sys, BootMode::Halt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn which_searches_path_and_boot_invokes_reboot_cmd() {
        let mut sys = MockSys::default();
        sys.env.push((b"PATH".to_vec(), b"/usr/local/bin:/usr/bin".to_vec()));
        sys.files.insert(b"/usr/local/bin/mytool".to_vec(), b"x".to_vec());
        sys.files.insert(b"/usr/bin/mytool".to_vec(), b"y".to_vec());
        sys.files.insert(b"/usr/local/bin/noexec".to_vec(), b"z".to_vec());
        let exec_st = rustbox_sys::FileStat {
            mode: 0o100755,
            nlink: 1,
            ..Default::default()
        };
        sys.stats.insert(b"/usr/local/bin/mytool".to_vec(), exec_st);
        sys.stats.insert(b"/usr/bin/mytool".to_vec(), exec_st);
        sys.dirs.push(b"/usr/local/bin/dir".to_vec());

        assert_eq!(run_which(b"which", &[b"mytool"], &mut sys), 0);
        assert_eq!(sys.stdout, b"/usr/local/bin/mytool\n");
        assert_eq!(run_which(b"which", &[b"noexec"], &mut sys), 1);

        sys.stdout.clear();
        assert_eq!(run_which(b"which", &[b"-a", b"mytool"], &mut sys), 0);
        assert_eq!(sys.stdout, b"/usr/local/bin/mytool\n/usr/bin/mytool\n");

        assert_eq!(run_which(b"which", &[b"missing"], &mut sys), 1);

        let mut root_sys = MockSys::default();
        root_sys.euid = 0;
        assert_eq!(run_poweroff(b"poweroff", &[], &mut root_sys), 0);
        assert!(root_sys.synced_all);
        assert_eq!(root_sys.last_reboot_cmd, Some(LINUX_REBOOT_CMD_POWER_OFF));

        let mut nosync_sys = MockSys::default();
        nosync_sys.euid = 0;
        assert_eq!(run_reboot(b"reboot", &[b"-n"], &mut nosync_sys), 0);
        assert!(!nosync_sys.synced_all);
        assert_eq!(nosync_sys.last_reboot_cmd, Some(LINUX_REBOOT_CMD_RESTART));

        let mut halt_sys = MockSys::default();
        halt_sys.euid = 0;
        assert_eq!(run_halt(b"halt", &[b"-w"], &mut halt_sys), 0);
        assert_eq!(halt_sys.last_reboot_cmd, None);
        assert_eq!(run_halt(b"halt", &[], &mut halt_sys), 0);
        assert_eq!(halt_sys.last_reboot_cmd, Some(LINUX_REBOOT_CMD_HALT));
    }
}
