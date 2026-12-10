//! Fresh-PTY command harness for GNU/Rbox stty differential tests.
//! Copyright (C) 2026 Rbox contributors.
//! SPDX-License-Identifier: GPL-3.0-or-later

use core::ffi::{c_char, c_int, c_void};
use std::{
    env,
    ffi::CString,
    io::{self, Write},
    os::unix::ffi::OsStrExt,
    ptr,
};

#[repr(C)]
struct WinSize {
    rows: u16,
    columns: u16,
    xpixel: u16,
    ypixel: u16,
}

#[link(name = "util")]
unsafe extern "C" {
    fn openpty(
        master: *mut c_int,
        slave: *mut c_int,
        name: *mut c_char,
        termios: *const c_void,
        size: *const WinSize,
    ) -> c_int;
}
unsafe extern "C" {
    fn fork() -> c_int;
    fn setsid() -> c_int;
    fn ioctl(fd: c_int, request: usize, ...) -> c_int;
    fn dup2(old: c_int, new: c_int) -> c_int;
    fn execv(path: *const c_char, argv: *const *const c_char) -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn _exit(status: c_int) -> !;
}

fn status_code(status: c_int) -> c_int {
    if status & 0x7f == 0 {
        (status >> 8) & 0xff
    } else {
        128 + (status & 0x7f)
    }
}

fn run(slave: c_int, arguments: &[CString]) -> c_int {
    let mut pointers: Vec<*const c_char> = arguments.iter().map(|arg| arg.as_ptr()).collect();
    pointers.push(ptr::null());
    let display_name = CString::new("stty").unwrap();
    pointers[0] = display_name.as_ptr();
    let pid = unsafe { fork() };
    if pid < 0 {
        return 125;
    }
    if pid == 0 {
        if unsafe { setsid() } < 0 || unsafe { ioctl(slave, 0x540eusize, 0) } < 0 {
            unsafe { _exit(125) }
        }
        if unsafe { dup2(slave, 0) } < 0 {
            unsafe { _exit(125) }
        }
        unsafe {
            execv(arguments[0].as_ptr(), pointers.as_ptr());
            _exit(126)
        }
    }
    let mut status = 0;
    while unsafe { waitpid(pid, &mut status, 0) } < 0 {
        if io::Error::last_os_error().raw_os_error() != Some(4) {
            return 125;
        }
    }
    status_code(status)
}

fn main() {
    let raw: Vec<_> = env::args_os().skip(1).collect();
    if raw.is_empty() {
        std::process::exit(125);
    }
    let mut command: Vec<CString> = raw
        .iter()
        .map(|arg| CString::new(arg.as_bytes()).unwrap())
        .collect();
    command[0] = CString::new(raw[0].as_bytes()).unwrap();
    let mut master = -1;
    let mut slave = -1;
    let size = WinSize {
        rows: 24,
        columns: 80,
        xpixel: 0,
        ypixel: 0,
    };
    if unsafe { openpty(&mut master, &mut slave, ptr::null_mut(), ptr::null(), &size) } < 0 {
        std::process::exit(125);
    }
    let status = run(slave, &command);
    if env::var_os("RBOX_GNU_STTY_NO_STATE").is_none() {
        print!("STATE:");
        io::stdout().flush().unwrap();
        let state_program = env::var_os("RBOX_GNU_STTY_STATE")
            .unwrap_or_else(|| "/opt/gnu/coreutils-9.11/bin/stty".into());
        let save = [
            CString::new(state_program.as_bytes()).unwrap(),
            CString::new("-g").unwrap(),
        ];
        if run(slave, &save) != 0 {
            std::process::exit(125);
        }
    }
    unsafe {
        close(master);
        close(slave);
    }
    std::process::exit(status);
}
