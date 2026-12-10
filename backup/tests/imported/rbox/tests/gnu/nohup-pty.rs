//! PTY/descriptor harness for the GNU Coreutils nohup differential suite.
//! Copyright (C) 2026 Rbox contributors.
//! SPDX-License-Identifier: GPL-3.0-or-later

use core::ffi::{c_char, c_int, c_uint, c_void};
use std::{
    env,
    ffi::CString,
    fs::OpenOptions,
    io::{self, Write},
    os::fd::AsRawFd,
    os::unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    path::Path,
    ptr,
};

#[link(name = "util")]
unsafe extern "C" {
    fn openpty(
        master: *mut c_int,
        slave: *mut c_int,
        name: *mut c_char,
        termios: *const c_void,
        size: *const c_void,
    ) -> c_int;
}
unsafe extern "C" {
    fn fork() -> c_int;
    fn setsid() -> c_int;
    fn ioctl(fd: c_int, request: usize, ...) -> c_int;
    fn chdir(path: *const c_char) -> c_int;
    fn umask(mask: c_uint) -> c_uint;
    fn setgid(gid: c_uint) -> c_int;
    fn setuid(uid: c_uint) -> c_int;
    fn dup2(old: c_int, new: c_int) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn execvp(file: *const c_char, argv: *const *const c_char) -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn _exit(status: c_int) -> !;
    fn read(fd: c_int, buffer: *mut c_void, size: usize) -> isize;
}

fn fail(what: &str) -> ! {
    eprintln!("{what}: {}", io::Error::last_os_error());
    std::process::exit(2)
}
fn result_file(directory: &Path, name: &str) -> std::fs::File {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(directory.join(name))
        .unwrap_or_else(|_| fail(name))
}
fn status_code(status: c_int) -> c_int {
    if status & 0x7f == 0 {
        (status >> 8) & 0xff
    } else {
        128 + (status & 0x7f)
    }
}

fn main() {
    let args: Vec<_> = env::args_os().collect();
    if args.len() < 7 {
        eprintln!("usage: nohup-pty MODE WORK RESULT UID UMASK COMMAND [ARG]...");
        std::process::exit(2);
    }
    let mode = args[1].as_bytes();
    let work = Path::new(&args[2]);
    let result = Path::new(&args[3]);
    let uid: i64 = args[4]
        .to_str()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| std::process::exit(2));
    let mask = u32::from_str_radix(args[5].to_str().unwrap_or(""), 8)
        .ok()
        .filter(|n| *n <= 0o777)
        .unwrap_or_else(|| std::process::exit(2));
    let mut master = -1;
    let mut slave = -1;
    if unsafe {
        openpty(
            &mut master,
            &mut slave,
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
        )
    } < 0
    {
        fail("openpty");
    }
    let input = OpenOptions::new()
        .read(true)
        .open("/dev/null")
        .unwrap_or_else(|_| fail("/dev/null"));
    let mut output = result_file(result, "stdout");
    let mut error = result_file(result, "stderr");
    let mut terminal = result_file(result, "tty");
    if mode.contains(&b'u') {
        output = OpenOptions::new()
            .write(true)
            .open(env::var_os("NOHUP_TEST_FULL").unwrap_or_else(|| "/dev/full".into()))
            .unwrap_or_else(|_| fail("full device"));
    }
    if mode.contains(&b'f') {
        error = OpenOptions::new()
            .write(true)
            .open(env::var_os("NOHUP_TEST_FULL").unwrap_or_else(|| "/dev/full".into()))
            .unwrap_or_else(|_| fail("full device"));
    }
    let work_c = CString::new(work.as_os_str().as_bytes()).unwrap();
    let commands: Vec<CString> = args[6..]
        .iter()
        .map(|arg| CString::new(arg.as_bytes()).unwrap())
        .collect();
    let mut pointers: Vec<*const c_char> = commands.iter().map(|arg| arg.as_ptr()).collect();
    pointers.push(ptr::null());
    let child = unsafe { fork() };
    if child < 0 {
        fail("fork");
    }
    if child == 0 {
        unsafe {
            close(master);
            close(terminal.as_raw_fd());
            if setsid() < 0 || ioctl(slave, 0x540eusize, 0) < 0 {
                _exit(120);
            }
            if chdir(work_c.as_ptr()) < 0 {
                _exit(121);
            }
            umask(mask);
            if uid >= 0 && (setgid(uid as c_uint) < 0 || setuid(uid as c_uint) < 0) {
                _exit(122);
            }
            if dup2(
                if mode.contains(&b'i') {
                    slave
                } else {
                    input.as_raw_fd()
                },
                0,
            ) < 0
            {
                _exit(123);
            }
            if mode.contains(&b'c') {
                close(1);
            } else if dup2(
                if mode.contains(&b'o') {
                    slave
                } else {
                    output.as_raw_fd()
                },
                1,
            ) < 0
            {
                _exit(123);
            }
            if dup2(
                if mode.contains(&b'e') {
                    slave
                } else {
                    error.as_raw_fd()
                },
                2,
            ) < 0
            {
                _exit(123);
            }
            close(input.as_raw_fd());
            close(output.as_raw_fd());
            close(error.as_raw_fd());
            if slave > 2 {
                close(slave);
            }
            execvp(commands[0].as_ptr(), pointers.as_ptr());
            _exit(124);
        }
    }
    unsafe {
        close(slave);
    }
    drop(input);
    drop(output);
    drop(error);
    let mut wait_status = 0;
    if unsafe { waitpid(child, &mut wait_status, 0) } != child {
        fail("waitpid");
    }
    let mut buffer = [0u8; 4096];
    loop {
        let count = unsafe { read(master, buffer.as_mut_ptr().cast(), buffer.len()) };
        if count == 0 || count < 0 && io::Error::last_os_error().raw_os_error() == Some(5) {
            break;
        }
        if count < 0 {
            fail("read pty");
        }
        terminal
            .write_all(&buffer[..count as usize])
            .unwrap_or_else(|_| fail("write tty result"));
    }
    unsafe {
        close(master);
    }
    drop(terminal);
    let mut status = result_file(result, "status");
    writeln!(status, "{}", status_code(wait_status)).unwrap();
}
