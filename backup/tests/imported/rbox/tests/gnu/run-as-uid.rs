//! Minimal Rust-only uid/gid drop helper for unprivileged upstream tests.
//! Copyright (C) 2026 Rbox contributors.
//! SPDX-License-Identifier: GPL-3.0-or-later

use core::ffi::c_char;
use std::{env, ffi::CString, os::unix::ffi::OsStrExt, process};

unsafe extern "C" {
    fn setgroups(count: usize, groups: *const u32) -> i32;
    fn setgid(gid: u32) -> i32;
    fn setuid(uid: u32) -> i32;
    fn execvp(file: *const c_char, argv: *const *const c_char) -> i32;
}

fn main() {
    let arguments: Vec<_> = env::args_os().collect();
    if arguments.len() < 3 {
        eprintln!("usage: run-as-uid UID COMMAND [ARG]...");
        process::exit(2);
    }
    let uid: u32 = arguments[1]
        .to_str()
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| process::exit(2));
    let strings: Vec<CString> = arguments[2..]
        .iter()
        .map(|argument| CString::new(argument.as_bytes()).unwrap_or_else(|_| process::exit(2)))
        .collect();
    let mut pointers: Vec<*const c_char> = strings.iter().map(|value| value.as_ptr()).collect();
    pointers.push(core::ptr::null());
    unsafe {
        if setgroups(0, core::ptr::null()) != 0 || setgid(uid) != 0 || setuid(uid) != 0 {
            eprintln!("run-as-uid: {}", std::io::Error::last_os_error());
            process::exit(2);
        }
        execvp(strings[0].as_ptr(), pointers.as_ptr());
    }
    eprintln!("run-as-uid: {}", std::io::Error::last_os_error());
    process::exit(126);
}
