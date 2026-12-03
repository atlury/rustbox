// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

use std::os::unix::ffi::OsStrExt;
use std::process::ExitCode;

fn status(code: i32) -> ExitCode {
    ExitCode::from(u8::try_from(code).unwrap_or(255))
}

fn main() -> ExitCode {
    rustbox_sys::reset_sigpipe();

    let raw_args: Vec<Vec<u8>> = std::env::args_os()
        .map(|arg| arg.as_os_str().as_bytes().to_vec())
        .collect();

    let mut sys = rustbox_sys::OsSys::new();
    status(rustbox::run_from_raw_args(&raw_args, &mut sys))
}
