// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

use std::os::unix::ffi::OsStrExt;
use std::process::ExitCode;

fn status(code: i32) -> ExitCode {
    ExitCode::from(u8::try_from(code).unwrap_or(255))
}

fn main() -> ExitCode {
    #[cfg(all(
        not(feature = "freestanding"),
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    if let Err(errno) = rustbox_sys::reset_sigpipe() {
        use std::io::Write;
        let _ = writeln!(
            std::io::stderr().lock(),
            "rustbox: cannot restore SIGPIPE: {}",
            std::io::Error::from_raw_os_error(errno)
        );
        return ExitCode::FAILURE;
    }

    let raw_args: Vec<Vec<u8>> = std::env::args_os()
        .map(|arg| arg.as_os_str().as_bytes().to_vec())
        .collect();

    let mut sys = rustbox_sys::OsSys::new();
    status(rustbox::run_from_raw_args(&raw_args, &mut sys))
}
