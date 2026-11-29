// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

use std::os::unix::ffi::OsStrExt;
use std::process::ExitCode;

fn print_usage() {
    eprintln!("usage: rustbox APPLET [ARGUMENT]...");
    eprintln!("       APPLET [ARGUMENT]...  (through a rustbox symlink)");
}

fn status(code: i32) -> ExitCode {
    ExitCode::from(u8::try_from(code).unwrap_or(255))
}

fn main() -> ExitCode {
    rustbox_sys::reset_sigpipe();

    let raw_args: Vec<Vec<u8>> = std::env::args_os()
        .map(|arg| arg.as_os_str().as_bytes().to_vec())
        .collect();

    match rustbox::parse_invocation(&raw_args) {
        rustbox::Invocation::List => {
            for applet in rustbox::APPLETS {
                println!("{}", applet.name);
            }
            ExitCode::SUCCESS
        }
        rustbox::Invocation::Usage => {
            print_usage();
            status(125)
        }
        rustbox::Invocation::Run {
            applet,
            program_name,
            args_start,
        } => {
            let tail: Vec<&[u8]> = raw_args[args_start..].iter().map(Vec::as_slice).collect();
            let mut sys = rustbox_sys::OsSys::new();
            match rustbox_applets::dispatch(applet, program_name, &tail, &mut sys) {
                Some(code) => status(code),
                None => {
                    eprintln!(
                        "rustbox: unknown applet '{}'",
                        String::from_utf8_lossy(applet)
                    );
                    status(127)
                }
            }
        }
    }
}
