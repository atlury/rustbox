// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    append_usage_builtin_warning, format_version,
};
use rustbox_sys::Sys;

use crate::common::write_stdout_checked;

fn help_text(program_name: &[u8], is_true: bool) -> Vec<u8> {
    let name = if is_true { "true" } else { "false" };
    let desc: &[u8] = if is_true {
        b"Exit with a status code indicating success.\n\n"
    } else {
        b"Exit with a status code indicating failure.\n\n"
    };
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [ignored command line arguments]\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" OPTION\n");
    out.extend_from_slice(desc);
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_usage_builtin_warning(&mut out, name);
    append_ancillary_info(&mut out, name);
    out
}

fn run_bool(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys, is_true: bool) -> i32 {
    let status = if is_true { 0 } else { 1 };
    let name = if is_true { "true" } else { "false" };
    if args.len() == 1 {
        if args[0] == b"--help" {
            let text = help_text(program_name, is_true);
            return match write_stdout_checked(sys, program_name, &text, 1) {
                Ok(()) => status,
                Err(code) => code,
            };
        }
        if args[0] == b"--version" {
            let text = format_version(name, &["Jim Meyering"]);
            return match write_stdout_checked(sys, program_name, &text, 1) {
                Ok(()) => status,
                Err(code) => code,
            };
        }
    }
    status
}

pub fn run_true(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_bool(program_name, args, sys, true)
}

pub fn run_false(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_bool(program_name, args, sys, false)
}
