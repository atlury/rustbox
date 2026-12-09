// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    append_usage_builtin_warning, format_version,
};
use rustbox_core::echo::render_echo;
use rustbox_sys::Sys;

use crate::common::{is_posixly_correct};

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_bytes!(out, b"Usage: ", program_name, b" [SHORT-OPTION]... [STRING]...\n  or:  ", program_name);
    out.extend_from_slice(concat!(
        " LONG-OPTION\n",
        "Echo the STRING(s) to standard output.\n\n",
        "  -n     do not output the trailing newline\n",
        "  -e     enable interpretation of backslash escapes\n",
        "  -E     disable interpretation of backslash escapes (default)\n",
    ).as_bytes());
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(concat!(
        "\nIf -e is in effect, the following sequences are recognized:\n\n",
        "  \\\\      backslash\n",
        "  \\a      alert (bell)\n",
        "  \\b      backspace\n",
        "  \\c      produce no further output\n",
        "  \\e      escape\n",
        "  \\f      form feed\n",
        "  \\n      new line\n",
        "  \\r      carriage return\n",
        "  \\t      horizontal tab\n",
        "  \\v      vertical tab\n",
        "  \\0NNN   byte with octal value NNN (1 to 3 digits)\n",
        "  \\xHH    byte with hexadecimal value HH (1 to 2 digits)\n",
    ).as_bytes());
    append_usage_builtin_warning(&mut out, "echo");
    out.extend_from_slice(concat!(
        "\nConsider using the printf(1) command instead,\n",
        "as it avoids problems when outputting option-like strings.\n",
    ).as_bytes());
    append_ancillary_info(&mut out, "echo");
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let posix = is_posixly_correct(sys);
    let allow_options = !posix || (!args.is_empty() && args[0] == b"-n");
    if allow_options && args.len() == 1 {
        if args[0] == b"--help" {
            return crate::common::emit_stdout_exit(sys, program_name, &help_text(program_name), 1);
        }
        if args[0] == b"--version" {
            return crate::common::emit_stdout_exit(sys, program_name, &format_version("echo", &["Brian Fox", "Chet Ramey"]), 1);
        }
    }

    let out = render_echo(args, posix);
    crate::common::emit_stdout_exit(sys, program_name, &out, 1)
}
