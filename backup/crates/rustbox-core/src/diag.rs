// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;

use crate::locale::LocaleKind;
use crate::quote::{quote_locale, quote_shell_escape_always};

pub fn short_program_name(program_name: &[u8]) -> &[u8] {
    program_name
        .rsplit(|&b| b == b'/')
        .next()
        .unwrap_or(program_name)
}

pub fn append_try_help(out: &mut Vec<u8>, program_name: &[u8]) {
    out.extend_from_slice(b"Try '");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" --help' for more information.\n");
}

pub fn format_error(
    program_name: &[u8],
    errno: Option<i32>,
    message: &[u8],
) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::with_capacity(short.len() + message.len() + 32);
    out.extend_from_slice(short);
    out.extend_from_slice(b": ");
    out.extend_from_slice(message);
    if let Some(err) = errno {
        if err != 0 {
            out.extend_from_slice(b": ");
            append_strerror(&mut out, err);
        }
    }
    out.push(b'\n');
    out
}

pub fn format_missing_operand(program_name: &[u8]) -> Vec<u8> {
    let mut out = format_error(program_name, None, b"missing operand");
    append_try_help(&mut out, program_name);
    out
}

pub fn format_missing_operand_after(
    program_name: &[u8],
    operand: &[u8],
    locale: LocaleKind,
) -> Vec<u8> {
    let mut msg = Vec::from(&b"missing operand after "[..]);
    msg.extend_from_slice(&quote_locale(operand, locale));
    let mut out = format_error(program_name, None, &msg);
    append_try_help(&mut out, program_name);
    out
}

pub fn format_extra_operand(
    program_name: &[u8],
    operand: &[u8],
    locale: LocaleKind,
) -> Vec<u8> {
    let mut msg = Vec::from(&b"extra operand "[..]);
    msg.extend_from_slice(&quote_locale(operand, locale));
    let mut out = format_error(program_name, None, &msg);
    append_try_help(&mut out, program_name);
    out
}

pub fn format_quoteaf(arg: &[u8], locale: LocaleKind) -> Vec<u8> {
    quote_shell_escape_always(arg, locale)
}

#[derive(Clone, Copy, Debug)]
pub struct Author {
    pub ascii: &'static str,
    pub utf8: &'static str,
}

fn append_authors(out: &mut Vec<u8>, names: &[&[u8]]) {
    match names.len() {
        0 => {}
        1 => {
            out.extend_from_slice(names[0]);
            out.extend_from_slice(b".\n");
        }
        2 => {
            out.extend_from_slice(names[0]);
            out.extend_from_slice(b" and ");
            out.extend_from_slice(names[1]);
            out.extend_from_slice(b".\n");
        }
        _ => {
            let last = names.len() - 1;
            let mut i = 0;
            while i < last {
                out.extend_from_slice(names[i]);
                if (i + 1) % 3 == 0 {
                    out.extend_from_slice(b",\n");
                } else {
                    out.extend_from_slice(b", ");
                }
                i += 1;
            }
            out.extend_from_slice(b"and ");
            out.extend_from_slice(names[last]);
            out.extend_from_slice(b".\n");
        }
    }
}

pub fn format_version_authors(program: &str, authors: &[Author], locale: LocaleKind) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(program.as_bytes());
    out.extend_from_slice(
        b" (GNU coreutils) 9.12\n\
Copyright (C) 2026 Free Software Foundation, Inc.\n\
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n\
This is free software: you are free to change and redistribute it.\n\
There is NO WARRANTY, to the extent permitted by law.\n\n\
Written by ",
    );
    let mut names = Vec::with_capacity(authors.len());
    for a in authors {
        let s = if locale == LocaleKind::Utf8 {
            a.utf8
        } else {
            a.ascii
        };
        names.push(s.as_bytes());
    }
    append_authors(&mut out, &names);
    out
}

pub fn format_version(program: &str, authors: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(program.as_bytes());
    out.extend_from_slice(
        b" (GNU coreutils) 9.12\n\
Copyright (C) 2026 Free Software Foundation, Inc.\n\
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n\
This is free software: you are free to change and redistribute it.\n\
There is NO WARRANTY, to the extent permitted by law.\n\n\
Written by ",
    );
    let names: Vec<&[u8]> = authors.iter().map(|s| s.as_bytes()).collect();
    append_authors(&mut out, &names);
    out
}

pub fn append_ancillary_info(out: &mut Vec<u8>, program: &str) {
    out.extend_from_slice(
        b"\n\
Report bugs to: <bug-coreutils@gnu.org>.\n\
GNU coreutils home page: <https://www.gnu.org/software/coreutils/>\n\
General help using GNU software: <https://www.gnu.org/gethelp/>\n\
Full documentation <https://www.gnu.org/software/coreutils/",
    );
    out.extend_from_slice(program.as_bytes());
    out.extend_from_slice(b">\nor available locally via: info '(coreutils) ");
    out.extend_from_slice(program.as_bytes());
    out.extend_from_slice(b" invocation'\n");
}

pub fn append_usage_builtin_warning(out: &mut Vec<u8>, program: &str) {
    out.extend_from_slice(b"\nYour shell may have its own version of ");
    out.extend_from_slice(program.as_bytes());
    out.extend_from_slice(
        b", which usually supersedes\n\
the version described here.  Please refer to your shell's documentation\n\
for details about the options it supports.\n",
    );
}

pub fn append_exec_status(out: &mut Vec<u8>, program: &str) {
    out.extend_from_slice(b"\nExit status:\n  125  if the ");
    out.extend_from_slice(program.as_bytes());
    out.extend_from_slice(
        concat!(
            " command itself fails\n",
            "  126  if COMMAND is found but cannot be invoked\n",
            "  127  if COMMAND cannot be found\n",
            "  -    the exit status of COMMAND otherwise\n",
        )
        .as_bytes(),
    );
}

pub const HELP_OPTION_DESCRIPTION: &[u8] =
    b"      --help\n         display this help and exit\n";
pub const VERSION_OPTION_DESCRIPTION: &[u8] =
    b"      --version\n         output version information and exit\n";

pub fn append_strerror(out: &mut Vec<u8>, errno: i32) {
    let msg: &[u8] = match errno {
        0 => b"Success",
        1 => b"Operation not permitted",
        2 => b"No such file or directory",
        3 => b"No such process",
        4 => b"Interrupted system call",
        5 => b"Input/output error",
        6 => b"No such device or address",
        7 => b"Argument list too long",
        8 => b"Exec format error",
        9 => b"Bad file descriptor",
        10 => b"No child processes",
        11 => b"Resource temporarily unavailable",
        12 => b"Cannot allocate memory",
        13 => b"Permission denied",
        14 => b"Bad address",
        16 => b"Device or resource busy",
        17 => b"File exists",
        18 => b"Invalid cross-device link",
        19 => b"No such device",
        20 => b"Not a directory",
        21 => b"Is a directory",
        22 => b"Invalid argument",
        23 => b"Too many open files in system",
        24 => b"Too many open files",
        25 => b"Inappropriate ioctl for device",
        27 => b"File too large",
        28 => b"No space left on device",
        29 => b"Illegal seek",
        30 => b"Read-only file system",
        31 => b"Too many links",
        32 => b"Broken pipe",
        34 => b"Numerical result out of range",
        36 => b"File name too long",
        38 => b"Function not implemented",
        39 => b"Directory not empty",
        40 => b"Too many levels of symbolic links",
        75 => b"Value too large for defined data type",
        84 => b"Invalid or incomplete multibyte or wide character",
        95 => b"Operation not supported",
        116 => b"Stale file handle",
        _ => {
            out.extend_from_slice(format!("Unknown error {errno}").as_bytes());
            return;
        }
    };
    out.extend_from_slice(msg);
}
