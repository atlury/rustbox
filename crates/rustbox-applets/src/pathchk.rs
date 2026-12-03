// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_missing_operand, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::{QuotingStyle, quote_locale, quote_shell_escape, quote_shell_escape_always, quote_with_style};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const PORTABILITY_VAL: i32 = 128;
const POSIX_PATH_MAX: usize = 256;
const POSIX_NAME_MAX: usize = 14;
const XOPEN_PATH_MAX: usize = 1024;
const XOPEN_NAME_MAX: usize = 255;
const ENOENT: i32 = 2;

const SPECS: [OptSpec<'static>; 3] = [
    OptSpec {
        long: "",
        short: Some(b'p'),
        arg_kind: OptArgKind::None,
        val: b'p' as i32,
    },
    OptSpec {
        long: "",
        short: Some(b'P'),
        arg_kind: OptArgKind::None,
        val: b'P' as i32,
    },
    OptSpec {
        long: "portability",
        short: None,
        arg_kind: OptArgKind::None,
        val: PORTABILITY_VAL,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... NAME...\n",
            "Diagnose invalid or non-portable file names.\n\n",
            "  -p     check for most POSIX systems\n",
            "  -P     check for empty names and leading \"-\"\n",
            "      --portability\n",
            "         check for all POSIX systems (equivalent to -p -P)\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "pathchk");
    out
}

fn is_portable_byte(b: u8) -> bool {
    matches!(
        b,
        b'/' | b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'
    )
}

fn char_len_in_locale(slice: &[u8], locale: LocaleKind) -> usize {
    if slice.is_empty() {
        return 1;
    }
    match locale {
        LocaleKind::Utf8 => {
            let b0 = slice[0];
            if b0 < 0x80 {
                1
            } else if (b0 & 0xe0) == 0xc0 && slice.len() >= 2 && (slice[1] & 0xc0) == 0x80 {
                2
            } else if (b0 & 0xf0) == 0xe0
                && slice.len() >= 3
                && (slice[1] & 0xc0) == 0x80
                && (slice[2] & 0xc0) == 0x80
            {
                3
            } else if (b0 & 0xf8) == 0xf0
                && slice.len() >= 4
                && (slice[1] & 0xc0) == 0x80
                && (slice[2] & 0xc0) == 0x80
                && (slice[3] & 0xc0) == 0x80
            {
                4
            } else {
                1
            }
        }
        LocaleKind::EucJp => {
            let b0 = slice[0];
            if b0 >= 0xa1 && b0 <= 0xfe && slice.len() >= 2 && slice[1] >= 0xa1 && slice[1] <= 0xfe
            {
                2
            } else {
                1
            }
        }
        LocaleKind::Gb18030 => {
            let b0 = slice[0];
            if slice.len() >= 4
                && (0x81..=0xfe).contains(&b0)
                && (0x30..=0x39).contains(&slice[1])
                && (0x81..=0xfe).contains(&slice[2])
                && (0x30..=0x39).contains(&slice[3])
            {
                4
            } else if slice.len() >= 2
                && (0x81..=0xfe).contains(&b0)
                && ((0x40..=0x7e).contains(&slice[1]) || (0x80..=0xfe).contains(&slice[1]))
            {
                2
            } else {
                1
            }
        }
        LocaleKind::Posix | LocaleKind::Iso88591 => 1,
    }
}

fn validate_file_name(
    file: &[u8],
    check_basic: bool,
    check_extra: bool,
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> bool {
    if check_extra {
        let mut i = 0;
        while i < file.len() {
            if file[i] == b'-' && (i == 0 || file[i - 1] == b'/') {
                let mut msg = Vec::from(&b"leading '-' in a component of file name "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(file, locale));
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return false;
            }
            i += 1;
        }
    }

    if (check_basic || check_extra) && file.is_empty() {
        emit_stderr(sys, &format_error(program_name, None, b"empty file name"));
        return false;
    }

    let mut file_exists = false;
    if check_basic {
        if let Some(pos) = file.iter().position(|&b| !is_portable_byte(b)) {
            let clen = char_len_in_locale(&file[pos..], locale);
            let bad_char = quote_with_style(
                &file[pos..pos + clen],
                QuotingStyle::Locale,
                locale,
            );
            let mut msg = Vec::from(&b"non-portable character "[..]);
            msg.extend_from_slice(&bad_char);
            msg.extend_from_slice(b" in file name ");
            msg.extend_from_slice(&quote_shell_escape_always(file, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return false;
        }
    } else {
        match sys.stat(file, false) {
            Ok(_) => file_exists = true,
            Err(e) if e == ENOENT && !file.is_empty() => {}
            Err(e) => {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(e), &quote_shell_escape(file, locale)),
                );
                return false;
            }
        }
    }

    if check_basic || (!file_exists && XOPEN_PATH_MAX <= file.len()) {
        let maxsize = if check_basic {
            POSIX_PATH_MAX
        } else {
            4096usize
        };
        if maxsize <= file.len() {
            let mut msg = Vec::from(
                format!("limit {} exceeded by length {} of file name ", maxsize - 1, file.len())
                    .as_bytes(),
            );
            msg.extend_from_slice(&quote_shell_escape_always(file, locale));
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return false;
        }
    }

    let mut check_components = check_basic;
    if !check_components && !file_exists {
        for comp in file.split(|&b| b == b'/') {
            if XOPEN_NAME_MAX < comp.len() {
                check_components = true;
                break;
            }
        }
    }

    if check_components {
        let name_max = if check_basic {
            POSIX_NAME_MAX
        } else {
            let root = if file.starts_with(b"/") {
                b"/".as_slice()
            } else {
                b".".as_slice()
            };
            sys.statfs_namelen(root).unwrap_or(255)
        };
        for comp in file.split(|&b| b == b'/') {
            if !comp.is_empty() && comp.len() > name_max {
                let mut msg = Vec::from(
                    format!(
                        "limit {} exceeded by length {} of file name component ",
                        name_max,
                        comp.len()
                    )
                    .as_bytes(),
                );
                msg.extend_from_slice(&quote_locale(comp, locale));
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return false;
            }
        }
    }

    true
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::StopAtFirstNonOpt,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut check_basic = false;
    let mut check_extra = false;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Option { val, .. } if val == b'p' as i32 => check_basic = true,
            OptEvent::Option { val, .. } if val == b'P' as i32 => check_extra = true,
            OptEvent::Option { val, .. } if val == PORTABILITY_VAL => {
                check_basic = true;
                check_extra = true;
            }
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version(
                    "pathchk",
                    &["Paul Eggert", "David MacKenzie", "Jim Meyering"],
                );
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            _ => {}
        }
    }

    if parsed.operands.is_empty() {
        emit_stderr(sys, &format_missing_operand(program_name));
        return 1;
    }

    let mut ok = true;
    for &op in &parsed.operands {
        if !validate_file_name(op, check_basic, check_extra, program_name, locale, sys) {
            ok = false;
        }
    }
    if ok { 0 } else { 1 }
}
