// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_version,
};
use rustbox_core::expand_tabs::{TabParseError, TabStops};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mcel::scan_mcel;
use rustbox_core::quote::{quote_locale, quote_shell_escape};
use rustbox_sys::Sys;

use crate::common::{
    InputReader, current_locale, emit_stderr, incomplete_mb_tail, is_posixly_correct,
    write_stdout_checked,
};

const SPECS: [OptSpec<'static>; 12] = [
    OptSpec { long: "tabs", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
    OptSpec { long: "initial", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
    OptSpec { long: "", short: Some(b'0'), arg_kind: OptArgKind::Optional, val: b'0' as i32 },
    OptSpec { long: "", short: Some(b'1'), arg_kind: OptArgKind::Optional, val: b'1' as i32 },
    OptSpec { long: "", short: Some(b'2'), arg_kind: OptArgKind::Optional, val: b'2' as i32 },
    OptSpec { long: "", short: Some(b'3'), arg_kind: OptArgKind::Optional, val: b'3' as i32 },
    OptSpec { long: "", short: Some(b'4'), arg_kind: OptArgKind::Optional, val: b'4' as i32 },
    OptSpec { long: "", short: Some(b'5'), arg_kind: OptArgKind::Optional, val: b'5' as i32 },
    OptSpec { long: "", short: Some(b'6'), arg_kind: OptArgKind::Optional, val: b'6' as i32 },
    OptSpec { long: "", short: Some(b'7'), arg_kind: OptArgKind::Optional, val: b'7' as i32 },
    OptSpec { long: "", short: Some(b'8'), arg_kind: OptArgKind::Optional, val: b'8' as i32 },
    OptSpec { long: "", short: Some(b'9'), arg_kind: OptArgKind::Optional, val: b'9' as i32 },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [FILE]...\n",
            "Convert tabs in each FILE to spaces, writing to standard output.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -i, --initial\n",
            "         do not convert tabs after non blanks\n",
            "  -t, --tabs=N\n",
            "         have tabs N characters apart, not 8\n",
            "  -t, --tabs=LIST\n",
            "         use comma separated list of tab positions.\n",
            "         The last specified position can be prefixed with '/'\n",
            "         to specify a tab size to use after the last\n",
            "         explicitly specified tab stop.  Also a prefix of '+'\n",
            "         can be used to align remaining tab stops relative to\n",
            "         the last specified tab stop instead of the first column\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "expand");
    out
}

pub(crate) fn eucjp_err_byte_width(b: u8) -> u64 {
    if matches!(
        b,
        0xa1..=0xa4
            | 0xa6..=0xaa
            | 0xac
            | 0xae..=0xb1
            | 0xb4
            | 0xb6
            | 0xb8
            | 0xba
            | 0xbf..=0xcf
            | 0xd1..=0xff
    ) {
        2
    } else {
        1
    }
}

pub(crate) fn emit_tab_error(program_name: &[u8], err: TabParseError, locale: LocaleKind, sys: &mut dyn Sys) {
    let mut msg = Vec::new();
    match err {
        TabParseError::SlashOnlyLast => {
            msg.extend_from_slice(b"'/' specifier only allowed with the last value");
        }
        TabParseError::PlusOnlyLast => {
            msg.extend_from_slice(b"'+' specifier only allowed with the last value");
        }
        TabParseError::SlashNotAtStart(s) => {
            msg.extend_from_slice(b"'/' specifier not at start of number: ");
            msg.extend_from_slice(&quote_locale(&s, locale));
        }
        TabParseError::PlusNotAtStart(s) => {
            msg.extend_from_slice(b"'+' specifier not at start of number: ");
            msg.extend_from_slice(&quote_locale(&s, locale));
        }
        TabParseError::TooLarge(s) => {
            msg.extend_from_slice(b"tab stop is too large ");
            msg.extend_from_slice(&quote_locale(&s, locale));
        }
        TabParseError::InvalidChars(s) => {
            msg.extend_from_slice(b"tab size contains invalid character(s): ");
            msg.extend_from_slice(&quote_locale(&s, locale));
        }
        TabParseError::ZeroTabSize => msg.extend_from_slice(b"tab size cannot be 0"),
        TabParseError::NotAscending => msg.extend_from_slice(b"tab sizes must be ascending"),
        TabParseError::MutuallyExclusive => {
            msg.extend_from_slice(b"'/' specifier is mutually exclusive with '+'");
        }
        TabParseError::TooFarApart => msg.extend_from_slice(b"tabs are too far apart"),
    }
    emit_stderr(sys, &format_error(program_name, None, &msg));
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut convert_entire_line = true;
    let mut tabs = TabStops::default();

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("expand", &["David MacKenzie"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, .. } if val == b'i' as i32 => {
                convert_entire_line = false;
            }
            OptEvent::Option { val, arg } => {
                let mut tmp = Vec::new();
                let raw = if val == b't' as i32 {
                    arg.unwrap_or_default()
                } else {
                    tmp.push(val as u8);
                    if let Some(rest) = arg {
                        tmp.extend_from_slice(rest);
                    }
                    &tmp
                };
                if let Err(err) = tabs.parse_tab_stops(raw) {
                    emit_tab_error(program_name, err, locale, sys);
                    return 1;
                }
            }
        }
    }

    if let Err(err) = tabs.finalize() {
        emit_tab_error(program_name, err, locale, sys);
        return 1;
    }

    let files: Vec<&[u8]> = if parsed.operands.is_empty() {
        alloc::vec![b"-".as_slice()]
    } else {
        parsed.operands
    };

    let mut out = Vec::new();
    let mut ok = true;
    // Maintain line conversion state across concatenated files, matching upstream `expand.c`.
    let mut convert = true;
    let mut column: u64 = 0;
    let mut tab_index: usize = 0;

    for file in files {
        let mut reader = match InputReader::open(file, sys) {
            Ok(r) => r,
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_shell_escape(file, locale)),
                );
                ok = false;
                continue;
            }
        };
        let mut buf = [0u8; 8196];
        let mut carry = 0usize;
        let mut eof = false;
        while !eof || carry > 0 {
            let tail_hold = if eof { 0 } else { incomplete_mb_tail(&buf[..carry], locale) };
            if !eof && carry == tail_hold {
                match reader.read_chunk(&mut buf[carry..], sys) {
                    Ok(0) => eof = true,
                    Ok(n) => carry += n,
                    Err(errno) => {
                        emit_stderr(
                            sys,
                            &format_error(program_name, Some(errno), &quote_shell_escape(file, locale)),
                        );
                        ok = false;
                        break;
                    }
                }
            }
            let tail_hold = if eof { 0 } else { incomplete_mb_tail(&buf[..carry], locale) };
            let limit = carry - tail_hold;
            let mut pos = 0usize;
            while pos < limit {
                if out.len() >= 8192 {
                    if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                        reader.close(sys);
                        return code;
                    }
                    out.clear();
                }
                let g = scan_mcel(&buf[pos..carry], locale);
                let ch_bytes = &buf[pos..pos + g.len];
                pos += g.len;

                if convert {
                    convert = (convert_entire_line || g.is_sep) && convert;
                    if g.ch == Some('\t') {
                        let Some((next_tab_column, _)) = tabs.next_tab_column(column, &mut tab_index)
                        else {
                            reader.close(sys);
                            emit_stderr(sys, &format_error(program_name, None, b"input line is too long"));
                            return 1;
                        };
                        let spaces = next_tab_column - column;
                        column = next_tab_column;
                        out.resize(out.len() + spaces as usize, b' ');
                        continue;
                    } else if g.ch == Some('\x08') {
                        column = column.saturating_sub(1);
                        tab_index = tab_index.saturating_sub(1);
                    } else {
                        let w = if g.ch == Some('\0') {
                            0
                        } else if g.ch.is_none() && locale == LocaleKind::EucJp {
                            eucjp_err_byte_width(ch_bytes[0])
                        } else {
                            u64::try_from(g.width).unwrap_or(1)
                        };
                        let Some(next_col) = column.checked_add(w) else {
                            reader.close(sys);
                            emit_stderr(sys, &format_error(program_name, None, b"input line is too long"));
                            return 1;
                        };
                        column = next_col;
                    }
                }

                out.extend_from_slice(ch_bytes);
                if g.ch == Some('\n') {
                    convert = true;
                    column = 0;
                    tab_index = 0;
                }
            }
            let rem = carry - pos;
            if rem > 0 {
                buf.copy_within(pos..carry, 0);
            }
            carry = rem;
            if !out.is_empty() {
                if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                    reader.close(sys);
                    return code;
                }
                out.clear();
            }
        }
        reader.close(sys);
    }

    if !out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
            return code;
        }
    }
    if ok { 0 } else { 1 }
}
