// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{format_error, format_version};
use rustbox_core::expand_tabs::{TabParseError, TabStops};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mcel::scan_mcel;
use rustbox_core::quote::quote_locale;
use rustbox_sys::primitives::Sys;

use crate::common::{
    coalesce_digit_opt_arg, current_locale, emit_stderr, gnu_help, stream_mb_files,
    write_stdout_checked,
};

const SPECS: [OptSpec<'static>; 12] = [
    OptSpec::req("tabs", b't'),
    OptSpec::flag("initial", b'i'),
    OptSpec::short_opt(b'0'),
    OptSpec::short_opt(b'1'),
    OptSpec::short_opt(b'2'),
    OptSpec::short_opt(b'3'),
    OptSpec::short_opt(b'4'),
    OptSpec::short_opt(b'5'),
    OptSpec::short_opt(b'6'),
    OptSpec::short_opt(b'7'),
    OptSpec::short_opt(b'8'),
    OptSpec::short_opt(b'9'),
];

const HELP_BODY: &[u8] = concat!(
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
.as_bytes();

pub(crate) fn emit_tab_error(
    program_name: &[u8],
    err: TabParseError,
    locale: LocaleKind,
    sys: &mut Sys,
) {
    let mut msg = Vec::new();
    match err {
        TabParseError::SlashOnlyLast => {
            msg.extend_from_slice(b"'/' specifier only allowed with the last value");
        }
        TabParseError::PlusOnlyLast => {
            msg.extend_from_slice(b"'+' specifier only allowed with the last value");
        }
        TabParseError::SlashNotAtStart(s) => {
            push_bytes!(
                msg,
                b"'/' specifier not at start of number: ",
                &quote_locale(&s, locale)
            );
        }
        TabParseError::PlusNotAtStart(s) => {
            push_bytes!(
                msg,
                b"'+' specifier not at start of number: ",
                &quote_locale(&s, locale)
            );
        }
        TabParseError::TooLarge(s) => {
            push_bytes!(msg, b"tab stop is too large ", &quote_locale(&s, locale));
        }
        TabParseError::InvalidChars(s) => {
            push_bytes!(
                msg,
                b"tab size contains invalid character(s): ",
                &quote_locale(&s, locale)
            );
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

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
    let locale = current_locale(sys);
    let parsed = parse_cli_or_ret!(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        locale,
        1,
        sys
    );

    let mut convert_entire_line = true;
    let mut tabs = TabStops::default();

    let mut scratch = Vec::new();
    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &gnu_help(program_name, HELP_BODY, b"", "expand"),
                    1,
                );
            }
            OptEvent::Version => {
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &format_version("expand", &["David MacKenzie"]),
                    1,
                );
            }
            OptEvent::Option { val, .. } if val == b'i' as i32 => {
                convert_entire_line = false;
            }
            OptEvent::Option { val, arg } => {
                let raw = coalesce_digit_opt_arg(val, b't', arg, &mut scratch);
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

    // Maintain line conversion state across concatenated files, matching upstream `expand.c`.
    let mut convert = true;
    let mut column: u64 = 0;
    let mut tab_index: usize = 0;

    let res = stream_mb_files(
        program_name,
        &parsed.operands,
        locale,
        false,
        sys,
        |chunk, out, sys| {
            let Some((buf, limit)) = chunk else {
                return Ok(0);
            };
            let mut pos = 0usize;
            while pos < limit {
                if out.len() >= 8192 {
                    write_stdout_checked(sys, program_name, out, 1)?;
                    out.clear();
                }
                let g = scan_mcel(&buf[pos..limit], locale);
                let ch_bytes = &buf[pos..pos + g.len];
                pos += g.len;

                if convert {
                    convert = (convert_entire_line || g.is_sep) && convert;
                    if g.ch == Some('\t') {
                        let Some((next_tab_column, _)) =
                            tabs.next_tab_column(column, &mut tab_index)
                        else {
                            emit_stderr(
                                sys,
                                &format_error(program_name, None, b"input line is too long"),
                            );
                            return Err(1);
                        };
                        let mut spaces = next_tab_column - column;
                        column = next_tab_column;
                        while spaces > 0 {
                            let n = spaces.min((8192 - out.len()) as u64) as usize;
                            out.resize(out.len() + n, b' ');
                            spaces -= n as u64;
                            if out.len() == 8192 {
                                write_stdout_checked(sys, program_name, out, 1)?;
                                out.clear();
                            }
                        }
                        continue;
                    } else if g.ch == Some('\x08') {
                        column = column.saturating_sub(1);
                        tab_index = tab_index.saturating_sub(1);
                    } else {
                        let w = if g.ch == Some('\0') {
                            0
                        } else {
                            u64::try_from(g.width).unwrap_or(1)
                        };
                        let Some(next_col) = column.checked_add(w) else {
                            emit_stderr(
                                sys,
                                &format_error(program_name, None, b"input line is too long"),
                            );
                            return Err(1);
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
            Ok(pos)
        },
    );
    match res {
        Ok(true) => 0,
        Ok(false) => 1,
        Err(code) => code,
    }
}
