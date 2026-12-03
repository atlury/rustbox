// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error, format_version};
use rustbox_core::expand_tabs::TabStops;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mcel::scan_mcel;
use rustbox_core::quote::quote_shell_escape_colon;
use rustbox_sys::Sys;

use crate::common::{
    InputReader, current_locale, emit_stderr, incomplete_mb_tail, is_posixly_correct,
    write_stdout_checked,
};
use crate::expand::{emit_tab_error, eucjp_err_byte_width};

const FIRST_ONLY_VAL: i32 = 256;

const SPECS: [OptSpec<'static>; 14] = [
    OptSpec { long: "all", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "first-only", short: None, arg_kind: OptArgKind::None, val: FIRST_ONLY_VAL },
    OptSpec { long: "tabs", short: Some(b't'), arg_kind: OptArgKind::Required, val: b't' as i32 },
    OptSpec { long: "", short: Some(b','), arg_kind: OptArgKind::None, val: b',' as i32 },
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
            "Convert blanks in each FILE to tabs, writing to standard output.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -a, --all\n",
            "         convert all blanks, instead of just initial blanks\n",
            "      --first-only\n",
            "         convert only leading sequences of blanks (overrides -a)\n",
            "  -t, --tabs=N\n",
            "         have tabs N characters apart instead of 8 (enables -a)\n",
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
    append_ancillary_info(&mut out, "unexpand");
    out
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

    let mut convert_entire_line = false;
    let mut convert_first_only = false;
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
                let text = format_version("unexpand", &["David MacKenzie"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'a' as i32 => convert_entire_line = true,
                FIRST_ONLY_VAL => convert_first_only = true,
                x if x == b',' as i32 => {}
                x => {
                    if x == b't' as i32 {
                        convert_entire_line = true;
                    }
                    let mut tmp = Vec::new();
                    let raw = if x == b't' as i32 {
                        arg.unwrap_or_default()
                    } else {
                        tmp.push(x as u8);
                        if let Some(rest) = arg {
                            tmp.extend_from_slice(rest);
                        }
                        &tmp
                    };
                    if let Err(err) = tabs.parse_tab_stops(raw) {
                        if x != b't' as i32
                            && matches!(err, rustbox_core::expand_tabs::TabParseError::TooLarge(_))
                        {
                            emit_stderr(sys, &format_error(program_name, None, b"tab stop is too large"));
                        } else {
                            emit_tab_error(program_name, err, locale, sys);
                        }
                        return 1;
                    }
                }
            },
        }
    }

    if convert_first_only {
        convert_entire_line = false;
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

    let mut convert = true;
    let mut prev_blank = true;
    let mut one_blank_before_tab_stop = false;
    let mut column: u64 = 0;
    let mut tab_index: usize = 0;
    let mut pending_blank: Vec<u8> = Vec::new();

    for file in files {
        let mut reader = match InputReader::open(file, sys) {
            Ok(r) => r,
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_shell_escape_colon(file, locale)),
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
                            &format_error(program_name, Some(errno), &quote_shell_escape_colon(file, locale)),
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
                let mut emit_current = true;

                if convert {
                    let blank = g.is_sep;
                    if blank {
                        let Some((next_tab_column, last_tab)) = tabs.next_tab_column(column, &mut tab_index) else {
                            reader.close(sys);
                            emit_stderr(sys, &format_error(program_name, None, b"input line is too long"));
                            return 1;
                        };
                        if last_tab {
                            convert = false;
                        }
                        if convert {
                            if g.ch == Some('\t') {
                                column = next_tab_column;
                                if !pending_blank.is_empty() {
                                    pending_blank[0] = b'\t';
                                }
                            } else {
                                let w = if g.ch == Some('\0') {
                                    0
                                } else if g.ch.is_none() && locale == LocaleKind::EucJp {
                                    eucjp_err_byte_width(ch_bytes[0])
                                } else {
                                    u64::try_from(g.width).unwrap_or(1)
                                };
                                column = column.saturating_add(w);
                                if !(prev_blank && column >= next_tab_column) {
                                    if column == next_tab_column {
                                        one_blank_before_tab_stop = true;
                                    }
                                    pending_blank.extend_from_slice(ch_bytes);
                                    prev_blank = true;
                                    continue;
                                }
                                emit_current = false;
                                out.push(b'\t');
                                pending_blank.clear();
                                pending_blank.push(b'\t');
                            }
                            if one_blank_before_tab_stop {
                                pending_blank.truncate(1);
                            } else {
                                pending_blank.clear();
                            }
                        }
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

                    if !pending_blank.is_empty() {
                        if pending_blank.len() > 1 && one_blank_before_tab_stop {
                            pending_blank[0] = b'\t';
                        }
                        out.extend_from_slice(&pending_blank);
                        pending_blank.clear();
                        one_blank_before_tab_stop = false;
                    }

                    prev_blank = blank;
                    convert = (convert_entire_line || blank) && convert;
                }

                if emit_current {
                    out.extend_from_slice(ch_bytes);
                }
                if g.ch == Some('\n') {
                    convert = true;
                    prev_blank = true;
                    one_blank_before_tab_stop = false;
                    column = 0;
                    tab_index = 0;
                    pending_blank.clear();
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

    if !pending_blank.is_empty() {
        if pending_blank.len() > 1 && one_blank_before_tab_stop {
            pending_blank[0] = b'\t';
        }
        out.extend_from_slice(&pending_blank);
    }

    if !out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
            return code;
        }
    }
    i32::from(!ok)
}
