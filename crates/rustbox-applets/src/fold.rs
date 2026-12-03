// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::mcel::{Mcel, scan_mcel};
use rustbox_core::quote::{quote_locale, quote_shell_escape};
use rustbox_sys::Sys;

use crate::common::{
    InputReader, current_locale, emit_stderr, incomplete_mb_tail, is_posixly_correct,
    write_stdout_checked,
};

const TAB_WIDTH: usize = 8;
const ERANGE: i32 = 34;

#[derive(Clone, Copy, PartialEq, Eq)]
enum CountMode {
    Columns,
    Bytes,
    Characters,
}

const SPECS: [OptSpec<'static>; 14] = [
    OptSpec { long: "bytes", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "characters", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "spaces", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "width", short: Some(b'w'), arg_kind: OptArgKind::Required, val: b'w' as i32 },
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
            "Wrap input lines in each FILE, writing to standard output.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -b, --bytes\n",
            "         count bytes rather than columns\n",
            "  -c, --characters\n",
            "         count characters rather than columns\n",
            "  -s, --spaces\n",
            "         break after blanks, or in words greater than WIDTH\n",
            "  -w, --width=WIDTH\n",
            "         use WIDTH columns instead of 80\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "fold");
    out
}

fn parse_width(raw: &[u8]) -> Result<usize, i32> {
    let mut i = 0;
    while i < raw.len() && raw[i].is_ascii_whitespace() {
        i += 1;
    }
    let rest = &raw[i..];
    if rest.is_empty() || rest[0] == b'-' {
        return Err(0);
    }
    let digits = rest.strip_prefix(b"+").unwrap_or(rest);
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
        return Err(0);
    }
    let max_width = usize::MAX - TAB_WIDTH - 1;
    let mut val = 0usize;
    for &b in digits {
        let Some(next) = val
            .checked_mul(10)
            .and_then(|v| v.checked_add(usize::from(b - b'0')))
        else {
            return Err(ERANGE);
        };
        val = next;
    }
    if val < 1 || val > max_width {
        return Err(ERANGE);
    }
    Ok(val)
}

fn adjust_column(col: usize, g: Mcel, mode: CountMode, last_width: &mut usize) -> usize {
    if mode == CountMode::Bytes {
        return col + g.len;
    }
    match g.ch {
        Some('\x08') => col.saturating_sub(*last_width),
        Some('\r') => 0,
        Some('\t') => col + (TAB_WIDTH - col % TAB_WIDTH),
        _ => {
            *last_width = if mode == CountMode::Characters {
                1
            } else {
                g.width
            };
            col + *last_width
        }
    }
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

    let mut width = 80usize;
    let mut mode = CountMode::Columns;
    let mut break_spaces = false;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Option { val, .. } if val == b'b' as i32 => mode = CountMode::Bytes,
            OptEvent::Option { val, .. } if val == b'c' as i32 => mode = CountMode::Characters,
            OptEvent::Option { val, .. } if val == b's' as i32 => break_spaces = true,
            OptEvent::Option { val, arg } => {
                let mut tmp = Vec::new();
                let raw = if val == b'w' as i32 {
                    arg.unwrap_or_default()
                } else {
                    tmp.push(val as u8);
                    if let Some(rest) = arg {
                        tmp.extend_from_slice(rest);
                    }
                    &tmp
                };
                match parse_width(raw) {
                    Ok(w) => width = w,
                    Err(errno) => {
                        let mut msg = Vec::from(&b"invalid number of columns: "[..]);
                        msg.extend_from_slice(&quote_locale(raw, locale));
                        let err_opt = if errno != 0 { Some(errno) } else { None };
                        emit_stderr(sys, &format_error(program_name, err_opt, &msg));
                        return 1;
                    }
                }
            }
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("fold", &["David MacKenzie"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
        }
    }

    let files: Vec<&[u8]> = if parsed.operands.is_empty() {
        alloc::vec![b"-".as_slice()]
    } else {
        parsed.operands
    };

    let mut ok = true;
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
        let mut buf = [0u8; 65540];
        let mut carry = 0usize;
        let mut eof = false;
        let mut col = 0usize;
        let mut last_width = 0usize;
        let mut line_out: Vec<u8> = Vec::new();
        let mut out = Vec::with_capacity(65536);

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
                if !break_spaces && buf[pos] == b'\n' {
                    let mut end = pos + 1;
                    while end < limit && buf[end] == b'\n' {
                        end += 1;
                    }
                    out.extend_from_slice(&buf[pos..end]);
                    col = 0;
                    last_width = 0;
                    pos = end;
                    if out.len() >= 8192 {
                        if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                            reader.close(sys);
                            return code;
                        }
                        out.clear();
                    }
                    continue;
                }
                if !break_spaces && col < width && buf[pos] >= 0x20 && buf[pos] < 0x7f {
                    let max_take = (limit - pos).min(width - col);
                    let mut end = pos;
                    while end < pos + max_take && buf[end] >= 0x20 && buf[end] < 0x7f {
                        end += 1;
                    }
                    if end > pos {
                        let count = end - pos;
                        out.extend_from_slice(&buf[pos..end]);
                        col += count;
                        last_width = 1;
                        pos = end;
                        if out.len() >= 8192 {
                            if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                                reader.close(sys);
                                return code;
                            }
                            out.clear();
                        }
                        continue;
                    }
                }
                if buf[pos] == b'\n' {
                    if !line_out.is_empty() {
                        out.extend_from_slice(&line_out);
                        line_out.clear();
                    }
                    out.push(b'\n');
                    col = 0;
                    pos += 1;
                    continue;
                }
                let g = scan_mcel(&buf[pos..carry], locale);
                let g_bytes = &buf[pos..pos + g.len];
                pos += g.len;

                loop {
                    col = adjust_column(col, g, mode, &mut last_width);
                    if col > width {
                        if break_spaces {
                            let mut scan_i = 0usize;
                            let mut break_end = 0usize;
                            while scan_i < line_out.len() {
                                let g2 = scan_mcel(&line_out[scan_i..], locale);
                                scan_i += g2.len;
                                if g2.is_sep {
                                    break_end = scan_i;
                                }
                            }
                            if break_end > 0 {
                                out.extend_from_slice(&line_out[..break_end]);
                                out.push(b'\n');
                                line_out.drain(..break_end);
                                col = 0;
                                let mut re_i = 0usize;
                                while re_i < line_out.len() {
                                    let g2 = scan_mcel(&line_out[re_i..], locale);
                                    col = adjust_column(col, g2, mode, &mut last_width);
                                    re_i += g2.len;
                                }
                                continue;
                            }
                        }
                        if break_spaces {
                            if line_out.is_empty() {
                                line_out.extend_from_slice(g_bytes);
                                break;
                            }
                            out.extend_from_slice(&line_out);
                            out.push(b'\n');
                            line_out.clear();
                            col = 0;
                            continue;
                        } else if col > last_width {
                            out.push(b'\n');
                            col = 0;
                            continue;
                        } else {
                            out.extend_from_slice(g_bytes);
                            break;
                        }
                    }
                    if break_spaces {
                        line_out.extend_from_slice(g_bytes);
                    } else {
                        out.extend_from_slice(g_bytes);
                    }
                    break;
                }
                if out.len() >= 8192 {
                    if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                        reader.close(sys);
                        return code;
                    }
                    out.clear();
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
        if !line_out.is_empty() {
            out.extend_from_slice(&line_out);
        }
        if !out.is_empty() {
            if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                return code;
            }
        }
    }
    if ok { 0 } else { 1 }
}
