// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mcel::decode_utf8_char;
use rustbox_core::util_linux::{
    colrm_keep_before, colrm_tab_advance, format_ul_version, parse_ul_u64_or_err,
};
use rustbox_core::wc_core::unicode_char_width;
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, read_input_or_stdin, write_stdout_checked,
};

const SPECS: [OptSpec<'static>; 2] = [
    OptSpec {
        long: "",
        short: Some(b'V'),
        arg_kind: OptArgKind::None,
        val: b'V' as i32,
    },
    OptSpec {
        long: "",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [startcol [endcol]]\n\nFilter out the specified columns from standard input.\n\nOptions:\n -h, --help     display this help\n -V, --version  display version\n\nFor more details see colrm(1).\n",
    );
    out
}

#[inline]
fn next_token<'a>(buf: &'a [u8], pos: usize, utf8: bool) -> (&'a [u8], u32, usize) {
    if utf8 {
        if let Some((ch, len)) = decode_utf8_char(&buf[pos..]) {
            return (&buf[pos..pos + len], ch as u32, pos + len);
        }
    }
    (&buf[pos..pos + 1], buf[pos] as u32, pos + 1)
}

#[inline]
fn advance_col(ct: u64, ch: u32, utf8: bool) -> (u64, u64) {
    if ch == b'\t' as u32 {
        (ct, colrm_tab_advance(ct))
    } else if ch == b'\x08' as u32 {
        (ct, ct.saturating_sub(1))
    } else if utf8 {
        let w = unicode_char_width(ch) as u64;
        (ct, ct.saturating_add(w))
    } else {
        let w = if (0x20..=0x7e).contains(&ch) { 1 } else { 0 };
        (ct, ct.saturating_add(w))
    }
}

pub fn colrm_filter(data: &[u8], first: u64, last: u64, utf8: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut pos = 0usize;

    'line: while pos < data.len() {
        let mut ct = 0u64;
        let mut old_ct = 0u64;

        // Keep columns strictly before `first` (or all columns if `first == 0`).
        let mut broke_mid_line = false;
        while pos < data.len() {
            let (tok, ch, next_pos) = next_token(data, pos, utf8);
            pos = next_pos;
            if ch == b'\n' as u32 {
                out.push(b'\n');
                continue 'line;
            }
            let (prev, next) = advance_col(ct, ch, utf8);
            old_ct = prev;
            ct = next;
            if colrm_keep_before(first, ct) {
                out.extend_from_slice(tok);
                continue;
            }
            broke_mid_line = true;
            break;
        }
        if !broke_mid_line {
            break;
        }

        if old_ct + 1 < first {
            out.resize(out.len() + (first - (old_ct + 1)) as usize, b' ');
        }

        // Discard columns up to `last` (or rest of line if `last == 0`).
        while last == 0 || ct < last {
            if pos >= data.len() {
                break 'line;
            }
            let (_, ch, next_pos) = next_token(data, pos, utf8);
            pos = next_pos;
            if ch == b'\n' as u32 {
                out.push(b'\n');
                continue 'line;
            }
            let (_, next) = advance_col(ct, ch, utf8);
            ct = next;
        }

        // Output remaining columns after `last`, padding if a wide char or tab crossed `last`.
        let mut padding = false;
        while pos < data.len() {
            let (tok, ch, next_pos) = next_token(data, pos, utf8);
            pos = next_pos;
            if ch == b'\n' as u32 {
                out.push(b'\n');
                continue 'line;
            }
            if !padding && last < ct {
                out.resize(out.len() + (ct - last) as usize, b' ');
                padding = true;
            }
            out.extend_from_slice(tok);
        }
    }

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
                let text = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, .. } if val == b'h' as i32 => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, .. } if val == b'V' as i32 => {
                let text = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { .. } => {}
        }
    }

    let first = if let Some(&arg) = parsed.operands.first() {
        match parse_ul_u64_or_err(program_name, arg, b"invalid first argument") {
            Ok(v) => v,
            Err(err) => {
                emit_stderr(sys, &err);
                return 1;
            }
        }
    } else {
        0
    };
    let last = if let Some(&arg) = parsed.operands.get(1) {
        match parse_ul_u64_or_err(program_name, arg, b"invalid second argument") {
            Ok(v) => v,
            Err(err) => {
                emit_stderr(sys, &err);
                return 1;
            }
        }
    } else {
        0
    };

    let data = match read_input_or_stdin(b"-", sys) {
        Ok(d) => d,
        Err(errno) => {
            emit_stderr(sys, &rustbox_core::util_linux::format_ul_warn(program_name, b"read error", errno));
            return 1;
        }
    };
    let out = colrm_filter(&data, first, last, locale == LocaleKind::Utf8);
    match write_stdout_checked(sys, program_name, &out, 1) {
        Ok(()) => 0,
        Err(code) => code,
    }
}
