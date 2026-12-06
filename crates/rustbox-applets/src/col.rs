// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    col_tab_advance, col_tab_count, col_tab_rem_spaces, format_ul_exclusive_err,
    format_ul_try_help, format_ul_version, format_ul_warnx, parse_ul_u32_or_err,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPACE: u32 = b' ' as u32;
const BS: u32 = b'\x08' as u32;
const NL: u32 = b'\n' as u32;
const CR: u32 = b'\r' as u32;
const TAB: u32 = b'\t' as u32;
const VT: u32 = 0x0b;
const ESC: u32 = 0x1b;
const RLF: u32 = 0x07;
const RHLF: u32 = BS;
const FHLF: u32 = TAB;
const SO: u32 = 0x0e;
const SI: u32 = 0x0f;

const BUFFER_MARGIN: usize = 32;

const OPT_HELP_H: i32 = 128;

const SPECS: [OptSpec<'static>; 8] = [
    OptSpec {
        long: "no-backspaces",
        short: Some(b'b'),
        arg_kind: OptArgKind::None,
        val: b'b' as i32,
    },
    OptSpec {
        long: "fine",
        short: Some(b'f'),
        arg_kind: OptArgKind::None,
        val: b'f' as i32,
    },
    OptSpec {
        long: "pass",
        short: Some(b'p'),
        arg_kind: OptArgKind::None,
        val: b'p' as i32,
    },
    OptSpec {
        long: "tabs",
        short: Some(b'h'),
        arg_kind: OptArgKind::None,
        val: b'h' as i32,
    },
    OptSpec {
        long: "spaces",
        short: Some(b'x'),
        arg_kind: OptArgKind::None,
        val: b'x' as i32,
    },
    OptSpec {
        long: "lines",
        short: Some(b'l'),
        arg_kind: OptArgKind::Required,
        val: b'l' as i32,
    },
    OptSpec {
        long: "version",
        short: Some(b'V'),
        arg_kind: OptArgKind::None,
        val: b'V' as i32,
    },
    OptSpec {
        long: "",
        short: Some(b'H'),
        arg_kind: OptArgKind::None,
        val: OPT_HELP_H,
    },
];

#[derive(Clone, Copy)]
struct ColChar {
    column: usize,
    ch: char,
    width: usize,
    set: u8,
}

#[derive(Default)]
struct ColLine {
    chars: Vec<ColChar>,
    max_col: usize,
    needs_sort: bool,
}

struct ColCtl {
    lines: Vec<ColLine>,
    cur_idx: usize,
    max_bufd_lines: usize,
    nblank_lines: usize,
    last_set: u8,
    compress_spaces: bool,
    fine: bool,
    no_backspaces: bool,
    pass_unknown_seqs: bool,
}

struct ColState {
    last_stored_width: Option<usize>,
    ch: u32,
    adjust: usize,
    cur_col: usize,
    cur_line: isize,
    extra_lines: usize,
    max_line: usize,
    nflushd_lines: usize,
    this_line: usize,
    cur_set: u8,
    warned: bool,
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let short = short_program_name(program_name);
    let mut out = Vec::new();
    out.extend_from_slice(b"\nUsage:\n ");
    out.extend_from_slice(short);
    out.extend_from_slice(
        b" [options]\n\nFilter out reverse line feeds from standard input.\n\nOptions:\n -b, --no-backspaces    do not output backspaces\n -f, --fine             permit forward half line feeds\n -p, --pass             pass unknown control sequences\n -h, --tabs             convert spaces to tabs\n -x, --spaces           convert tabs to spaces\n -l, --lines NUM        buffer at least NUM lines\n -H, --help             display this help\n -V, --version          display version\n\nFor more details see col(1).\n",
    );
    out
}

fn push_char_utf8(out: &mut Vec<u8>, ch: char) {
    let mut buf = [0u8; 4];
    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
}

fn flush_blanks(ctl: &mut ColCtl, out: &mut Vec<u8>) {
    let mut nb = ctl.nblank_lines;
    let mut half = false;
    if (nb & 1) != 0 {
        if ctl.fine {
            half = true;
        } else {
            nb += 1;
        }
    }
    nb /= 2;
    out.resize(out.len() + nb, b'\n');
    if half {
        out.extend_from_slice(b"\x1b9");
        if nb == 0 {
            out.push(b'\r');
        }
    }
    ctl.nblank_lines = 0;
}

fn flush_line(ctl: &mut ColCtl, line: &ColLine, out: &mut Vec<u8>) {
    if line.chars.is_empty() {
        return;
    }
    let chars: Vec<ColChar> = if line.needs_sort {
        let mut counts = alloc::vec![0usize; line.max_col + 1];
        for c in &line.chars {
            counts[c.column] += 1;
        }
        let mut tot = 0usize;
        for cnt in &mut counts {
            let save = *cnt;
            *cnt = tot;
            tot += save;
        }
        let mut sorted = alloc::vec![line.chars[0]; line.chars.len()];
        for c in &line.chars {
            let pos = counts[c.column];
            counts[c.column] += 1;
            sorted[pos] = *c;
        }
        sorted
    } else {
        line.chars.clone()
    };

    let mut i = 0usize;
    let mut last_col = 0usize;
    while i < chars.len() {
        let this_col = chars[i].column;
        let mut end = i + 1;
        while end < chars.len() && chars[end].column == this_col {
            end += 1;
        }
        let next_i = end;
        let remaining_after = chars.len() - end;
        if ctl.no_backspaces {
            let c = chars[end - 1];
            if remaining_after > 0 && chars[end].column < this_col + c.width {
                i = next_i;
                continue;
            }
            i = end - 1;
        }

        if last_col < this_col {
            let mut nspace = this_col - last_col;
            if ctl.compress_spaces && nspace > 1 {
                let ntabs = col_tab_count(last_col, this_col);
                if ntabs > 0 {
                    nspace = col_tab_rem_spaces(this_col);
                    out.resize(out.len() + ntabs, b'\t');
                }
            }
            out.resize(out.len() + nspace, b' ');
            last_col = this_col;
        }

        for idx in i..end {
            let c = chars[idx];
            if c.set != ctl.last_set {
                out.push(if c.set == 0 { SI as u8 } else { SO as u8 });
                ctl.last_set = c.set;
            }
            push_char_utf8(out, c.ch);
            if idx + 1 < end {
                out.resize(out.len() + c.width, b'\x08');
            }
        }
        last_col += chars[end - 1].width;
        i = next_i;
    }
}

fn flush_lines(ctl: &mut ColCtl, nflush: usize, out: &mut Vec<u8>) {
    let take = nflush.min(ctl.lines.len());
    for idx in 0..take {
        if !ctl.lines[idx].chars.is_empty() {
            flush_blanks(ctl, out);
            let line = core::mem::take(&mut ctl.lines[idx]);
            flush_line(ctl, &line, out);
        }
        ctl.nblank_lines += 1;
    }
    ctl.lines.drain(..take);
    ctl.cur_idx = ctl.cur_idx.saturating_sub(take);
}

fn update_cur_line(program_name: &[u8], ctl: &mut ColCtl, st: &mut ColState, out: &mut Vec<u8>, sys: &mut dyn Sys) {
    st.adjust = 0;
    let mut nmove = st.cur_line - (st.this_line as isize);
    if !ctl.fine && (st.cur_line & 1) != 0 {
        st.adjust = 1;
        nmove += 1;
    }
    if nmove < 0 {
        while nmove < 0 && ctl.cur_idx > 0 {
            ctl.cur_idx -= 1;
            nmove += 1;
        }
        if nmove != 0 {
            if st.nflushd_lines == 0 {
                let extra = (-nmove) as usize;
                let mut prep = Vec::with_capacity(extra + ctl.lines.len());
                for _ in 0..extra {
                    prep.push(ColLine::default());
                }
                prep.append(&mut ctl.lines);
                ctl.lines = prep;
                ctl.cur_idx = 0;
                st.extra_lines += extra;
            } else {
                if !st.warned {
                    let msg = if st.cur_line < 0 {
                        b"warning: can't back up past first line.".as_slice()
                    } else {
                        b"warning: can't back up -- line already flushed."
                    };
                    emit_stderr(sys, &format_ul_warnx(program_name, msg));
                    st.warned = true;
                }
                st.cur_line -= nmove;
            }
        }
    } else {
        let step = nmove as usize;
        ctl.cur_idx += step;
        while ctl.cur_idx >= ctl.lines.len() {
            ctl.lines.push(ColLine::default());
        }
    }

    st.this_line = (st.cur_line + (st.adjust as isize)) as usize;
    let nmove_flush = (st.this_line as isize) - (st.nflushd_lines as isize);
    if nmove_flush > 0 && ctl.max_bufd_lines + BUFFER_MARGIN <= (nmove_flush as usize) {
        let drop_cnt = (nmove_flush as usize) - ctl.max_bufd_lines;
        st.nflushd_lines += drop_cnt;
        flush_lines(ctl, drop_cnt, out);
    }
}

fn process_char(
    program_name: &[u8],
    ctl: &mut ColCtl,
    st: &mut ColState,
    iter: &mut core::iter::Peekable<alloc::vec::IntoIter<u32>>,
    out: &mut Vec<u8>,
    sys: &mut dyn Sys,
) {
    match st.ch {
        BS => {
            if st.cur_col == 0 {
                return;
            }
            if let Some(w) = st.last_stored_width {
                st.cur_col = st.cur_col.saturating_sub(w);
            } else {
                st.cur_col -= 1;
            }
            return;
        }
        CR => {
            st.cur_col = 0;
            return;
        }
        ESC => {
            match iter.next() {
                Some(RLF) => st.cur_line -= 2,
                Some(RHLF) => st.cur_line -= 1,
                Some(FHLF) => {
                    st.cur_line += 1;
                    if st.cur_line > 0 && st.max_line < (st.cur_line as usize) {
                        st.max_line = st.cur_line as usize;
                    }
                }
                _ => {}
            }
            return;
        }
        NL => {
            st.cur_line += 2;
            if st.cur_line > 0 && st.max_line < (st.cur_line as usize) {
                st.max_line = st.cur_line as usize;
            }
            st.cur_col = 0;
            return;
        }
        SPACE => {
            st.cur_col += 1;
            return;
        }
        SI => {
            st.cur_set = 0;
            return;
        }
        SO => {
            st.cur_set = 1;
            return;
        }
        TAB => {
            st.cur_col = col_tab_advance(st.cur_col);
            return;
        }
        VT => {
            st.cur_line -= 2;
            return;
        }
        _ => {}
    }

    let ch = char::from_u32(st.ch).unwrap_or('?');
    let is_graph = !ch.is_control() && !ch.is_whitespace();
    if !is_graph {
        if ch.is_whitespace() && !ch.is_control() {
            st.cur_col += 1;
            return;
        }
        if !ctl.pass_unknown_seqs {
            return;
        }
    }

    if (st.cur_line as usize) != st.this_line - st.adjust {
        update_cur_line(program_name, ctl, st, out, sys);
    }

    let line = &mut ctl.lines[ctl.cur_idx];
    let width = 1usize;
    line.chars.push(ColChar {
        column: st.cur_col,
        ch,
        width,
        set: st.cur_set,
    });
    st.last_stored_width = Some(width);
    if st.cur_col < line.max_col {
        line.needs_sort = true;
    } else {
        line.max_col = st.cur_col;
    }
    st.cur_col += width;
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

    let mut ctl = ColCtl {
        lines: alloc::vec![ColLine::default()],
        cur_idx: 0,
        max_bufd_lines: BUFFER_MARGIN * 2,
        nblank_lines: 0,
        last_set: 0,
        compress_spaces: true,
        fine: false,
        no_backspaces: false,
        pass_unknown_seqs: false,
    };
    let mut seen_hx: Option<u8> = None;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                    0
                } else {
                    1
                };
            }
            OptEvent::Version => {
                let text = format_ul_version(program_name);
                return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                    0
                } else {
                    1
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == OPT_HELP_H => {
                    let text = help_text(program_name);
                    return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                        0
                    } else {
                        1
                    };
                }
                x if x == b'V' as i32 => {
                    let text = format_ul_version(program_name);
                    return if write_stdout_checked(sys, program_name, &text, 1).is_ok() {
                        0
                    } else {
                        1
                    };
                }
                x if x == b'b' as i32 => ctl.no_backspaces = true,
                x if x == b'f' as i32 => ctl.fine = true,
                x if x == b'p' as i32 => ctl.pass_unknown_seqs = true,
                x if x == b'h' as i32 => {
                    if seen_hx == Some(b'x') {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"tabs", b"spaces"),
                        );
                        return 1;
                    }
                    seen_hx = Some(b'h');
                    ctl.compress_spaces = true;
                }
                x if x == b'x' as i32 => {
                    if seen_hx == Some(b'h') {
                        emit_stderr(
                            sys,
                            &format_ul_exclusive_err(program_name, b"tabs", b"spaces"),
                        );
                        return 1;
                    }
                    seen_hx = Some(b'x');
                    ctl.compress_spaces = false;
                }
                x if x == b'l' as i32 => {
                    match parse_ul_u32_or_err(
                        program_name,
                        arg.unwrap_or_default(),
                        b"bad -l argument",
                    ) {
                        Ok(n) => ctl.max_bufd_lines = (n as usize).saturating_mul(2),
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return 1;
                        }
                    }
                }
                _ => return 1,
            },
        }
    }

    if !parsed.operands.is_empty() {
        emit_stderr(sys, &format_ul_warnx(program_name, b"bad usage"));
        emit_stderr(sys, &format_ul_try_help(program_name));
        return 1;
    }

    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match sys.read_stdin(&mut buf) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(_) => break,
        }
    }

    let mut codepoints: Vec<u32> = Vec::with_capacity(raw.len());
    let mut p = 0usize;
    while p < raw.len() {
        match core::str::from_utf8(&raw[p..]) {
            Ok(s) => {
                for ch in s.chars() {
                    codepoints.push(ch as u32);
                }
                break;
            }
            Err(err) => {
                let valid = err.valid_up_to();
                if valid > 0 {
                    if let Ok(s) = core::str::from_utf8(&raw[p..p + valid]) {
                        for ch in s.chars() {
                            codepoints.push(ch as u32);
                        }
                    }
                    p += valid;
                } else {
                    let b = raw[p];
                    for &eb in format!("\\x{b:02x}").as_bytes() {
                        codepoints.push(u32::from(eb));
                    }
                    p += 1;
                }
            }
        }
    }

    let mut st = ColState {
        last_stored_width: None,
        ch: 0,
        adjust: 0,
        cur_col: 0,
        cur_line: 0,
        extra_lines: 0,
        max_line: 0,
        nflushd_lines: 0,
        this_line: 0,
        cur_set: 0,
        warned: false,
    };

    let mut out = Vec::new();
    let mut iter = codepoints.into_iter().peekable();
    while let Some(c) = iter.next() {
        st.ch = c;
        process_char(program_name, &mut ctl, &mut st, &mut iter, &mut out, sys);
    }

    st.this_line += ctl.lines.len().saturating_sub(1 + ctl.cur_idx);
    ctl.cur_idx = ctl.lines.len().saturating_sub(1);
    if st.max_line == 0 && st.cur_col == 0 {
        return 0;
    }

    let nflush = st
        .this_line
        .saturating_sub(st.nflushd_lines)
        .saturating_add(st.extra_lines)
        .saturating_add(1);
    flush_lines(&mut ctl, nflush, &mut out);

    if ctl.last_set != 0 {
        out.push(SI as u8);
    }

    ctl.nblank_lines = st.max_line.saturating_sub(st.this_line);
    if (st.max_line & 1) != 0 {
        ctl.nblank_lines += 1;
    } else if ctl.nblank_lines == 0 {
        ctl.nblank_lines = 2;
    }
    flush_blanks(&mut ctl, &mut out);

    if write_stdout_checked(sys, program_name, &out, 1).is_err() {
        return 1;
    }
    0
}
