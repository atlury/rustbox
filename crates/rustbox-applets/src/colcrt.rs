// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{colcrt_rub, format_ul_version, format_ul_warn};
use rustbox_sys::Sys;

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, read_all_stdin, write_stdout_checked,
};

const OUTPUT_COLS: usize = 132;
const NO_UL_OPTION: i32 = 256;

const SPECS: [OptSpec<'static>; 4] = [
    OptSpec {
        long: "no-underlining",
        short: None,
        arg_kind: OptArgKind::None,
        val: NO_UL_OPTION,
    },
    OptSpec {
        long: "half-lines",
        short: Some(b'2'),
        arg_kind: OptArgKind::None,
        val: b'2' as i32,
    },
    OptSpec {
        long: "version",
        short: Some(b'V'),
        arg_kind: OptArgKind::None,
        val: b'V' as i32,
    },
    OptSpec {
        long: "help",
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
        b" [options] [<file>...]\n\nFilter nroff output for CRT previewing.\n\nOptions:\n -,  --no-underlining    suppress all underlining\n -2, --half-lines        print all half-lines\n\n -h, --help              display this help\n -V, --version           display version\n\nFor more details see colcrt(1).\n",
    );
    out
}

struct ColcrtState {
    line: [u8; OUTPUT_COLS + 1],
    line_under: [u8; OUTPUT_COLS + 1],
    print_nl: bool,
    need_line_under: bool,
    no_underlining: bool,
    half_lines: bool,
}

impl ColcrtState {
    fn new(no_underlining: bool, half_lines: bool) -> Self {
        Self {
            line: [0; OUTPUT_COLS + 1],
            line_under: [b' '; OUTPUT_COLS + 1],
            print_nl: true,
            need_line_under: false,
            no_underlining,
            half_lines,
        }
    }

    fn trim_and_push_cstr(buf: &[u8], out: &mut Vec<u8>) {
        let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let mut end = len;
        while end > 0 && matches!(buf[end - 1], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
            end -= 1;
        }
        out.extend_from_slice(&buf[..end]);
    }

    fn output_lines(&mut self, col: usize, out: &mut Vec<u8>) {
        Self::trim_and_push_cstr(&self.line, out);
        if self.print_nl {
            out.push(b'\n');
        }
        if !self.half_lines && !self.no_underlining {
            self.print_nl = false;
        }
        self.line[..OUTPUT_COLS].fill(0);

        if self.need_line_under {
            self.need_line_under = false;
            self.line_under[col] = 0;
            Self::trim_and_push_cstr(&self.line_under, out);
            out.push(b'\n');
            self.line_under[..OUTPUT_COLS].fill(b' ');
        } else if self.half_lines && col > 0 {
            out.push(b'\n');
        }
    }

    fn rubchars(&mut self, mut col: usize, mut n: usize) -> usize {
        while n > 0 && col > 0 {
            self.line[col] = 0;
            self.line_under[col] = b' ';
            n -= 1;
            col = colcrt_rub(col, 1);
        }
        col
    }

    fn next_char_byte(data: &[u8], pos: &mut usize) -> Result<Option<u8>, ()> {
        if *pos >= data.len() {
            return Ok(None);
        }
        let c = data[*pos];
        *pos += 1;
        if c < 0x80 {
            return Ok(Some(c));
        }
        let start = *pos - 1;
        let seq_len = if (c & 0xe0) == 0xc0 && c >= 0xc2 {
            2usize
        } else if (c & 0xf0) == 0xe0 {
            3
        } else if (c & 0xf8) == 0xf0 && c <= 0xf4 {
            4
        } else {
            return Err(());
        };
        if start + seq_len > data.len() {
            return Err(());
        }
        if core::str::from_utf8(&data[start..start + seq_len]).is_err() {
            return Err(());
        }
        *pos += seq_len - 1;
        Ok(Some(0x80))
    }

    fn process_bytes(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), ()> {
        self.line[..OUTPUT_COLS].fill(0);
        self.line_under[..OUTPUT_COLS].fill(b' ');
        self.print_nl = true;
        if self.half_lines {
            out.push(b'\n');
        }

        let mut pos = 0usize;
        let mut col: isize = 0;
        loop {
            if (col as usize) > OUTPUT_COLS - 1 {
                self.output_lines(col as usize, out);
                let mut saw_nl = false;
                while let Some(ch) = Self::next_char_byte(data, &mut pos)? {
                    if ch == b'\n' {
                        saw_nl = true;
                        break;
                    }
                }
                if pos >= data.len() && !saw_nl {
                    return Ok(());
                }
                col = 0;
                continue;
            }

            let Some(c) = Self::next_char_byte(data, &mut pos)? else {
                self.print_nl = false;
                self.output_lines(col as usize, out);
                return Ok(());
            };
            if c >= 0x80 {
                continue;
            }

            match c {
                0o33 => {
                    if pos >= data.len() {
                        col += 1;
                        continue;
                    }
                    let next = data[pos];
                    pos += 1;
                    if next == b'8' {
                        col = self.rubchars(col as usize, 1) as isize;
                        col += 1;
                        continue;
                    }
                    if next == b'7' {
                        col = self.rubchars(col as usize, 2) as isize;
                        col += 1;
                        continue;
                    }
                    col += 1;
                    continue;
                }
                b'\n' => {
                    self.output_lines(col as usize, out);
                    col = 0;
                    continue;
                }
                b'\t' => {
                    let mut c_u = col as usize;
                    while c_u % 8 != 0 && c_u < OUTPUT_COLS {
                        self.line[c_u] = b' ';
                        c_u += 1;
                    }
                    col = c_u as isize;
                    continue;
                }
                b'_' => {
                    let c_u = col as usize;
                    self.line[c_u] = b' ';
                    if !self.no_underlining {
                        self.need_line_under = true;
                        self.line_under[c_u] = b'-';
                    }
                    col += 1;
                    continue;
                }
                b if (0x20..=0x7e).contains(&b) => {
                    self.print_nl = true;
                    self.line[col as usize] = b;
                    col += 1;
                }
                _ => {
                    continue;
                }
            }
        }
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut no_underlining = false;
    let mut filtered_args: Vec<&[u8]> = Vec::with_capacity(args.len());
    for &arg in args {
        if arg == b"-" {
            no_underlining = true;
        } else {
            filtered_args.push(arg);
        }
    }

    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        &filtered_args,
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

    let mut half_lines = false;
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
            OptEvent::Option { val, .. } => match val {
                x if x == b'h' as i32 => {
                    let text = help_text(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(code) => code,
                    };
                }
                x if x == b'V' as i32 => {
                    let text = format_ul_version(program_name);
                    return match write_stdout_checked(sys, program_name, &text, 1) {
                        Ok(()) => 0,
                        Err(code) => code,
                    };
                }
                NO_UL_OPTION => no_underlining = true,
                x if x == b'2' as i32 => half_lines = true,
                _ => {}
            },
        }
    }

    let mut state = ColcrtState::new(no_underlining, half_lines);
    let mut out = Vec::new();
    if parsed.operands.is_empty() {
        let data = match read_all_stdin(sys) {
            Ok(d) => d,
            Err(errno) => {
                emit_stderr(sys, &format_ul_warn(program_name, b"stdin", errno));
                return 1;
            }
        };
        if state.process_bytes(&data, &mut out).is_err() {
            let _ = write_stdout_checked(sys, program_name, &out, 1);
            emit_stderr(sys, &format_ul_warn(program_name, b"fgetwc() failed", 84));
            return 1;
        }
    } else {
        for &path in &parsed.operands {
            let data = match sys.read_file(path) {
                Ok(d) => d,
                Err(errno) => {
                    let mut msg = b"cannot open ".to_vec();
                    msg.extend_from_slice(path);
                    emit_stderr(sys, &format_ul_warn(program_name, &msg, errno));
                    return 1;
                }
            };
            if state.process_bytes(&data, &mut out).is_err() {
                let _ = write_stdout_checked(sys, program_name, &out, 1);
                emit_stderr(sys, &format_ul_warn(program_name, b"fgetwc() failed", 84));
                return 1;
            }
        }
    }

    match write_stdout_checked(sys, program_name, &out, 1) {
        Ok(()) => 0,
        Err(code) => code,
    }
}
