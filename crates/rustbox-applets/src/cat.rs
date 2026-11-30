// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::{
    Author, HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    format_error, format_version_authors,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::quote_shell_escape;
use rustbox_core::relpath::cat_show_byte;
use rustbox_sys::{FileStat, Sys};

use crate::common::{
    current_locale, emit_stderr, is_posixly_correct, write_stdout_checked,
};

const SPECS: [OptSpec<'static>; 10] = [
    OptSpec { long: "show-all", short: Some(b'A'), arg_kind: OptArgKind::None, val: b'A' as i32 },
    OptSpec { long: "number-nonblank", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
    OptSpec { long: "show-ends", short: Some(b'E'), arg_kind: OptArgKind::None, val: b'E' as i32 },
    OptSpec { long: "number", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "squeeze-blank", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
    OptSpec { long: "show-tabs", short: Some(b'T'), arg_kind: OptArgKind::None, val: b'T' as i32 },
    OptSpec { long: "", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
    OptSpec { long: "show-nonprinting", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
];

const AUTHORS: [Author; 2] = [
    Author {
        ascii: "Torbjorn Granlund",
        utf8: "Torbj\u{00f6}rn Granlund",
    },
    Author {
        ascii: "Richard M. Stallman",
        utf8: "Richard M. Stallman",
    },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [FILE]...\n",
            "Concatenate FILE(s) to standard output.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n",
            "  -A, --show-all           equivalent to -vET\n",
            "  -b, --number-nonblank    number nonempty output lines, overrides -n\n",
            "  -e                       equivalent to -vE\n",
            "  -E, --show-ends          display $ or ^M$ at end of each line\n",
            "  -n, --number             number all output lines\n",
            "  -s, --squeeze-blank      suppress repeated empty output lines\n",
            "  -t                       equivalent to -vT\n",
            "  -T, --show-tabs          display TAB characters as ^I\n",
            "  -u                       (ignored)\n",
            "  -v, --show-nonprinting   use ^ and M- notation, except for LFD and TAB\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(b"\nExamples:\n  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" f - g  Output f's contents, then standard input, then g's contents.\n  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b"        Copy standard input to standard output.\n");
    append_ancillary_info(&mut out, "cat");
    out
}

struct LineCounter {
    buf: [u8; 20],
    print_start: usize,
    digit_start: usize,
    digit_end: usize,
}

impl LineCounter {
    fn new() -> Self {
        let mut buf = [b' '; 20];
        buf[17] = b'0';
        buf[18] = b'\t';
        buf[19] = 0;
        Self {
            buf,
            print_start: 12,
            digit_start: 17,
            digit_end: 17,
        }
    }

    fn next_and_push(&mut self, out: &mut Vec<u8>) {
        let mut idx = self.digit_end;
        loop {
            if self.buf[idx] < b'9' {
                self.buf[idx] += 1;
                out.extend_from_slice(&self.buf[self.print_start..19]);
                return;
            }
            self.buf[idx] = b'0';
            if idx <= self.digit_start {
                break;
            }
            idx -= 1;
        }
        if self.digit_start > 0 {
            self.digit_start -= 1;
            self.buf[self.digit_start] = b'1';
        } else {
            self.buf[0] = b'>';
        }
        if self.digit_start < self.print_start {
            self.print_start -= 1;
        }
        out.extend_from_slice(&self.buf[self.print_start..19]);
    }
}

struct CatState {
    number: bool,
    number_nonblank: bool,
    squeeze_blank: bool,
    show_ends: bool,
    show_nonprinting: bool,
    show_tabs: bool,
    newlines: i32,
    pending_cr: bool,
    counter: LineCounter,
}

impl CatState {
    fn is_plain(&self) -> bool {
        !(self.number
            || self.show_ends
            || self.show_nonprinting
            || self.show_tabs
            || self.squeeze_blank)
    }

    fn process_chunk(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        out.clear();
        for (idx, &ch) in chunk.iter().enumerate() {
            if ch == b'\n' {
                if self.newlines >= 0 {
                    self.newlines += 1;
                    if self.newlines > 0 {
                        if self.newlines >= 2 {
                            self.newlines = 2;
                            if self.squeeze_blank {
                                continue;
                            }
                        }
                        if self.number && !self.number_nonblank {
                            self.counter.next_and_push(out);
                        }
                    }
                } else {
                    self.newlines = 0;
                }

                if self.show_ends {
                    if self.pending_cr {
                        out.extend_from_slice(b"^M");
                        self.pending_cr = false;
                    }
                    out.push(b'$');
                }
                out.push(b'\n');
                continue;
            }

            if self.pending_cr {
                out.push(b'\r');
                self.pending_cr = false;
            }

            if self.newlines >= 0 {
                if self.number {
                    self.counter.next_and_push(out);
                }
                self.newlines = -1;
            }

            if self.show_nonprinting {
                cat_show_byte(self.show_tabs, ch, out);
            } else if ch == b'\t' && self.show_tabs {
                out.extend_from_slice(b"^I");
            } else if ch == b'\r' && self.show_ends {
                if idx + 1 >= chunk.len() {
                    self.pending_cr = true;
                } else if chunk[idx + 1] == b'\n' {
                    out.extend_from_slice(b"^M");
                } else {
                    out.push(b'\r');
                }
            } else {
                out.push(ch);
            }
        }
    }
}

fn check_self_copy(
    program_name: &[u8],
    infile: &[u8],
    fd: i32,
    istat: &FileStat,
    ostat: &FileStat,
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> bool {
    let itype = istat.mode & 0o170000;
    let is_fifo_or_sock = itype == 0o010000 || itype == 0o140000;
    if is_fifo_or_sock || ostat.ino == 0 || istat.dev != ostat.dev || istat.ino != ostat.ino {
        return false;
    }
    let Ok(in_pos) = sys.lseek_cur(fd) else {
        return false;
    };
    if in_pos < 0 {
        return false;
    }
    let out_pos = if sys.stdout_is_append() {
        sys.lseek_end(1)
    } else {
        sys.lseek_cur(1)
    };
    if let Ok(op) = out_pos {
        if in_pos < op {
            let mut msg = quote_shell_escape(infile, locale);
            msg.extend_from_slice(b": input file is output file");
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return true;
        }
    }
    false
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

    let mut state = CatState {
        number: false,
        number_nonblank: false,
        squeeze_blank: false,
        show_ends: false,
        show_nonprinting: false,
        show_tabs: false,
        newlines: 0,
        pending_cr: false,
        counter: LineCounter::new(),
    };

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version_authors("cat", &AUTHORS, locale);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, .. } => match *val as u8 {
                b'b' => {
                    state.number = true;
                    state.number_nonblank = true;
                }
                b'e' => {
                    state.show_ends = true;
                    state.show_nonprinting = true;
                }
                b'n' => state.number = true,
                b's' => state.squeeze_blank = true,
                b't' => {
                    state.show_tabs = true;
                    state.show_nonprinting = true;
                }
                b'u' => {}
                b'v' => state.show_nonprinting = true,
                b'A' => {
                    state.show_nonprinting = true;
                    state.show_ends = true;
                    state.show_tabs = true;
                }
                b'E' => state.show_ends = true,
                b'T' => state.show_tabs = true,
                _ => {}
            },
        }
    }

    let ostat = sys.fstat_fd(1).ok();
    let files: Vec<&[u8]> = if parsed.operands.is_empty() {
        vec![b"-".as_slice()]
    } else {
        parsed.operands
    };

    let mut ok = true;
    let mut inbuf = [0u8; 65536];
    let mut outbuf = Vec::new();
    let plain = state.is_plain();

    for &infile in &files {
        let reading_stdin = infile == b"-";
        let fd_opt = if reading_stdin {
            Some(0)
        } else {
            match sys.open_file_read(infile) {
                Ok(fd) => Some(fd),
                Err(95) => {
                    // MockSys fallback when fd I/O is not backed by real FDs.
                    match sys.read_file(infile) {
                        Ok(data) => {
                            if plain {
                                if let Err(code) = write_stdout_checked(sys, program_name, &data, 1) {
                                    return code;
                                }
                            } else {
                                state.process_chunk(&data, &mut outbuf);
                                if !outbuf.is_empty() {
                                    if let Err(code) = write_stdout_checked(sys, program_name, &outbuf, 1) {
                                        return code;
                                    }
                                }
                            }
                        }
                        Err(errno) => {
                            let q = quote_shell_escape(infile, locale);
                            emit_stderr(sys, &format_error(program_name, Some(errno), &q));
                            ok = false;
                        }
                    }
                    continue;
                }
                Err(errno) => {
                    let q = quote_shell_escape(infile, locale);
                    emit_stderr(sys, &format_error(program_name, Some(errno), &q));
                    ok = false;
                    continue;
                }
            }
        };

        let fd = fd_opt.unwrap();
        if let Some(ref o) = ostat {
            if let Ok(istat) = sys.fstat_fd(fd) {
                if check_self_copy(program_name, infile, fd, &istat, o, locale, sys) {
                    ok = false;
                    if !reading_stdin {
                        let _ = sys.close_fd(fd);
                    }
                    continue;
                }
            }
        }

        loop {
            let rd = if reading_stdin {
                sys.read_stdin(&mut inbuf)
            } else {
                sys.read_fd(fd, &mut inbuf)
            };
            match rd {
                Ok(0) => break,
                Ok(n) => {
                    let chunk = &inbuf[..n];
                    let res = if plain {
                        write_stdout_checked(sys, program_name, chunk, 1)
                    } else {
                        state.process_chunk(chunk, &mut outbuf);
                        if outbuf.is_empty() {
                            Ok(())
                        } else {
                            write_stdout_checked(sys, program_name, &outbuf, 1)
                        }
                    };
                    if let Err(code) = res {
                        if !reading_stdin {
                            let _ = sys.close_fd(fd);
                        }
                        return code;
                    }
                }
                Err(errno) => {
                    let q = quote_shell_escape(infile, locale);
                    emit_stderr(sys, &format_error(program_name, Some(errno), &q));
                    ok = false;
                    break;
                }
            }
        }

        if !reading_stdin {
            if let Err(errno) = sys.close_fd(fd) {
                let q = quote_shell_escape(infile, locale);
                emit_stderr(sys, &format_error(program_name, Some(errno), &q));
                ok = false;
            }
        }
    }

    if state.pending_cr {
        if let Err(code) = write_stdout_checked(sys, program_name, b"\r", 1) {
            return code;
        }
    }

    if ok { 0 } else { 1 }
}
