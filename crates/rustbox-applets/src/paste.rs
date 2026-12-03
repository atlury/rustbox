// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, format_error,
    format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mcel::scan_mcel;
use rustbox_core::quote::{QuotingStyle, quote_shell_escape, quote_with_style};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 3] = [
    OptSpec { long: "delimiters", short: Some(b'd'), arg_kind: OptArgKind::Required, val: b'd' as i32 },
    OptSpec { long: "serial", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "zero-terminated", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [FILE]...\n",
            "Write lines consisting of the sequentially corresponding lines from\n",
            "each FILE, separated by TABs, to standard output.\n",
            "The newline of every line except the line from the last file\n",
            "is replaced with a TAB.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -d, --delimiters=LIST\n",
            "         reuse characters from LIST instead of TABs;\n",
            "         backslash escapes are supported\n",
            "  -s, --serial\n",
            "         paste one file at a time instead of in parallel; the newline of\n",
            "         every line except the last line in each file is replaced with a TAB\n",
            "  -z, --zero-terminated\n",
            "         line delimiter is NUL, not newline\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "paste");
    out
}

fn collapse_escapes(spec: &[u8], locale: LocaleKind) -> Option<Vec<Vec<u8>>> {
    let mut delims: Vec<Vec<u8>> = Vec::new();
    let mut i = 0usize;
    while i < spec.len() {
        if spec[i] == b'\\' {
            i += 1;
            if i >= spec.len() {
                return None;
            }
            if spec[i] == b'0' {
                i += 1;
                delims.push(Vec::new());
                continue;
            }
            let escaped = match spec[i] {
                b'b' => Some(b'\x08'),
                b'f' => Some(b'\x0c'),
                b'n' => Some(b'\n'),
                b'r' => Some(b'\r'),
                b't' => Some(b'\t'),
                b'v' => Some(b'\x0b'),
                b'\\' => Some(b'\\'),
                _ => None,
            };
            if let Some(ch) = escaped {
                i += 1;
                delims.push(alloc::vec![ch]);
                continue;
            }
        }
        let g = scan_mcel(&spec[i..], locale);
        delims.push(spec[i..i + g.len].to_vec());
        i += g.len;
    }
    if delims.is_empty() {
        delims.push(Vec::new());
    }
    Some(delims)
}

enum SourceFd {
    Stdin,
    Fd(i32),
}

struct Reader {
    src: SourceFd,
    buf: [u8; 4096],
    pos: usize,
    len: usize,
    eof: bool,
    err: i32,
}

impl Reader {
    fn from_stdin() -> Self {
        Self {
            src: SourceFd::Stdin,
            buf: [0u8; 4096],
            pos: 0,
            len: 0,
            eof: false,
            err: 0,
        }
    }

    fn from_fd(fd: i32) -> Self {
        Self {
            src: SourceFd::Fd(fd),
            buf: [0u8; 4096],
            pos: 0,
            len: 0,
            eof: false,
            err: 0,
        }
    }

    fn next_byte(&mut self, sys: &mut dyn Sys) -> Option<u8> {
        if self.pos < self.len {
            let b = self.buf[self.pos];
            self.pos += 1;
            return Some(b);
        }
        if self.eof {
            return None;
        }
        let res = match self.src {
            SourceFd::Stdin => sys.read_stdin(&mut self.buf),
            SourceFd::Fd(fd) => sys.read_fd(fd, &mut self.buf),
        };
        match res {
            Ok(0) => {
                self.eof = true;
                None
            }
            Ok(n) => {
                self.len = n;
                self.pos = 1;
                Some(self.buf[0])
            }
            Err(e) => {
                self.err = e;
                self.eof = true;
                None
            }
        }
    }

    fn close(self, sys: &mut dyn Sys) -> i32 {
        let mut err = self.err;
        if let SourceFd::Fd(fd) = self.src {
            if let Err(e) = sys.close_fd(fd) {
                if err == 0 {
                    err = e;
                }
            }
        }
        err
    }
}

fn paste_parallel(
    program_name: &[u8],
    files: &[&[u8]],
    delims: &[Vec<u8>],
    line_delim: u8,
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> (bool, bool) {
    let mut readers: Vec<Option<Reader>> = Vec::with_capacity(files.len());
    let mut open_count = 0usize;
    let mut have_read_stdin = false;

    for &f in files {
        if f == b"-" {
            have_read_stdin = true;
            readers.push(Some(Reader::from_stdin()));
            open_count += 1;
        } else {
            match sys.open_file_read(f) {
                Ok(fd) => {
                    readers.push(Some(Reader::from_fd(fd)));
                    open_count += 1;
                }
                Err(errno) => {
                    for r in readers.into_iter().flatten() {
                        let _ = r.close(sys);
                    }
                    emit_stderr(
                        sys,
                        &format_error(program_name, Some(errno), &quote_shell_escape(f, locale)),
                    );
                    return (false, true);
                }
            }
        }
    }

    let mut ok = true;
    while open_count > 0 {
        let mut somedone = false;
        let mut delim_idx = 0usize;
        let mut delims_saved: Vec<u8> = Vec::new();
        let mut out_line: Vec<u8> = Vec::new();

        let nfiles = files.len();
        let mut i = 0usize;
        while i < nfiles && open_count > 0 {
            let mut sometodo = false;
            let mut last_chr: Option<u8> = None;

            if let Some(ref mut reader) = readers[i] {
                if let Some(mut chr) = reader.next_byte(sys) {
                    if !delims_saved.is_empty() {
                        out_line.extend_from_slice(&delims_saved);
                        delims_saved.clear();
                    }
                    loop {
                        sometodo = true;
                        last_chr = Some(chr);
                        if chr == line_delim {
                            break;
                        }
                        out_line.push(chr);
                        if out_line.len() >= 4096 {
                            if write_stdout_checked(sys, program_name, &out_line, 1).is_err() {
                                for r in readers.into_iter().flatten() {
                                    let _ = r.close(sys);
                                }
                                return (false, true);
                            }
                            out_line.clear();
                        }
                        match reader.next_byte(sys) {
                            Some(next_c) => chr = next_c,
                            None => break,
                        }
                    }
                }
            }

            if !sometodo {
                if let Some(reader) = readers[i].take() {
                    let err = reader.close(sys);
                    if err != 0 {
                        emit_stderr(
                            sys,
                            &format_error(
                                program_name,
                                Some(err),
                                &quote_shell_escape(files[i], locale),
                            ),
                        );
                        ok = false;
                    }
                    open_count -= 1;
                }
                if i + 1 == nfiles {
                    if somedone {
                        if !delims_saved.is_empty() {
                            out_line.extend_from_slice(&delims_saved);
                            delims_saved.clear();
                        }
                        out_line.push(line_delim);
                    }
                } else {
                    delims_saved.extend_from_slice(&delims[delim_idx]);
                    delim_idx = (delim_idx + 1) % delims.len();
                }
            } else {
                somedone = true;
                if i + 1 != nfiles {
                    if let Some(c) = last_chr {
                        if c != line_delim {
                            // Data ended before delimiter; paste still emits delim directly.
                        }
                    }
                    out_line.extend_from_slice(&delims[delim_idx]);
                    delim_idx = (delim_idx + 1) % delims.len();
                } else {
                    let c = match last_chr {
                        Some(b) => {
                            if b == line_delim {
                                line_delim
                            } else {
                                line_delim
                            }
                        }
                        None => line_delim,
                    };
                    out_line.push(c);
                }
            }
            i += 1;
        }
        if !out_line.is_empty() {
            if write_stdout_checked(sys, program_name, &out_line, 1).is_err() {
                for r in readers.into_iter().flatten() {
                    let _ = r.close(sys);
                }
                return (false, true);
            }
        }
    }
    if have_read_stdin {
        let _ = sys.close_fd(0);
    }
    (ok, false)
}

fn paste_serial(
    program_name: &[u8],
    files: &[&[u8]],
    delims: &[Vec<u8>],
    line_delim: u8,
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> (bool, bool) {
    let mut ok = true;
    let mut have_read_stdin = false;
    for &f in files {
        let mut reader = if f == b"-" {
            have_read_stdin = true;
            Reader::from_stdin()
        } else {
            match sys.open_file_read(f) {
                Ok(fd) => Reader::from_fd(fd),
                Err(errno) => {
                    emit_stderr(
                        sys,
                        &format_error(program_name, Some(errno), &quote_shell_escape(f, locale)),
                    );
                    ok = false;
                    continue;
                }
            }
        };

        let mut delim_idx = 0usize;
        let mut out: Vec<u8> = Vec::new();
        let mut last_char: Option<u8> = None;

        if let Some(mut charold) = reader.next_byte(sys) {
            while let Some(charnew) = reader.next_byte(sys) {
                if charold == line_delim {
                    out.extend_from_slice(&delims[delim_idx]);
                    delim_idx = (delim_idx + 1) % delims.len();
                } else {
                    out.push(charold);
                }
                if out.len() >= 4096 {
                    if write_stdout_checked(sys, program_name, &out, 1).is_err() {
                        let _ = reader.close(sys);
                        return (false, true);
                    }
                    out.clear();
                }
                charold = charnew;
            }
            out.push(charold);
            last_char = Some(charold);
        }
        if last_char != Some(line_delim) {
            out.push(line_delim);
        }

        let err = reader.close(sys);
        if !out.is_empty() && write_stdout_checked(sys, program_name, &out, 1).is_err() {
            return (false, true);
        }
        if err != 0 {
            emit_stderr(
                sys,
                &format_error(program_name, Some(err), &quote_shell_escape(f, locale)),
            );
            ok = false;
        }
    }
    if have_read_stdin {
        let _ = sys.close_fd(0);
    }
    (ok, false)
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

    let mut delim_arg: &[u8] = b"\t";
    let mut serial = false;
    let mut line_delim: u8 = b'\n';

    for ev in &parsed.events {
        match *ev {
            OptEvent::Option { val, arg } if val == b'd' as i32 => {
                let raw = arg.unwrap_or_default();
                delim_arg = if raw.is_empty() { b"\\0" } else { raw };
            }
            OptEvent::Option { val, .. } if val == b's' as i32 => serial = true,
            OptEvent::Option { val, .. } if val == b'z' as i32 => line_delim = 0,
            OptEvent::Help => {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Version => {
                let text = format_version("paste", &["David M. Ihnat", "David MacKenzie"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            _ => {}
        }
    }

    let Some(delims) = collapse_escapes(delim_arg, locale) else {
        let mut msg = Vec::from(&b"delimiter list ends with an unescaped backslash: "[..]);
        let quoted = if delim_arg.contains(&b':') {
            quote_with_style(delim_arg, QuotingStyle::C, locale)
        } else {
            delim_arg.to_vec()
        };
        msg.extend_from_slice(&quoted);
        emit_stderr(sys, &format_error(program_name, None, &msg));
        return 1;
    };

    let files: Vec<&[u8]> = if parsed.operands.is_empty() {
        alloc::vec![b"-".as_slice()]
    } else {
        parsed.operands
    };

    let (ok, fatal) = if serial {
        paste_serial(program_name, &files, &delims, line_delim, locale, sys)
    } else {
        paste_parallel(program_name, &files, &delims, line_delim, locale, sys)
    };
    if fatal {
        return 1;
    }
    if ok { 0 } else { 1 }
}
