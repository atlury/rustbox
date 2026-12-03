// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_extra_operand, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::{quote_locale, quote_shell_escape};
use rustbox_core::randint::{RandintState, randperm_bound, randperm_new};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const RANDOM_SOURCE_VAL: i32 = 256;
const RESERVOIR_MIN_INPUT: i64 = 8192 * 1024;

const SPECS: [OptSpec<'static>; 7] = [
    OptSpec { long: "echo", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
    OptSpec { long: "input-range", short: Some(b'i'), arg_kind: OptArgKind::Required, val: b'i' as i32 },
    OptSpec { long: "head-count", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
    OptSpec { long: "output", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "random-source", short: None, arg_kind: OptArgKind::Required, val: RANDOM_SOURCE_VAL },
    OptSpec { long: "repeat", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "zero-terminated", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [OPTION]... [FILE]\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" -e [OPTION]... [ARG]...\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " -i LO-HI [OPTION]...\n",
            "Write a random permutation of the input lines to standard output.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -e, --echo                treat each ARG as an input line\n",
            "  -i, --input-range=LO-HI   treat each number LO through HI as an input line\n",
            "  -n, --head-count=COUNT    output at most COUNT lines\n",
            "  -o, --output=FILE         write result to FILE instead of standard output\n",
            "      --random-source=FILE  get random bytes from FILE\n",
            "  -r, --repeat              output lines can be repeated\n",
            "  -z, --zero-terminated     line delimiter is NUL, not newline\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "shuf");
    out
}

fn parse_u64_digits(s: &[u8]) -> Result<u64, i32> {
    if s.is_empty() {
        return Err(0);
    }
    let mut val: u64 = 0;
    for &b in s {
        if !b.is_ascii_digit() {
            return Err(0);
        }
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(b - b'0')))
            .ok_or(75)?;
    }
    Ok(val)
}

enum InputStream {
    Fd {
        fd: i32,
        is_stdin: bool,
        buf: [u8; 8192],
        pos: usize,
        len: usize,
    },
    Mem {
        data: Vec<u8>,
        pos: usize,
    },
}

impl InputStream {
    fn open(path: &[u8], sys: &mut dyn Sys) -> Result<Self, i32> {
        if path == b"-" {
            return Ok(Self::Fd {
                fd: 0,
                is_stdin: true,
                buf: [0u8; 8192],
                pos: 0,
                len: 0,
            });
        }
        match sys.open_file_read(path) {
            Ok(fd) => Ok(Self::Fd {
                fd,
                is_stdin: false,
                buf: [0u8; 8192],
                pos: 0,
                len: 0,
            }),
            Err(95) => Ok(Self::Mem {
                data: sys.read_file(path)?,
                pos: 0,
            }),
            Err(e) => Err(e),
        }
    }

    fn input_size(&self, sys: &dyn Sys) -> i64 {
        match self {
            Self::Mem { data, pos } => (data.len() - pos) as i64,
            Self::Fd { fd, .. } => {
                let Ok(st) = sys.fstat_fd(*fd) else {
                    return i64::MAX;
                };
                if (st.mode & 0o170000) != 0o100000 {
                    return i64::MAX;
                }
                let Ok(off) = sys.lseek_cur(*fd) else {
                    return i64::MAX;
                };
                if off < 0 {
                    return i64::MAX;
                }
                st.size.saturating_sub(off)
            }
        }
    }

    fn read_all(&mut self, sys: &mut dyn Sys) -> Result<Vec<u8>, i32> {
        match self {
            Self::Mem { data, pos } => {
                let rem = data[*pos..].to_vec();
                *pos = data.len();
                Ok(rem)
            }
            Self::Fd {
                fd,
                is_stdin,
                buf,
                pos,
                len,
            } => {
                let mut out = Vec::new();
                if *pos < *len {
                    out.extend_from_slice(&buf[*pos..*len]);
                    *pos = *len;
                }
                loop {
                    let rd = if *is_stdin {
                        sys.read_stdin(buf)
                    } else {
                        sys.read_fd(*fd, buf)
                    };
                    match rd {
                        Ok(0) => return Ok(out),
                        Ok(n) => out.extend_from_slice(&buf[..n]),
                        Err(e) => return Err(e),
                    }
                }
            }
        }
    }

    /// Equivalent to gnulib `readlinebuffer_delim`: returns `Ok(None)` at clean EOF,
    /// or `Ok(Some(line_including_delim))` (appending `delim` at EOF if omitted).
    fn read_line_delim(&mut self, delim: u8, sys: &mut dyn Sys) -> Result<Option<Vec<u8>>, i32> {
        let mut line = Vec::new();
        loop {
            match self {
                Self::Mem { data, pos } => {
                    if *pos >= data.len() {
                        if line.is_empty() {
                            return Ok(None);
                        }
                        line.push(delim);
                        return Ok(Some(line));
                    }
                    if let Some(rel) = data[*pos..].iter().position(|&b| b == delim) {
                        let end = *pos + rel + 1;
                        line.extend_from_slice(&data[*pos..end]);
                        *pos = end;
                        return Ok(Some(line));
                    }
                    line.extend_from_slice(&data[*pos..]);
                    *pos = data.len();
                }
                Self::Fd {
                    fd,
                    is_stdin,
                    buf,
                    pos,
                    len,
                } => {
                    if *pos < *len {
                        let avail = &buf[*pos..*len];
                        if let Some(rel) = avail.iter().position(|&b| b == delim) {
                            line.extend_from_slice(&avail[..=rel]);
                            *pos += rel + 1;
                            return Ok(Some(line));
                        }
                        line.extend_from_slice(avail);
                        *pos = *len;
                    }
                    let n = if *is_stdin {
                        sys.read_stdin(buf)?
                    } else {
                        sys.read_fd(*fd, buf)?
                    };
                    if n == 0 {
                        if line.is_empty() {
                            return Ok(None);
                        }
                        line.push(delim);
                        return Ok(Some(line));
                    }
                    *pos = 0;
                    *len = n;
                }
            }
        }
    }

    fn close(self, sys: &mut dyn Sys) {
        if let Self::Fd { fd, is_stdin, .. } = self {
            if !is_stdin && fd >= 0 {
                let _ = sys.close_fd(fd);
            }
        }
    }
}

struct FileByteSource {
    stream: InputStream,
    buf: [u8; 4096],
    pos: usize,
    len: usize,
}

impl FileByteSource {
    fn open(path: &[u8], sys: &mut dyn Sys) -> Result<Self, i32> {
        let stream = if path == b"-" {
            InputStream::Fd {
                fd: 0,
                is_stdin: true,
                buf: [0u8; 8192],
                pos: 0,
                len: 0,
            }
        } else {
            match sys.open_file_read(path) {
                Ok(fd) => InputStream::Fd {
                    fd,
                    is_stdin: false,
                    buf: [0u8; 8192],
                    pos: 0,
                    len: 0,
                },
                Err(95) => InputStream::Mem {
                    data: sys.read_file(path)?,
                    pos: 0,
                },
                Err(e) => return Err(e),
            }
        };
        Ok(Self {
            stream,
            buf: [0u8; 4096],
            pos: 0,
            len: 0,
        })
    }

    fn read_exact(&mut self, dst: &mut [u8], sys: &mut dyn Sys) -> Result<(), i32> {
        match &mut self.stream {
            InputStream::Mem { data, pos } => {
                if *pos + dst.len() > data.len() {
                    return Err(0);
                }
                dst.copy_from_slice(&data[*pos..*pos + dst.len()]);
                *pos += dst.len();
                Ok(())
            }
            InputStream::Fd { fd, is_stdin, .. } => {
                let mut off = 0usize;
                while off < dst.len() {
                    if self.pos < self.len {
                        let avail = (self.len - self.pos).min(dst.len() - off);
                        dst[off..off + avail]
                            .copy_from_slice(&self.buf[self.pos..self.pos + avail]);
                        self.pos += avail;
                        off += avail;
                        continue;
                    }
                    let n = if *is_stdin {
                        sys.read_stdin(&mut self.buf)?
                    } else {
                        sys.read_fd(*fd, &mut self.buf)?
                    };
                    if n == 0 {
                        return Err(0);
                    }
                    self.pos = 0;
                    self.len = n;
                }
                Ok(())
            }
        }
    }

    fn close(self, sys: &mut dyn Sys) {
        self.stream.close(sys);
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

    let mut echo = false;
    let mut input_range = false;
    let mut lo_input: usize = usize::MAX;
    let mut range_n_lines: usize = 0;
    let mut head_lines: usize = usize::MAX;
    let mut outfile: Option<&[u8]> = None;
    let mut random_source: Option<&[u8]> = None;
    let mut repeat = false;
    let mut eolbyte: u8 = b'\n';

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
                let text = format_version("shuf", &["Paul Eggert"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match *val {
                x if x == b'e' as i32 => echo = true,
                x if x == b'i' as i32 => {
                    if input_range {
                        emit_stderr(
                            sys,
                            &format_error(program_name, None, b"multiple -i options specified"),
                        );
                        return 1;
                    }
                    input_range = true;
                    let a = arg.unwrap_or(b"");
                    let res: Result<(usize, usize), i32> = (|| {
                        let dash = a.iter().position(|&b| b == b'-').ok_or(0)?;
                        let lo = usize::try_from(parse_u64_digits(&a[..dash])?).map_err(|_| 75)?;
                        let hi =
                            usize::try_from(parse_u64_digits(&a[dash + 1..])?).map_err(|_| 75)?;
                        let n = hi.wrapping_sub(lo).wrapping_add(1);
                        if (lo <= hi) == (n == 0) {
                            return Err(0);
                        }
                        Ok((lo, n))
                    })();
                    match res {
                        Ok((lo, n)) => {
                            lo_input = lo;
                            range_n_lines = n;
                        }
                        Err(e) => {
                            let mut msg = Vec::from(&b"invalid input range: "[..]);
                            msg.extend_from_slice(&quote_locale(a, locale));
                            let err_opt = if e == 75 { Some(75) } else { None };
                            emit_stderr(sys, &format_error(program_name, err_opt, &msg));
                            return 1;
                        }
                    }
                }
                x if x == b'n' as i32 => {
                    let a = arg.unwrap_or(b"");
                    match parse_u64_digits(a) {
                        Ok(v) => {
                            let capped = usize::try_from(v).unwrap_or(usize::MAX);
                            head_lines = head_lines.min(capped);
                        }
                        Err(75) => {}
                        Err(_) => {
                            let mut msg = Vec::from(&b"invalid line count: "[..]);
                            msg.extend_from_slice(&quote_locale(a, locale));
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            return 1;
                        }
                    }
                }
                x if x == b'o' as i32 => {
                    let a = arg.unwrap_or(b"");
                    if let Some(prev) = outfile {
                        if prev != a {
                            emit_stderr(
                                sys,
                                &format_error(
                                    program_name,
                                    None,
                                    b"multiple output files specified",
                                ),
                            );
                            return 1;
                        }
                    }
                    outfile = Some(a);
                }
                RANDOM_SOURCE_VAL => {
                    let a = arg.unwrap_or(b"");
                    if let Some(prev) = random_source {
                        if prev != a {
                            emit_stderr(
                                sys,
                                &format_error(
                                    program_name,
                                    None,
                                    b"multiple random sources specified",
                                ),
                            );
                            return 1;
                        }
                    }
                    random_source = Some(a);
                }
                x if x == b'r' as i32 => repeat = true,
                x if x == b'z' as i32 => eolbyte = 0,
                _ => {}
            },
        }
    }

    if echo && input_range {
        let mut msg = format_error(program_name, None, b"cannot combine -e and -i options");
        append_try_help(&mut msg, program_name);
        emit_stderr(sys, &msg);
        return 1;
    }

    let n_operands = parsed.operands.len();
    if if input_range {
        n_operands > 0
    } else {
        !echo && n_operands > 1
    } {
        let extra = parsed.operands[usize::from(!input_range)];
        emit_stderr(sys, &format_extra_operand(program_name, extra, locale));
        return 1;
    }

    let mut owned_input = Vec::new();
    let mut line_slices: Vec<(usize, usize)> = Vec::new();
    let mut input_stream: Option<InputStream> = None;
    let mut use_reservoir_sampling = false;
    let mut n_lines: usize;

    if head_lines == 0 {
        n_lines = 0;
    } else if echo {
        for &op in &parsed.operands {
            let start = owned_input.len();
            owned_input.extend_from_slice(op);
            owned_input.push(eolbyte);
            line_slices.push((start, owned_input.len()));
        }
        n_lines = parsed.operands.len();
    } else if input_range {
        n_lines = range_n_lines;
    } else {
        let infile = parsed.operands.first().copied().unwrap_or(b"-");
        let mut stream = match InputStream::open(infile, sys) {
            Ok(s) => s,
            Err(errno) => {
                let q = quote_shell_escape(infile, locale);
                emit_stderr(sys, &format_error(program_name, Some(errno), &q));
                return 1;
            }
        };
        if repeat || head_lines == usize::MAX || stream.input_size(sys) <= RESERVOIR_MIN_INPUT {
            match stream.read_all(sys) {
                Ok(mut bytes) => {
                    stream.close(sys);
                    if !bytes.is_empty() && bytes[bytes.len() - 1] != eolbyte {
                        bytes.push(eolbyte);
                    }
                    owned_input = bytes;
                    let mut pos = 0usize;
                    while pos < owned_input.len() {
                        let rel = owned_input[pos..]
                            .iter()
                            .position(|&b| b == eolbyte)
                            .unwrap();
                        let next = pos + rel + 1;
                        line_slices.push((pos, next));
                        pos = next;
                    }
                    n_lines = line_slices.len();
                }
                Err(errno) => {
                    stream.close(sys);
                    emit_stderr(sys, &format_error(program_name, Some(errno), b"read error"));
                    return 1;
                }
            }
        } else {
            use_reservoir_sampling = true;
            n_lines = usize::MAX;
            input_stream = Some(stream);
        }
    }

    let mut ahead_lines = if repeat || head_lines < n_lines {
        head_lines
    } else {
        n_lines
    };
    let bound = if use_reservoir_sampling || repeat {
        usize::MAX
    } else {
        randperm_bound(ahead_lines, n_lines)
    };

    let mut src_file = if bound > 0 {
        if let Some(rs_path) = random_source {
            match FileByteSource::open(rs_path, sys) {
                Ok(s) => Some(s),
                Err(errno) => {
                    if let Some(st) = input_stream {
                        st.close(sys);
                    }
                    let q = quote_shell_escape(rs_path, locale);
                    emit_stderr(sys, &format_error(program_name, Some(errno), &q));
                    return 1;
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    let mut rng_state = RandintState::default();
    let mut read_rng = |buf: &mut [u8], s: &mut dyn Sys| -> Result<(), i32> {
        match src_file {
            Some(ref mut fsrc) => fsrc.read_exact(buf, s),
            None => s.getrandom(buf),
        }
    };

    let emit_rng_err = |err: i32, rs_opt: Option<&[u8]>, loc: LocaleKind, s: &mut dyn Sys| {
        let name = rs_opt.unwrap_or(b"getrandom");
        let q = quote_shell_escape(name, loc);
        if err == 0 {
            let mut msg = q;
            msg.extend_from_slice(b": end of file");
            emit_stderr(s, &format_error(program_name, None, &msg));
        } else {
            emit_stderr(s, &format_error(program_name, Some(err), &q));
        }
    };

    let mut reservoir: Vec<Vec<u8>> = Vec::new();
    if let Some(mut stream) = input_stream {
        let k = ahead_lines;
        let mut read_ok = true;
        let mut count: u64 = 0;
        while (count as usize) < k {
            match stream.read_line_delim(eolbyte, sys) {
                Ok(Some(line)) => {
                    reservoir.push(line);
                    count += 1;
                }
                Ok(None) => {
                    read_ok = false;
                    break;
                }
                Err(errno) => {
                    stream.close(sys);
                    if let Some(sf) = src_file {
                        sf.close(sys);
                    }
                    emit_stderr(sys, &format_error(program_name, Some(errno), b"read error"));
                    return 1;
                }
            }
        }
        if read_ok {
            loop {
                let j = match rng_state.choose(count + 1, |b| read_rng(b, sys)) {
                    Ok(v) => v as usize,
                    Err(e) => {
                        stream.close(sys);
                        if let Some(sf) = src_file {
                            sf.close(sys);
                        }
                        emit_rng_err(e, random_source, locale, sys);
                        return 1;
                    }
                };
                match stream.read_line_delim(eolbyte, sys) {
                    Ok(Some(line)) => {
                        if j < k {
                            reservoir[j] = line;
                        }
                        match count.checked_add(1) {
                            Some(next) => count = next,
                            None => {
                                stream.close(sys);
                                if let Some(sf) = src_file {
                                    sf.close(sys);
                                }
                                emit_stderr(
                                    sys,
                                    &format_error(program_name, Some(75), b"too many input lines"),
                                );
                                return 1;
                            }
                        }
                    }
                    Ok(None) => break,
                    Err(errno) => {
                        stream.close(sys);
                        if let Some(sf) = src_file {
                            sf.close(sys);
                        }
                        emit_stderr(sys, &format_error(program_name, Some(errno), b"read error"));
                        return 1;
                    }
                }
            }
        }
        stream.close(sys);
        n_lines = reservoir.len();
        ahead_lines = n_lines;
    }

    let mut out = Vec::new();
    let term_char = eolbyte as char;

    if repeat {
        if ahead_lines > 0 {
            if n_lines == 0 {
                if let Some(sf) = src_file {
                    sf.close(sys);
                }
                emit_stderr(sys, &format_error(program_name, None, b"no lines to repeat"));
                return 1;
            }
            for _ in 0..ahead_lines {
                let j = match rng_state.choose(n_lines as u64, |b| read_rng(b, sys)) {
                    Ok(v) => v as usize,
                    Err(e) => {
                        if let Some(sf) = src_file {
                            sf.close(sys);
                        }
                        emit_rng_err(e, random_source, locale, sys);
                        return 1;
                    }
                };
                if input_range {
                    let val = lo_input.wrapping_add(j);
                    out.extend_from_slice(format!("{val}{term_char}").as_bytes());
                } else {
                    let (a, b) = line_slices[j];
                    out.extend_from_slice(&owned_input[a..b]);
                }
                if outfile.is_none() && out.len() >= 4096 {
                    if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
                        return code;
                    }
                    out.clear();
                }
            }
        }
    } else {
        let perm = match randperm_new(&mut rng_state, ahead_lines, n_lines, |b| read_rng(b, sys)) {
            Ok(p) => p,
            Err(e) => {
                if let Some(sf) = src_file {
                    sf.close(sys);
                }
                emit_rng_err(e, random_source, locale, sys);
                return 1;
            }
        };
        for p in perm {
            if use_reservoir_sampling {
                out.extend_from_slice(&reservoir[p]);
            } else if input_range {
                let val = lo_input.wrapping_add(p);
                out.extend_from_slice(format!("{val}{term_char}").as_bytes());
            } else {
                let (a, b) = line_slices[p];
                out.extend_from_slice(&owned_input[a..b]);
            }
        }
    }

    if let Some(sf) = src_file {
        sf.close(sys);
    }

    if let Some(out_path) = outfile {
        let fd = match sys.open_write_target(out_path, false) {
            Ok(fd) => fd,
            Err(errno) => {
                let q = quote_shell_escape(out_path, locale);
                emit_stderr(sys, &format_error(program_name, Some(errno), &q));
                return 1;
            }
        };
        if let Err(errno) = sys.write_fd(fd, &out) {
            let _ = sys.close_fd(fd);
            let q = quote_shell_escape(out_path, locale);
            emit_stderr(sys, &format_error(program_name, Some(errno), &q));
            return 1;
        }
        let _ = sys.close_fd(fd);
        0
    } else {
        match write_stdout_checked(sys, program_name, &out, 1) {
            Ok(()) => 0,
            Err(code) => code,
        }
    }
}
