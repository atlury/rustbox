// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::VecDeque;
use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info,
    format_error, format_missing_operand, format_missing_operand_after, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::{quote_locale, quote_shell_escape_always};
use rustbox_core::regex_bre::{CompiledRegex, RegexSyntax, compile_regex};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SUPPRESS_MATCHED_VAL: i32 = 256;

const SPECS: [OptSpec<'static>; 8] = [
    OptSpec { long: "digits", short: Some(b'n'), arg_kind: OptArgKind::Required, val: b'n' as i32 },
    OptSpec { long: "quiet", short: Some(b'q'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "silent", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "keep-files", short: Some(b'k'), arg_kind: OptArgKind::None, val: b'k' as i32 },
    OptSpec { long: "elide-empty-files", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
    OptSpec { long: "prefix", short: Some(b'f'), arg_kind: OptArgKind::Required, val: b'f' as i32 },
    OptSpec { long: "suffix-format", short: Some(b'b'), arg_kind: OptArgKind::Required, val: b'b' as i32 },
    OptSpec { long: "suppress-matched", short: None, arg_kind: OptArgKind::None, val: SUPPRESS_MATCHED_VAL },
];

struct Control {
    arg: Vec<u8>,
    offset: i64,
    lines_required: u64,
    repeat: u64,
    repeat_forever: bool,
    ignore: bool,
    regex: Option<CompiledRegex>,
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... FILE PATTERN...\n",
            "Output pieces of FILE separated by PATTERN(s) to files 'xx00', 'xx01', ...,\n",
            "and output byte counts of each piece to standard output.\n\n",
            "Read standard input if FILE is -\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -b, --suffix-format=FORMAT\n",
            "         use sprintf FORMAT instead of %02d\n",
            "  -f, --prefix=PREFIX\n",
            "         use PREFIX instead of 'xx'\n",
            "  -k, --keep-files\n",
            "         do not remove output files on errors\n",
            "      --suppress-matched\n",
            "         suppress the lines matching PATTERN\n",
            "  -n, --digits=DIGITS\n",
            "         use specified number of digits instead of 2\n",
            "  -s, --quiet, --silent\n",
            "         do not print counts of output file sizes\n",
            "  -z, --elide-empty-files\n",
            "         suppress empty output files\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    out.extend_from_slice(
        concat!(
            "\nEach PATTERN may be:\n",
            "  INTEGER            copy up to but not including specified line number\n",
            "  /REGEXP/[OFFSET]   copy up to but not including a matching line\n",
            "  %REGEXP%[OFFSET]   skip to, but not including a matching line\n",
            "  {INTEGER}          repeat the previous pattern specified number of times\n",
            "  {*}                repeat the previous pattern as many times as possible\n\n",
            "A line OFFSET is an integer optionally preceded by '+' or '-'\n",
        )
        .as_bytes(),
    );
    append_ancillary_info(&mut out, "csplit");
    out
}

#[derive(Clone)]
struct ParsedFormat {
    pre: Vec<u8>,
    post: Vec<u8>,
    alt: bool,
    left: bool,
    zero: bool,
    width: usize,
    prec: Option<usize>,
    conv: u8,
}

fn parse_suffix_format(
    program_name: &[u8],
    fmt: &[u8],
    sys: &mut dyn Sys,
) -> Result<ParsedFormat, i32> {
    let mut pre = Vec::new();
    let mut post = Vec::new();
    let mut found = None;
    let mut i = 0;
    while i < fmt.len() {
        if fmt[i] == b'%' {
            i += 1;
            if i < fmt.len() && fmt[i] == b'%' {
                if found.is_none() {
                    pre.push(b'%');
                } else {
                    post.push(b'%');
                }
                i += 1;
                continue;
            }
            if found.is_some() {
                emit_stderr(
                    sys,
                    &format_error(program_name, None, b"too many % conversion specifications in suffix"),
                );
                return Err(1);
            }
            let mut left = false;
            let mut zero = false;
            let mut thousands = false;
            let mut alt = false;
            while i < fmt.len() {
                match fmt[i] {
                    b'-' => left = true,
                    b'0' => zero = true,
                    b'\'' => thousands = true,
                    b'#' => alt = true,
                    _ => break,
                }
                i += 1;
            }
            let mut width = 0usize;
            while i < fmt.len() && fmt[i].is_ascii_digit() {
                width = width.saturating_mul(10).saturating_add(usize::from(fmt[i] - b'0'));
                i += 1;
            }
            let prec = if i < fmt.len() && fmt[i] == b'.' {
                i += 1;
                let mut p = 0usize;
                while i < fmt.len() && fmt[i].is_ascii_digit() {
                    p = p.saturating_mul(10).saturating_add(usize::from(fmt[i] - b'0'));
                    i += 1;
                }
                Some(p)
            } else {
                None
            };
            let Some(&conv) = fmt.get(i) else {
                emit_stderr(
                    sys,
                    &format_error(program_name, None, b"missing conversion specifier in suffix"),
                );
                return Err(1);
            };
            i += 1;
            let compat_alt = matches!(conv, b'o' | b'x' | b'X');
            let compat_thous = matches!(conv, b'd' | b'i' | b'u');
            if !compat_alt && !compat_thous {
                let msg = if conv.is_ascii_graphic() {
                    format!("invalid conversion specifier in suffix: {}", conv as char)
                } else {
                    format!("invalid conversion specifier in suffix: \\{:03o}", conv)
                };
                emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                return Err(1);
            }
            if (alt && !compat_alt) || (thousands && !compat_thous) {
                let bad_flag = if alt && !compat_alt { '#' } else { '\'' };
                let msg = format!(
                    "invalid flags in conversion specification: %{bad_flag}{}",
                    conv as char
                );
                emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                return Err(1);
            }
            found = Some((alt, left, zero, width, prec, conv));
        } else {
            if found.is_none() {
                pre.push(fmt[i]);
            } else {
                post.push(fmt[i]);
            }
            i += 1;
        }
    }
    let Some((alt, left, zero, width, prec, conv)) = found else {
        emit_stderr(
            sys,
            &format_error(program_name, None, b"missing % conversion specification in suffix"),
        );
        return Err(1);
    };
    Ok(ParsedFormat {
        pre,
        post,
        alt,
        left,
        zero,
        width,
        prec,
        conv,
    })
}

fn format_suffix_num(fmt: &ParsedFormat, num: usize) -> Vec<u8> {
    let raw_digits = match fmt.conv {
        b'o' => format!("{num:o}"),
        b'x' => format!("{num:x}"),
        b'X' => format!("{num:X}"),
        _ => format!("{num}"),
    };
    let mut core = if let Some(p) = fmt.prec {
        if raw_digits.len() < p {
            let mut s = "0".repeat(p - raw_digits.len());
            s.push_str(&raw_digits);
            s
        } else {
            raw_digits
        }
    } else {
        raw_digits
    };
    if fmt.alt && num != 0 {
        match fmt.conv {
            b'o' if !core.starts_with('0') => core.insert(0, '0'),
            b'x' => core.insert_str(0, "0x"),
            b'X' => core.insert_str(0, "0X"),
            _ => {}
        }
    }
    let mut out = fmt.pre.clone();
    if fmt.width > core.len() {
        let pad_len = fmt.width - core.len();
        if fmt.left {
            out.extend_from_slice(core.as_bytes());
            out.resize(out.len() + pad_len, b' ');
        } else {
            let pad_byte = if fmt.zero && fmt.prec.is_none() { b'0' } else { b' ' };
            out.resize(out.len() + pad_len, pad_byte);
            out.extend_from_slice(core.as_bytes());
        }
    } else {
        out.extend_from_slice(core.as_bytes());
    }
    out.extend_from_slice(&fmt.post);
    out
}

fn parse_i64_strict(bytes: &[u8]) -> Option<i64> {
    if bytes.is_empty() {
        return None;
    }
    let s = core::str::from_utf8(bytes).ok()?;
    if s.chars().any(|c| c.is_ascii_whitespace()) {
        return None;
    }
    s.parse::<i64>().ok()
}

fn parse_u64_strict(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.starts_with(b"+") || bytes.starts_with(b"-") {
        return None;
    }
    let s = core::str::from_utf8(bytes).ok()?;
    if s.chars().any(|c| c.is_ascii_whitespace()) {
        return None;
    }
    s.parse::<u64>().ok()
}

struct StreamLineReader {
    fd: i32,
    is_stdin: bool,
    buf: [u8; 32768],
    pos: usize,
    len: usize,
    eof: bool,
    next_line_no: u64,
    pushback: VecDeque<(u64, Vec<u8>)>,
}

impl StreamLineReader {
    fn new(fd: i32, is_stdin: bool) -> Self {
        Self {
            fd,
            is_stdin,
            buf: [0u8; 32768],
            pos: 0,
            len: 0,
            eof: false,
            next_line_no: 1,
            pushback: VecDeque::new(),
        }
    }

    fn read_line_numbered(&mut self, sys: &mut dyn Sys) -> Result<Option<(u64, Vec<u8>)>, i32> {
        if let Some(pair) = self.pushback.pop_front() {
            return Ok(Some(pair));
        }
        let mut line = Vec::new();
        loop {
            if self.pos < self.len {
                if let Some(rel_nl) = self.buf[self.pos..self.len].iter().position(|&b| b == b'\n')
                {
                    let end = self.pos + rel_nl + 1;
                    line.extend_from_slice(&self.buf[self.pos..end]);
                    self.pos = end;
                    let lno = self.next_line_no;
                    self.next_line_no += 1;
                    return Ok(Some((lno, line)));
                }
                line.extend_from_slice(&self.buf[self.pos..self.len]);
                self.pos = self.len;
            }
            if self.eof {
                if line.is_empty() {
                    return Ok(None);
                } else {
                    let lno = self.next_line_no;
                    self.next_line_no += 1;
                    return Ok(Some((lno, line)));
                }
            }
            let n = if self.is_stdin {
                sys.read_stdin(&mut self.buf)?
            } else {
                sys.read_fd(self.fd, &mut self.buf)?
            };
            if n == 0 {
                self.eof = true;
            } else {
                self.pos = 0;
                self.len = n;
            }
        }
    }

    fn push_front_lines(&mut self, lines: VecDeque<(u64, Vec<u8>)>) {
        for item in lines.into_iter().rev() {
            self.pushback.push_front(item);
        }
    }
}

struct OutPiece {
    fd: Option<i32>,
    name: Vec<u8>,
    bytes: u64,
    ignore: bool,
    elide_empty: bool,
}

impl OutPiece {
    fn new_opened(
        name: Vec<u8>,
        ignore: bool,
        elide_empty: bool,
        program_name: &[u8],
        locale: LocaleKind,
        sys: &mut dyn Sys,
    ) -> Result<Self, i32> {
        let fd = if !ignore && !elide_empty {
            match sys.open_write_target(&name, false) {
                Ok(fd) => Some(fd),
                Err(errno) => {
                    emit_stderr(sys, &format_error(program_name, Some(errno), &quote_locale(&name, locale)));
                    return Err(1);
                }
            }
        } else {
            None
        };
        Ok(Self {
            fd,
            name,
            bytes: 0,
            ignore,
            elide_empty,
        })
    }

    fn write_bytes(
        &mut self,
        data: &[u8],
        program_name: &[u8],
        locale: LocaleKind,
        sys: &mut dyn Sys,
    ) -> Result<(), i32> {
        if self.ignore || data.is_empty() {
            return Ok(());
        }
        if self.fd.is_none() {
            match sys.open_write_target(&self.name, false) {
                Ok(fd) => self.fd = Some(fd),
                Err(errno) => {
                    emit_stderr(
                        sys,
                        &format_error(program_name, Some(errno), &quote_locale(&self.name, locale)),
                    );
                    return Err(1);
                }
            }
        }
        if let Some(fd) = self.fd {
            if let Err(errno) = sys.write_fd(fd, data) {
                let mut msg = Vec::from(&b"write error for "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(&self.name, locale));
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                return Err(1);
            }
            self.bytes = self.bytes.saturating_add(data.len() as u64);
        }
        Ok(())
    }

    fn finish(
        mut self,
        created: &mut Vec<Vec<u8>>,
        suppress_count: bool,
        program_name: &[u8],
        locale: LocaleKind,
        sys: &mut dyn Sys,
    ) -> Result<(), i32> {
        if self.ignore || (self.elide_empty && self.bytes == 0) {
            if let Some(fd) = self.fd.take() {
                let _ = sys.close_fd(fd);
                let _ = sys.unlink(&self.name);
            }
            return Ok(());
        }
        if let Some(fd) = self.fd.take() {
            if let Err(errno) = sys.close_fd(fd) {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_locale(&self.name, locale)),
                );
                created.push(self.name);
                return Err(1);
            }
            created.push(self.name);
        }
        if !suppress_count {
            let line = format!("{}\n", self.bytes);
            write_stdout_checked(sys, program_name, line.as_bytes(), 1)?;
        }
        Ok(())
    }

    fn close_on_error(
        mut self,
        created: &mut Vec<Vec<u8>>,
        suppress_count: bool,
        program_name: &[u8],
        sys: &mut dyn Sys,
    ) {
        if let Some(fd) = self.fd.take() {
            let _ = sys.close_fd(fd);
            created.push(self.name);
            if !suppress_count {
                let line = format!("{}\n", self.bytes);
                let _ = write_stdout_checked(sys, program_name, line.as_bytes(), 1);
            }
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

    let mut prefix = b"xx".to_vec();
    let mut suffix_fmt: Option<ParsedFormat> = None;
    let mut digits = 2usize;
    let mut remove_files_on_error = true;
    let mut suppress_count = false;
    let mut elide_empty_files = false;
    let mut suppress_matched = false;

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
                let text = format_version("csplit", &["Stuart Kemp", "David MacKenzie"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => match val {
                x if x == b'f' as i32 => prefix = arg.unwrap_or_default().to_vec(),
                x if x == b'b' as i32 => match parse_suffix_format(program_name, arg.unwrap_or_default(), sys) {
                    Ok(pf) => suffix_fmt = Some(pf),
                    Err(c) => return c,
                },
                x if x == b'k' as i32 => remove_files_on_error = false,
                x if x == b'n' as i32 => {
                    let raw = arg.unwrap_or_default();
                    let Some(n) = parse_u64_strict(raw).and_then(|v| usize::try_from(v).ok()) else {
                        let mut msg = quote_locale(raw, locale);
                        msg.extend_from_slice(b": invalid number");
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        return 1;
                    };
                    digits = n;
                }
                x if x == b's' as i32 => suppress_count = true,
                x if x == b'z' as i32 => elide_empty_files = true,
                SUPPRESS_MATCHED_VAL => suppress_matched = true,
                _ => {}
            },
        }
    }

    if parsed.operands.len() < 2 {
        if parsed.operands.is_empty() {
            emit_stderr(sys, &format_missing_operand(program_name));
        } else {
            emit_stderr(
                sys,
                &format_missing_operand_after(program_name, parsed.operands[parsed.operands.len() - 1], locale),
            );
        }
        return 1;
    }

    let input_path = parsed.operands[0];
    let pat_args = &parsed.operands[1..];

    let (input_fd, input_is_stdin) = if input_path == b"-" {
        (0, true)
    } else {
        match sys.open_file_read(input_path) {
            Ok(fd) => (fd, false),
            Err(errno) => {
                let mut msg = Vec::from(&b"cannot open "[..]);
                msg.extend_from_slice(&quote_shell_escape_always(input_path, locale));
                msg.extend_from_slice(b" for reading");
                emit_stderr(sys, &format_error(program_name, Some(errno), &msg));
                return 1;
            }
        }
    };

    let mut controls: Vec<Control> = Vec::new();
    let mut last_line_val = 0u64;
    let mut pi = 0usize;
    while pi < pat_args.len() {
        let p = pat_args[pi];
        let mut ctrl = if p.starts_with(b"/") || p.starts_with(b"%") {
            let delim = p[0];
            let Some(rel_close) = p[1..].iter().rposition(|&b| b == delim) else {
                let msg = format!(
                    "{}: closing delimiter '{}' missing",
                    core::str::from_utf8(p).unwrap_or(""),
                    delim as char
                );
                emit_stderr(sys, &format_error(program_name, None, msg.as_bytes()));
                return 1;
            };
            let close_idx = 1 + rel_close;
            let re = match compile_regex(&p[1..close_idx], RegexSyntax::PosixBasic) {
                Ok(r) => r,
                Err(errmsg) => {
                    let mut msg = quote_locale(p, locale);
                    msg.extend_from_slice(b": invalid regular expression: ");
                    msg.extend_from_slice(errmsg);
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    return 1;
                }
            };
            let offset = if close_idx + 1 < p.len() {
                let Some(off) = parse_i64_strict(&p[close_idx + 1..]) else {
                    let mut msg = quote_locale(p, locale);
                    msg.extend_from_slice(b": integer expected after delimiter");
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    return 1;
                };
                off
            } else {
                0
            };
            Control {
                arg: p.to_vec(),
                offset,
                lines_required: 0,
                repeat: 0,
                repeat_forever: false,
                ignore: delim == b'%',
                regex: Some(re),
            }
        } else {
            let Some(val) = parse_u64_strict(p) else {
                let mut msg = quote_locale(p, locale);
                msg.extend_from_slice(b": invalid pattern");
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return 1;
            };
            if val == 0 {
                let mut msg = p.to_vec();
                msg.extend_from_slice(b": line number must be greater than zero");
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return 1;
            }
            if val < last_line_val {
                let mut msg = Vec::from(&b"line number "[..]);
                msg.extend_from_slice(&quote_locale(p, locale));
                msg.extend_from_slice(
                    format!(" is smaller than preceding line number, {last_line_val}").as_bytes(),
                );
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return 1;
            }
            if val == last_line_val {
                let mut msg = Vec::from(&b"warning: line number "[..]);
                msg.extend_from_slice(&quote_locale(p, locale));
                msg.extend_from_slice(b" is the same as preceding line number");
                emit_stderr(sys, &format_error(program_name, None, &msg));
            }
            last_line_val = val;
            Control {
                arg: p.to_vec(),
                offset: 0,
                lines_required: val,
                repeat: 0,
                repeat_forever: false,
                ignore: false,
                regex: None,
            }
        };

        if pi + 1 < pat_args.len() && pat_args[pi + 1].starts_with(b"{") {
            pi += 1;
            let rstr = pat_args[pi];
            if !rstr.ends_with(b"}") {
                let mut msg = quote_locale(rstr, locale);
                msg.extend_from_slice(b": '}' is required in repeat count");
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return 1;
            }
            let inner = &rstr[1..rstr.len() - 1];
            if inner == b"*" {
                ctrl.repeat_forever = true;
            } else {
                let Some(rep) = parse_u64_strict(inner) else {
                    let mut msg = quote_locale(rstr, locale);
                    msg.extend_from_slice(b": integer required between '{' and '}'");
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    return 1;
                };
                ctrl.repeat = rep;
            }
        }
        controls.push(ctrl);
        pi += 1;
    }

    let mut reader = StreamLineReader::new(input_fd, input_is_stdin);
    let mut current_line = 0u64; // last consumed/emitted 1-based line number
    let mut search_after_line = 0u64; // regex matches must strictly exceed this 1-based line number
    let mut created_files: Vec<Vec<u8>> = Vec::new();

    let make_name = |idx: usize| -> Vec<u8> {
        let mut name = prefix.clone();
        if let Some(pf) = &suffix_fmt {
            name.extend_from_slice(&format_suffix_num(pf, idx));
        } else {
            let s = format!("{idx:0width$}", width = digits);
            name.extend_from_slice(s.as_bytes());
        }
        name
    };

    let cleanup = |created: &[Vec<u8>], sys: &mut dyn Sys| {
        if remove_files_on_error {
            for name in created.iter().rev() {
                let _ = sys.unlink(name);
            }
        }
        if !input_is_stdin {
            let _ = sys.close_fd(input_fd);
        }
    };

    let mut finished_forever = false;
    for ctrl in &controls {
        let mut rep = 0u64;
        while ctrl.repeat_forever || rep <= ctrl.repeat {
            if let Some(re) = &ctrl.regex {
                let mut piece = match OutPiece::new_opened(
                    make_name(created_files.len()),
                    ctrl.ignore,
                    elide_empty_files,
                    program_name,
                    locale,
                    sys,
                ) {
                    Ok(p) => p,
                    Err(_) => {
                        cleanup(&created_files, sys);
                        return 1;
                    }
                };

                let neg_hold = if ctrl.offset < 0 {
                    (-ctrl.offset) as usize
                } else {
                    0
                };
                let mut hold: VecDeque<(u64, Vec<u8>)> = VecDeque::new();
                let mut lines_before_match: u64 = 0;
                let mut matched_pair: Option<(u64, Vec<u8>)> = None;

                loop {
                    let (lno, line) = match reader.read_line_numbered(sys) {
                        Ok(Some(pair)) => pair,
                        Ok(None) => break,
                        Err(errno) => {
                            piece.close_on_error(&mut created_files, suppress_count, program_name, sys);
                            emit_stderr(sys, &format_error(program_name, Some(errno), b"read error"));
                            cleanup(&created_files, sys);
                            return 1;
                        }
                    };
                    if lno > search_after_line {
                        let body = line.strip_suffix(b"\n").unwrap_or(&line);
                        if re.has_match(body) {
                            matched_pair = Some((lno, line));
                            break;
                        }
                    }
                    lines_before_match += 1;
                    if neg_hold == 0 {
                        if piece.write_bytes(&line, program_name, locale, sys).is_err() {
                            piece.close_on_error(&mut created_files, suppress_count, program_name, sys);
                            cleanup(&created_files, sys);
                            return 1;
                        }
                        current_line = lno;
                    } else {
                        hold.push_back((lno, line));
                        if hold.len() > neg_hold {
                            if let Some((old_lno, old)) = hold.pop_front() {
                                if piece.write_bytes(&old, program_name, locale, sys).is_err() {
                                    piece.close_on_error(
                                        &mut created_files,
                                        suppress_count,
                                        program_name,
                                        sys,
                                    );
                                    cleanup(&created_files, sys);
                                    return 1;
                                }
                                current_line = old_lno;
                            }
                        }
                    }
                }

                let Some((mline_no, mline_bytes)) = matched_pair else {
                    while let Some((old_lno, old)) = hold.pop_front() {
                        if piece.write_bytes(&old, program_name, locale, sys).is_err() {
                            piece.close_on_error(&mut created_files, suppress_count, program_name, sys);
                            cleanup(&created_files, sys);
                            return 1;
                        }
                        current_line = old_lno;
                    }
                    if ctrl.repeat_forever {
                        if piece
                            .finish(&mut created_files, suppress_count, program_name, locale, sys)
                            .is_err()
                        {
                            cleanup(&created_files, sys);
                            return 1;
                        }
                        finished_forever = true;
                        break;
                    }
                    let _ = piece.finish(
                        &mut created_files,
                        suppress_count,
                        program_name,
                        locale,
                        sys,
                    );
                    let mut msg = quote_locale(&ctrl.arg, locale);
                    msg.extend_from_slice(b": match not found");
                    if rep > 0 {
                        msg.extend_from_slice(format!(" on repetition {rep}").as_bytes());
                    }
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    cleanup(&created_files, sys);
                    return 1;
                };

                if ctrl.offset <= 0 {
                    let back = (-ctrl.offset) as usize;
                    if lines_before_match < back as u64 {
                        let _ = piece.finish(
                            &mut created_files,
                            suppress_count,
                            program_name,
                            locale,
                            sys,
                        );
                        let mut msg = quote_locale(&ctrl.arg, locale);
                        msg.extend_from_slice(b": line number out of range");
                        emit_stderr(sys, &format_error(program_name, None, &msg));
                        cleanup(&created_files, sys);
                        return 1;
                    }
                    hold.push_back((mline_no, mline_bytes));
                    let push_count = (back + 1).min(hold.len());
                    let emit_count = hold.len() - push_count;
                    for _ in 0..emit_count {
                        if let Some((old_lno, old)) = hold.pop_front() {
                            if piece.write_bytes(&old, program_name, locale, sys).is_err() {
                                piece.close_on_error(
                                    &mut created_files,
                                    suppress_count,
                                    program_name,
                                    sys,
                                );
                                cleanup(&created_files, sys);
                                return 1;
                            }
                            current_line = old_lno;
                        }
                    }
                    search_after_line = search_after_line.max(mline_no);
                    if suppress_matched {
                        if let Some((drop_lno, _)) = hold.pop_front() {
                            current_line = current_line.max(drop_lno);
                            search_after_line = search_after_line.max(drop_lno);
                        }
                    }
                    reader.push_front_lines(hold);
                } else {
                    // offset > 0: write `mline` + `(ctrl.offset - 1)` extra lines into piece.
                    if piece.write_bytes(&mline_bytes, program_name, locale, sys).is_err() {
                        piece.close_on_error(
                            &mut created_files,
                            suppress_count,
                            program_name,
                            sys,
                        );
                        cleanup(&created_files, sys);
                        return 1;
                    }
                    current_line = mline_no;
                    let mut need_extra = (ctrl.offset - 1) as u64;
                    while need_extra > 0 {
                        match reader.read_line_numbered(sys) {
                            Ok(Some((lno, l))) => {
                                if piece.write_bytes(&l, program_name, locale, sys).is_err() {
                                    piece.close_on_error(
                                        &mut created_files,
                                        suppress_count,
                                        program_name,
                                        sys,
                                    );
                                    cleanup(&created_files, sys);
                                    return 1;
                                }
                                current_line = lno;
                                need_extra -= 1;
                            }
                            Ok(None) => {
                                let _ = piece.finish(
                                    &mut created_files,
                                    suppress_count,
                                    program_name,
                                    locale,
                                    sys,
                                );
                                let mut msg = quote_locale(&ctrl.arg, locale);
                                msg.extend_from_slice(b": line number out of range");
                                emit_stderr(sys, &format_error(program_name, None, &msg));
                                cleanup(&created_files, sys);
                                return 1;
                            }
                            Err(errno) => {
                                piece.close_on_error(
                                    &mut created_files,
                                    suppress_count,
                                    program_name,
                                    sys,
                                );
                                emit_stderr(
                                    sys,
                                    &format_error(program_name, Some(errno), b"read error"),
                                );
                                cleanup(&created_files, sys);
                                return 1;
                            }
                        }
                    }
                    if suppress_matched {
                        if let Ok(Some((slno, _))) = reader.read_line_numbered(sys) {
                            current_line = slno;
                        }
                    }
                    search_after_line = search_after_line.max(current_line);
                }

                if piece
                    .finish(&mut created_files, suppress_count, program_name, locale, sys)
                    .is_err()
                {
                    cleanup(&created_files, sys);
                    return 1;
                }
            } else {
                let last_line_to_save = ctrl.lines_required.saturating_mul(rep + 1);
                let first_avail = current_line + 1;
                if first_avail > last_line_to_save {
                    let num_s = format!("{}", ctrl.lines_required);
                    let mut msg = quote_locale(num_s.as_bytes(), locale);
                    msg.extend_from_slice(b": line number out of range");
                    if rep > 0 {
                        msg.extend_from_slice(format!(" on repetition {rep}").as_bytes());
                    }
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    cleanup(&created_files, sys);
                    return 1;
                }
                let mut piece = match OutPiece::new_opened(
                    make_name(created_files.len()),
                    false,
                    elide_empty_files,
                    program_name,
                    locale,
                    sys,
                ) {
                    Ok(p) => p,
                    Err(_) => {
                        cleanup(&created_files, sys);
                        return 1;
                    }
                };

                let mut saw_any = false;
                while current_line + 1 < last_line_to_save {
                    match reader.read_line_numbered(sys) {
                        Ok(Some((lno, l))) => {
                            saw_any = true;
                            current_line = lno;
                            if piece.write_bytes(&l, program_name, locale, sys).is_err() {
                                piece.close_on_error(
                                    &mut created_files,
                                    suppress_count,
                                    program_name,
                                    sys,
                                );
                                cleanup(&created_files, sys);
                                return 1;
                            }
                        }
                        Ok(None) => {
                            let _ = piece.finish(
                                &mut created_files,
                                suppress_count,
                                program_name,
                                locale,
                                sys,
                            );
                            let num_s = format!("{}", ctrl.lines_required);
                            let mut msg = quote_locale(num_s.as_bytes(), locale);
                            msg.extend_from_slice(b": line number out of range");
                            if rep > 0 {
                                msg.extend_from_slice(format!(" on repetition {rep}").as_bytes());
                            }
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            cleanup(&created_files, sys);
                            return 1;
                        }
                        Err(errno) => {
                            piece.close_on_error(&mut created_files, suppress_count, program_name, sys);
                            emit_stderr(sys, &format_error(program_name, Some(errno), b"read error"));
                            cleanup(&created_files, sys);
                            return 1;
                        }
                    }
                }
                if !saw_any && last_line_to_save == current_line + 1 {
                    match reader.read_line_numbered(sys) {
                        Ok(Some(pair)) => reader.push_front_lines(VecDeque::from([pair])),
                        Ok(None) => {
                            if let Some(fd) = piece.fd.take() {
                                let _ = sys.close_fd(fd);
                                let _ = sys.unlink(&piece.name);
                            }
                            let num_s = format!("{}", ctrl.lines_required);
                            let mut msg = quote_locale(num_s.as_bytes(), locale);
                            msg.extend_from_slice(b": line number out of range");
                            emit_stderr(sys, &format_error(program_name, None, &msg));
                            cleanup(&created_files, sys);
                            return 1;
                        }
                        Err(errno) => {
                            piece.close_on_error(&mut created_files, suppress_count, program_name, sys);
                            emit_stderr(sys, &format_error(program_name, Some(errno), b"read error"));
                            cleanup(&created_files, sys);
                            return 1;
                        }
                    }
                }
                if suppress_matched {
                    if let Ok(Some((slno, _))) = reader.read_line_numbered(sys) {
                        current_line = slno;
                    }
                }
                search_after_line = search_after_line.max(current_line);
                if piece
                    .finish(&mut created_files, suppress_count, program_name, locale, sys)
                    .is_err()
                {
                    cleanup(&created_files, sys);
                    return 1;
                }
            }
            rep += 1;
        }
        if finished_forever {
            break;
        }
    }

    if !finished_forever {
        let mut piece = match OutPiece::new_opened(
            make_name(created_files.len()),
            false,
            elide_empty_files,
            program_name,
            locale,
            sys,
        ) {
            Ok(p) => p,
            Err(_) => {
                cleanup(&created_files, sys);
                return 1;
            }
        };
        let mut wrote_any = false;
        loop {
            match reader.read_line_numbered(sys) {
                Ok(Some((_, l))) => {
                    wrote_any = true;
                    if piece.write_bytes(&l, program_name, locale, sys).is_err() {
                        piece.close_on_error(&mut created_files, suppress_count, program_name, sys);
                        cleanup(&created_files, sys);
                        return 1;
                    }
                }
                Ok(None) => break,
                Err(errno) => {
                    piece.close_on_error(&mut created_files, suppress_count, program_name, sys);
                    emit_stderr(sys, &format_error(program_name, Some(errno), b"read error"));
                    cleanup(&created_files, sys);
                    return 1;
                }
            }
        }
        if wrote_any || !elide_empty_files {
            if piece
                .finish(&mut created_files, suppress_count, program_name, locale, sys)
                .is_err()
            {
                cleanup(&created_files, sys);
                return 1;
            }
        } else if let Some(fd) = piece.fd.take() {
            let _ = sys.close_fd(fd);
            let _ = sys.unlink(&piece.name);
        }
    }

    if !input_is_stdin {
        let _ = sys.close_fd(input_fd);
    }
    0
}
