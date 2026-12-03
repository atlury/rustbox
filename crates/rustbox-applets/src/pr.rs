// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::{
    HELP_OPTION_DESCRIPTION, VERSION_OPTION_DESCRIPTION, append_ancillary_info, append_try_help,
    format_error, format_version,
};
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mcel::scan_mcel;
use rustbox_core::quote::{quote_locale, quote_shell_escape_colon};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};
use crate::date::format_timestamp_with_tz;

const PAGES_VAL: i32 = 256;
const COLUMNS_VAL: i32 = 257;
const DIGIT_BASE: i32 = 260;

const SPECS: [OptSpec<'static>; 21] = [
    OptSpec { long: "pages", short: None, arg_kind: OptArgKind::Optional, val: PAGES_VAL },
    OptSpec { long: "columns", short: None, arg_kind: OptArgKind::Required, val: COLUMNS_VAL },
    OptSpec { long: "across", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "show-control-chars", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "double-space", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "date-format", short: Some(b'D'), arg_kind: OptArgKind::Required, val: b'D' as i32 },
    OptSpec { long: "expand-tabs", short: Some(b'e'), arg_kind: OptArgKind::Optional, val: b'e' as i32 },
    OptSpec { long: "form-feed", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "", short: Some(b'F'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "header", short: Some(b'h'), arg_kind: OptArgKind::Required, val: b'h' as i32 },
    OptSpec { long: "output-tabs", short: Some(b'i'), arg_kind: OptArgKind::Optional, val: b'i' as i32 },
    OptSpec { long: "join-lines", short: Some(b'J'), arg_kind: OptArgKind::None, val: b'J' as i32 },
    OptSpec { long: "length", short: Some(b'l'), arg_kind: OptArgKind::Required, val: b'l' as i32 },
    OptSpec { long: "merge", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
    OptSpec { long: "number-lines", short: Some(b'n'), arg_kind: OptArgKind::Optional, val: b'n' as i32 },
    OptSpec { long: "first-line-number", short: Some(b'N'), arg_kind: OptArgKind::Required, val: b'N' as i32 },
    OptSpec { long: "indent", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "no-file-warnings", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "separator", short: Some(b's'), arg_kind: OptArgKind::Optional, val: b's' as i32 },
    OptSpec { long: "sep-string", short: Some(b'S'), arg_kind: OptArgKind::Optional, val: b'S' as i32 },
    OptSpec { long: "omit-header", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
];

const EXTRA_SPECS: [OptSpec<'static>; 37] = [
    OptSpec { long: "pages", short: None, arg_kind: OptArgKind::Optional, val: PAGES_VAL },
    OptSpec { long: "columns", short: None, arg_kind: OptArgKind::Required, val: COLUMNS_VAL },
    OptSpec { long: "across", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "show-control-chars", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "double-space", short: Some(b'd'), arg_kind: OptArgKind::None, val: b'd' as i32 },
    OptSpec { long: "date-format", short: Some(b'D'), arg_kind: OptArgKind::Required, val: b'D' as i32 },
    OptSpec { long: "expand-tabs", short: Some(b'e'), arg_kind: OptArgKind::Optional, val: b'e' as i32 },
    OptSpec { long: "form-feed", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "", short: Some(b'F'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "header", short: Some(b'h'), arg_kind: OptArgKind::Required, val: b'h' as i32 },
    OptSpec { long: "output-tabs", short: Some(b'i'), arg_kind: OptArgKind::Optional, val: b'i' as i32 },
    OptSpec { long: "join-lines", short: Some(b'J'), arg_kind: OptArgKind::None, val: b'J' as i32 },
    OptSpec { long: "length", short: Some(b'l'), arg_kind: OptArgKind::Required, val: b'l' as i32 },
    OptSpec { long: "merge", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
    OptSpec { long: "number-lines", short: Some(b'n'), arg_kind: OptArgKind::Optional, val: b'n' as i32 },
    OptSpec { long: "first-line-number", short: Some(b'N'), arg_kind: OptArgKind::Required, val: b'N' as i32 },
    OptSpec { long: "indent", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "pause", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
    OptSpec { long: "no-file-warnings", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "separator", short: Some(b's'), arg_kind: OptArgKind::Optional, val: b's' as i32 },
    OptSpec { long: "sep-string", short: Some(b'S'), arg_kind: OptArgKind::Optional, val: b'S' as i32 },
    OptSpec { long: "omit-header", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
    OptSpec { long: "omit-pagination", short: Some(b'T'), arg_kind: OptArgKind::None, val: b'T' as i32 },
    OptSpec { long: "show-nonprinting", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "width", short: Some(b'w'), arg_kind: OptArgKind::Required, val: b'w' as i32 },
    OptSpec { long: "page-width", short: Some(b'W'), arg_kind: OptArgKind::Required, val: b'W' as i32 },
    OptSpec { long: "", short: Some(b'0'), arg_kind: OptArgKind::None, val: DIGIT_BASE },
    OptSpec { long: "", short: Some(b'1'), arg_kind: OptArgKind::None, val: DIGIT_BASE + 1 },
    OptSpec { long: "", short: Some(b'2'), arg_kind: OptArgKind::None, val: DIGIT_BASE + 2 },
    OptSpec { long: "", short: Some(b'3'), arg_kind: OptArgKind::None, val: DIGIT_BASE + 3 },
    OptSpec { long: "", short: Some(b'4'), arg_kind: OptArgKind::None, val: DIGIT_BASE + 4 },
    OptSpec { long: "", short: Some(b'5'), arg_kind: OptArgKind::None, val: DIGIT_BASE + 5 },
    OptSpec { long: "", short: Some(b'6'), arg_kind: OptArgKind::None, val: DIGIT_BASE + 6 },
    OptSpec { long: "", short: Some(b'7'), arg_kind: OptArgKind::None, val: DIGIT_BASE + 7 },
    OptSpec { long: "", short: Some(b'8'), arg_kind: OptArgKind::None, val: DIGIT_BASE + 8 },
    OptSpec { long: "", short: Some(b'9'), arg_kind: OptArgKind::None, val: DIGIT_BASE + 9 },
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... [FILE]...\n",
            "Paginate or columnate FILE(s) for printing.\n\n",
            "With no FILE, or when FILE is -, read standard input.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n\n",
            "  +FIRST_PAGE[:LAST_PAGE], --pages=FIRST_PAGE[:LAST_PAGE]\n",
            "         begin [stop] printing with page FIRST_[LAST_]PAGE\n",
            "  -COLS, --columns=COLS\n",
            "         output COLS columns and print columns down, unless -a is used.\n",
            "         Balance number of lines in the columns on each page\n",
            "  -a, --across\n",
            "         print columns across rather than down, used together with -COLS\n",
            "  -c, --show-control-chars\n",
            "         use hat notation (^G) and octal backslash notation\n",
            "  -d, --double-space\n",
            "         double space the output\n",
            "  -D, --date-format=FORMAT\n",
            "         use FORMAT for the header date\n",
            "  -e[CHAR[WIDTH]], --expand-tabs[=CHAR[WIDTH]]\n",
            "         expand input CHARs (TABs) to tab WIDTH (8)\n",
            "  -F, -f, --form-feed\n",
            "         use form feeds instead of newlines to separate pages\n",
            "         (by a 3-line page header with -F or a 5-line header\n",
            "         and trailer without -F)\n",
            "  -h, --header=HEADER\n",
            "         use a centered HEADER instead of filename in page header,\n",
            "         -h \"\" prints a blank line, don't use -h\"\"\n",
            "  -i[CHAR[WIDTH]], --output-tabs[=CHAR[WIDTH]]\n",
            "         replace spaces with CHARs (TABs) to tab WIDTH (8)\n",
            "  -J, --join-lines\n",
            "         merge full lines, turns off -W line truncation,\n",
            "         no column alignment, --sep-string[=STRING] sets separators\n",
            "  -l, --length=PAGE_LENGTH\n",
            "         set the page length to PAGE_LENGTH (66) lines\n",
            "         (default number of lines of text 56, and with -F 63).\n",
            "         implies -t if PAGE_LENGTH <= 10\n",
            "  -m, --merge\n",
            "         print all files in parallel, one in each column,\n",
            "         truncate lines, but join lines of full length with -J\n",
            "  -n[SEP[DIGITS]], --number-lines[=SEP[DIGITS]]\n",
            "         number lines, use DIGITS (5) digits, then SEP (TAB),\n",
            "         default counting starts with 1st line of input file\n",
            "  -N, --first-line-number=NUMBER\n",
            "         start counting with NUMBER at 1st line of first\n",
            "         page printed (see +FIRST_PAGE)\n",
            "  -o, --indent=MARGIN\n",
            "         offset each line with MARGIN (zero) spaces, do not\n",
            "         affect -w or -W, MARGIN will be added to PAGE_WIDTH\n",
            "  -r, --no-file-warnings\n",
            "         omit warning when a file cannot be opened\n",
            "  -s[CHAR], --separator[=CHAR]\n",
            "         separate columns by a single character, default for CHAR\n",
            "         is the <TAB> character without -w and 'no char' with -w.\n",
            "         -s[CHAR] turns off line truncation of all 3 column\n",
            "         options (-COLS|-a -COLS|-m) except -w is set\n",
            "  -S[STRING], --sep-string[=STRING]\n",
            "         separate columns by STRING,\n",
            "         without -S: Default separator <TAB> with -J and <space>\n",
            "         otherwise (same as -S\" \"), no effect on column options\n",
            "  -t, --omit-header\n",
            "         omit page headers and trailers; implied if PAGE_LENGTH <= 10\n",
            "  -T, --omit-pagination\n",
            "         omit page headers and trailers,\n",
            "         eliminate any pagination by form feeds set in input files\n",
            "  -v, --show-nonprinting\n",
            "         use octal backslash notation\n",
            "  -w, --width=PAGE_WIDTH\n",
            "         set page width to PAGE_WIDTH (72) characters for\n",
            "         multiple text-column output only, -s[char] turns off (72)\n",
            "  -W, --page-width=PAGE_WIDTH\n",
            "         set page width to PAGE_WIDTH (72) characters always,\n",
            "         truncate lines, except -J option is set,\n",
            "         no interference with -S or -s\n",
        )
        .as_bytes(),
    );
    out.extend_from_slice(HELP_OPTION_DESCRIPTION);
    out.extend_from_slice(VERSION_OPTION_DESCRIPTION);
    append_ancillary_info(&mut out, "pr");
    out
}

const ANYWHERE: i32 = 0;

#[inline]
fn tab_width(c: i32, h: i32) -> i32 {
    c - (h % c)
}

#[inline]
fn pos_after_tab(c: i32, h: i32) -> i32 {
    h + tab_width(c, h)
}

fn display_width(bytes: &[u8], locale: LocaleKind) -> usize {
    let mut pos = 0usize;
    let mut cols = 0usize;
    while pos < bytes.len() {
        let g = scan_mcel(&bytes[pos..], locale);
        pos += g.len;
        cols += 1;
    }
    cols
}

fn parse_signed_i64(s: &[u8]) -> Option<i64> {
    if s.is_empty() {
        return None;
    }
    let (neg, digits) = match s[0] {
        b'-' => (true, &s[1..]),
        b'+' => (false, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut v = 0i64;
    for &b in digits {
        let d = i64::from(b - b'0');
        v = if neg {
            v.checked_mul(10)?.checked_sub(d)?
        } else {
            v.checked_mul(10)?.checked_add(d)?
        };
    }
    Some(v)
}

fn getoptnum(
    program_name: &[u8],
    s: &[u8],
    min: i32,
    err_prefix: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<i32, i32> {
    let trimmed = match s.iter().position(|&b| !b.is_ascii_whitespace()) {
        Some(idx) => &s[idx..],
        None => b"",
    };
    let mut msg = Vec::from(err_prefix);
    msg.extend_from_slice(b": ");
    msg.extend_from_slice(&quote_locale(s, locale));

    if let Some(v) = parse_signed_i64(trimmed) {
        if v >= i64::from(min) && v <= i64::from(i32::MAX) {
            return Ok(v as i32);
        }
        emit_stderr(sys, &format_error(program_name, Some(34), &msg));
        return Err(1);
    }

    let is_numeric_overflow = !trimmed.is_empty() && {
        let rest = if trimmed[0] == b'-' || trimmed[0] == b'+' {
            &trimmed[1..]
        } else {
            trimmed
        };
        !rest.is_empty() && rest.iter().all(|b| b.is_ascii_digit())
    };
    let errno_opt = if is_numeric_overflow { Some(34) } else { None };
    emit_stderr(sys, &format_error(program_name, errno_opt, &msg));
    Err(1)
}

fn getoptarg(
    program_name: &[u8],
    switch_char: u8,
    arg: &[u8],
    ch_out: &mut u8,
    num_out: &mut i32,
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    if arg.is_empty() {
        let mut msg = format!("'-{}': Invalid argument: ", switch_char as char).into_bytes();
        msg.extend_from_slice(&quote_locale(arg, locale));
        let mut err = format_error(program_name, None, &msg);
        append_try_help(&mut err, program_name);
        emit_stderr(sys, &err);
        return Err(1);
    }
    let mut rest = arg;
    if !rest[0].is_ascii_digit() {
        *ch_out = rest[0];
        rest = &rest[1..];
    }
    if !rest.is_empty() {
        let trimmed = match rest.iter().position(|&b| !b.is_ascii_whitespace()) {
            Some(idx) => &rest[idx..],
            None => b"",
        };
        if let Some(v) = parse_signed_i64(trimmed) {
            if v > 0 && v <= i64::from(i32::MAX) {
                *num_out = v as i32;
                return Ok(());
            }
            let errno_opt = if v > i64::from(i32::MAX) { Some(75) } else { None };
            let mut msg = format!(
                "'-{}' extra characters or invalid number in the argument: ",
                switch_char as char
            )
            .into_bytes();
            msg.extend_from_slice(&quote_locale(rest, locale));
            let mut err = format_error(program_name, errno_opt, &msg);
            append_try_help(&mut err, program_name);
            emit_stderr(sys, &err);
            return Err(1);
        }
        let is_digits_overflow = !trimmed.is_empty() && {
            let d = if trimmed[0] == b'+' || trimmed[0] == b'-' { &trimmed[1..] } else { trimmed };
            !d.is_empty() && d.iter().all(|b| b.is_ascii_digit())
        };
        let errno_opt = if is_digits_overflow && !trimmed.starts_with(b"-") { Some(75) } else { None };
        let mut msg = format!(
            "'-{}' extra characters or invalid number in the argument: ",
            switch_char as char
        )
        .into_bytes();
        msg.extend_from_slice(&quote_locale(rest, locale));
        let mut err = format_error(program_name, errno_opt, &msg);
        append_try_help(&mut err, program_name);
        emit_stderr(sys, &err);
        return Err(1);
    }
    Ok(())
}

enum ParseUmaxResult {
    Ok { val: u64, rest_idx: usize },
    InvalidSuffix { val: u64, rest_idx: usize },
    InvalidSuffixWithOverflow,
    Invalid,
    Overflow,
}

fn parse_u64_prefix(s: &[u8]) -> ParseUmaxResult {
    let mut i = 0usize;
    while i < s.len() && s[i].is_ascii_whitespace() {
        i += 1;
    }
    if i < s.len() && s[i] == b'+' {
        i += 1;
    }
    if i >= s.len() || !s[i].is_ascii_digit() {
        return ParseUmaxResult::Invalid;
    }
    let mut v = 0u64;
    let mut overflow = false;
    while i < s.len() && s[i].is_ascii_digit() {
        match v.checked_mul(10).and_then(|x| x.checked_add(u64::from(s[i] - b'0'))) {
            Some(n) => v = n,
            None => overflow = true,
        }
        i += 1;
    }
    if overflow {
        if i < s.len() {
            return ParseUmaxResult::InvalidSuffixWithOverflow;
        }
        return ParseUmaxResult::Overflow;
    }
    if i < s.len() {
        ParseUmaxResult::InvalidSuffix { val: v, rest_idx: i }
    } else {
        ParseUmaxResult::Ok { val: v, rest_idx: i }
    }
}

#[derive(Clone, Copy)]
enum XstrtolKind {
    Invalid,
    InvalidSuffix,
    Overflow,
}

fn xstrtol_fatal_pages(
    kind: XstrtolKind,
    is_long_pages: bool,
    pages: &[u8],
    program_name: &[u8],
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> i32 {
    let opt = if is_long_pages {
        &b"--pages"[..]
    } else {
        &b"+PAGE"[..]
    };
    let qpages = quote_locale(pages, locale);
    let mut msg = Vec::new();
    match kind {
        XstrtolKind::Invalid => {
            msg.extend_from_slice(b"invalid ");
            msg.extend_from_slice(opt);
            msg.extend_from_slice(b" argument ");
            msg.extend_from_slice(&qpages);
        }
        XstrtolKind::InvalidSuffix => {
            msg.extend_from_slice(b"invalid suffix in ");
            msg.extend_from_slice(opt);
            msg.extend_from_slice(b" argument ");
            msg.extend_from_slice(&qpages);
        }
        XstrtolKind::Overflow => {
            msg.extend_from_slice(opt);
            msg.extend_from_slice(b" argument ");
            msg.extend_from_slice(&qpages);
            msg.extend_from_slice(b" too large");
        }
    }
    emit_stderr(sys, &format_error(program_name, None, &msg));
    1
}

fn first_last_page(
    program_name: &[u8],
    is_long_pages: bool,
    pages: &[u8],
    first_page: &mut u64,
    last_page: &mut u64,
    locale: LocaleKind,
    sys: &mut dyn Sys,
) -> Result<bool, i32> {
    let (first, rest) = match parse_u64_prefix(pages) {
        ParseUmaxResult::Ok { val, rest_idx } => (val, &pages[rest_idx..]),
        ParseUmaxResult::InvalidSuffix { val, rest_idx } => (val, &pages[rest_idx..]),
        ParseUmaxResult::InvalidSuffixWithOverflow => {
            return Err(xstrtol_fatal_pages(
                XstrtolKind::InvalidSuffix,
                is_long_pages,
                pages,
                program_name,
                locale,
                sys,
            ));
        }
        ParseUmaxResult::Overflow => {
            return Err(xstrtol_fatal_pages(
                XstrtolKind::Overflow,
                is_long_pages,
                pages,
                program_name,
                locale,
                sys,
            ));
        }
        ParseUmaxResult::Invalid => {
            if is_long_pages {
                return Err(xstrtol_fatal_pages(
                    XstrtolKind::Invalid,
                    is_long_pages,
                    pages,
                    program_name,
                    locale,
                    sys,
                ));
            }
            return Ok(false);
        }
    };

    if first == 0 {
        return Ok(false);
    }

    let mut last = u64::MAX;
    let tail = if let Some(after_colon) = rest.strip_prefix(b":") {
        match parse_u64_prefix(after_colon) {
            ParseUmaxResult::Ok { val, rest_idx } => {
                last = val;
                &after_colon[rest_idx..]
            }
            ParseUmaxResult::InvalidSuffix { .. } | ParseUmaxResult::InvalidSuffixWithOverflow => {
                return Err(xstrtol_fatal_pages(
                    XstrtolKind::InvalidSuffix,
                    is_long_pages,
                    pages,
                    program_name,
                    locale,
                    sys,
                ));
            }
            ParseUmaxResult::Overflow => {
                return Err(xstrtol_fatal_pages(
                    XstrtolKind::Overflow,
                    is_long_pages,
                    pages,
                    program_name,
                    locale,
                    sys,
                ));
            }
            ParseUmaxResult::Invalid => {
                return Err(xstrtol_fatal_pages(
                    XstrtolKind::Invalid,
                    is_long_pages,
                    pages,
                    program_name,
                    locale,
                    sys,
                ));
            }
        }
    } else {
        rest
    };

    if !tail.is_empty() || last < first {
        return Ok(false);
    }

    *first_page = first;
    *last_page = last;
    Ok(true)
}

struct FileStream {
    name: Vec<u8>,
    is_stdin: bool,
    fd: i32,
    buf: Vec<u8>,
    pos: usize,
    len: usize,
    ungot: Option<u8>,
    eof: bool,
    closed: bool,
}

impl FileStream {
    fn open(name: &[u8], sys: &mut dyn Sys) -> Result<Self, i32> {
        if name == b"-" {
            Ok(Self {
                name: b"standard input".to_vec(),
                is_stdin: true,
                fd: 0,
                buf: vec![0u8; 8192],
                pos: 0,
                len: 0,
                ungot: None,
                eof: false,
                closed: false,
            })
        } else {
            let fd = sys.open_file_read(name)?;
            Ok(Self {
                name: name.to_vec(),
                is_stdin: false,
                fd,
                buf: vec![0u8; 8192],
                pos: 0,
                len: 0,
                ungot: None,
                eof: false,
                closed: false,
            })
        }
    }

    fn getc(&mut self, sys: &mut dyn Sys) -> Result<Option<u8>, i32> {
        if let Some(b) = self.ungot.take() {
            return Ok(Some(b));
        }
        if self.eof || self.closed {
            return Ok(None);
        }
        if self.pos < self.len {
            let b = self.buf[self.pos];
            self.pos += 1;
            return Ok(Some(b));
        }
        let n = if self.is_stdin {
            sys.read_stdin(&mut self.buf)?
        } else {
            sys.read_fd(self.fd, &mut self.buf)?
        };
        if n == 0 {
            self.eof = true;
            return Ok(None);
        }
        self.len = n;
        self.pos = 1;
        Ok(Some(self.buf[0]))
    }

    fn ungetc(&mut self, b: u8) {
        self.ungot = Some(b);
    }

    fn close(&mut self, sys: &mut dyn Sys) -> Result<(), i32> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        if !self.is_stdin {
            sys.close_fd(self.fd)?;
        }
        Ok(())
    }
}

struct StdoutBuf {
    buf: Vec<u8>,
    line_buffered: bool,
}

impl StdoutBuf {
    fn new(sys: &dyn Sys) -> Self {
        let line_buffered = matches!(
            sys.env_var(b"_STDBUF_O").as_deref(),
            Some(b"L") | Some(b"0")
        );
        Self {
            buf: Vec::with_capacity(8192),
            line_buffered,
        }
    }

    fn push(&mut self, b: u8, sys: &mut dyn Sys, program_name: &[u8]) -> Result<(), i32> {
        self.buf.push(b);
        if self.buf.len() >= 8192 || (self.line_buffered && b == b'\n') {
            self.flush(sys, program_name)?;
        }
        Ok(())
    }

    fn extend(&mut self, data: &[u8], sys: &mut dyn Sys, program_name: &[u8]) -> Result<(), i32> {
        if self.buf.len() + data.len() >= 8192 {
            self.flush(sys, program_name)?;
            if data.len() >= 8192 {
                return write_stdout_checked(sys, program_name, data, 1);
            }
        }
        self.buf.extend_from_slice(data);
        if self.line_buffered && data.contains(&b'\n') {
            self.flush(sys, program_name)?;
        }
        Ok(())
    }

    fn flush(&mut self, sys: &mut dyn Sys, program_name: &[u8]) -> Result<(), i32> {
        if !self.buf.is_empty() {
            write_stdout_checked(sys, program_name, &self.buf, 1)?;
            self.buf.clear();
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ColStatus {
    Open,
    FfFound,
    OnHold,
    Closed,
}

struct Column {
    stream_idx: usize,
    status: ColStatus,
    is_stored: bool,
    current_line: usize,
    lines_stored: usize,
    lines_to_print: i32,
    start_position: i32,
    numbered: bool,
    full_page_printed: bool,
}

struct PrConfig {
    program_name: Vec<u8>,
    locale: LocaleKind,
    first_page_number: u64,
    last_page_number: u64,
    columns_opt: i32,
    print_across: bool,
    balance_columns: bool,
    use_cntrl_prefix: bool,
    use_esc_sequence: bool,
    double_space: bool,
    date_format: Vec<u8>,
    untabify_input: bool,
    input_tab_char: u8,
    chars_per_input_tab: i32,
    use_form_feed: bool,
    custom_header: Option<Vec<u8>>,
    tabify_output: bool,
    output_tab_char: u8,
    chars_per_output_tab: i32,
    join_lines: bool,
    lines_per_page: i32,
    parallel_files: bool,
    numbered_lines: bool,
    number_separator: u8,
    chars_per_number: i32,
    skip_count: bool,
    start_line_num: i32,
    chars_per_margin: i32,
    pause: bool,
    ignore_failed_opens: bool,
    use_col_separator: bool,
    col_sep_string: Vec<u8>,
    extremities: bool,
    keep_ff: bool,
    chars_per_line: i32,
    truncate_lines: bool,
    cached_now: (i64, i64),
}

struct PrRun {
    cfg: PrConfig,
    columns: i32,
    storing_columns: bool,
    balance_columns: bool,
    extremities: bool,
    keep_ff: bool,
    lines_per_body: i32,
    parallel_files: bool,
    truncate_lines: bool,
    untabify_input: bool,
    tabify_output: bool,
    join_lines: bool,
    use_col_separator: bool,
    col_sep_string: Vec<u8>,
    col_sep_length: i32,
    chars_per_column: i32,
    number_width: i32,
    line_count: i32,
    line_number: i32,
    page_number: u64,
    files_ready_to_read: i32,
    total_files: i32,
    failed_opens: bool,
    output_position: i32,
    input_position: i32,
    spaces_not_printed: i32,
    separators_not_printed: i32,
    padding_not_printed: i32,
    pad_vertically: bool,
    align_empty_cols: bool,
    empty_line: bool,
    ff_only: bool,
    print_a_header: bool,
    print_a_ff: bool,
    last_line: bool,
    date_text: Vec<u8>,
    file_text: Vec<u8>,
    header_width_available: i32,
    streams: Vec<FileStream>,
    cols: Vec<Column>,
    buff: Vec<u8>,
    line_vector: Vec<usize>,
    end_vector: Vec<i32>,
    clump_buff: Vec<u8>,
}

impl PrRun {
    fn new(cfg: PrConfig) -> Self {
        let mut r = Self {
            columns: cfg.columns_opt,
            storing_columns: true,
            balance_columns: cfg.balance_columns,
            extremities: cfg.extremities,
            keep_ff: cfg.keep_ff,
            lines_per_body: 0,
            parallel_files: cfg.parallel_files,
            truncate_lines: cfg.truncate_lines,
            untabify_input: cfg.untabify_input,
            tabify_output: cfg.tabify_output,
            join_lines: cfg.join_lines,
            use_col_separator: cfg.use_col_separator,
            col_sep_string: cfg.col_sep_string.clone(),
            col_sep_length: cfg.col_sep_string.len() as i32,
            chars_per_column: 0,
            number_width: 0,
            line_count: cfg.start_line_num,
            line_number: cfg.start_line_num,
            page_number: 1,
            files_ready_to_read: 0,
            total_files: 0,
            failed_opens: false,
            output_position: 0,
            input_position: 0,
            spaces_not_printed: 0,
            separators_not_printed: 0,
            padding_not_printed: 0,
            pad_vertically: false,
            align_empty_cols: false,
            empty_line: false,
            ff_only: false,
            print_a_header: false,
            print_a_ff: false,
            last_line: false,
            date_text: Vec::new(),
            file_text: Vec::new(),
            header_width_available: 0,
            streams: Vec::new(),
            cols: Vec::new(),
            buff: Vec::new(),
            line_vector: Vec::new(),
            end_vector: Vec::new(),
            clump_buff: Vec::new(),
            cfg,
        };
        if r.cfg.print_across || r.cfg.parallel_files {
            r.storing_columns = false;
        }
        r
    }

    fn init_parameters(&mut self, number_of_files: usize, sys: &mut dyn Sys) -> Result<(), i32> {
        const LINES_PER_HEADER: i32 = 5;
        const LINES_PER_FOOTER: i32 = 5;
        let mut chars_used_by_number = 0i32;

        self.lines_per_body = self.cfg.lines_per_page - LINES_PER_HEADER - LINES_PER_FOOTER;
        if self.lines_per_body <= 0 {
            self.extremities = false;
            self.keep_ff = true;
        }
        if !self.extremities {
            self.lines_per_body = self.cfg.lines_per_page;
        }
        if self.cfg.double_space {
            self.lines_per_body = (self.lines_per_body / 2).max(1);
        }
        if number_of_files == 0 {
            self.parallel_files = false;
        }
        if self.parallel_files {
            self.columns = number_of_files as i32;
        }
        if self.storing_columns && self.columns > 1 {
            self.balance_columns = true;
        }
        if self.columns > 1 {
            if !self.use_col_separator {
                self.col_sep_string = if self.join_lines {
                    vec![b'\t']
                } else {
                    vec![b' ']
                };
                self.col_sep_length = 1;
                self.use_col_separator = true;
            } else if !self.join_lines && self.col_sep_length == 1 && self.col_sep_string == b"\t" {
                self.col_sep_string = vec![b' '];
            }
            self.truncate_lines = true;
            if !(self.col_sep_length == 1 && self.col_sep_string == b"\t") {
                self.untabify_input = true;
            }
            self.tabify_output = true;
        } else {
            self.storing_columns = false;
        }
        if self.join_lines {
            self.truncate_lines = false;
        }
        if self.cfg.numbered_lines {
            self.line_count = self.cfg.start_line_num;
            if self.cfg.number_separator == b'\t' {
                self.number_width =
                    self.cfg.chars_per_number + tab_width(8, self.cfg.chars_per_number);
            } else {
                self.number_width = self.cfg.chars_per_number + 1;
            }
            if self.parallel_files {
                chars_used_by_number = self.number_width;
            }
        }

        let sep_chars = (self.columns - 1).checked_mul(self.col_sep_length).unwrap_or(i32::MAX);
        let useful_chars = (self.cfg.chars_per_line - chars_used_by_number)
            .checked_sub(sep_chars)
            .unwrap_or(0);
        self.chars_per_column = useful_chars / self.columns;
        if self.chars_per_column < 1 {
            emit_stderr(sys, &format_error(&self.cfg.program_name, None, b"page width too narrow"));
            return Err(1);
        }
        Ok(())
    }

    fn init_header(&mut self, filename: &[u8], stream_idx: Option<usize>, sys: &mut dyn Sys) {
        let mut t = self.cfg.cached_now;
        let use_file = if filename == b"-" { None } else { stream_idx };
        if let Some(si) = use_file {
            if !self.streams[si].is_stdin {
                if let Ok(st) = sys.fstat_fd(self.streams[si].fd) {
                    t = (st.mtime_sec, st.mtime_nsec);
                }
            }
        }
        self.date_text = format_timestamp_with_tz(t.0, t.1, &self.cfg.date_format, sys);
        self.file_text = if let Some(h) = &self.cfg.custom_header {
            h.clone()
        } else if use_file.is_none() {
            Vec::new()
        } else {
            filename.to_vec()
        };
        self.header_width_available = self.cfg.chars_per_line
            - display_width(&self.date_text, self.cfg.locale) as i32
            - display_width(&self.file_text, self.cfg.locale) as i32;
    }

    fn init_fps(&mut self, files: &[&[u8]], sys: &mut dyn Sys) -> bool {
        self.total_files = 0;
        self.streams.clear();
        self.cols.clear();

        if self.parallel_files {
            for &name in files {
                match FileStream::open(name, sys) {
                    Ok(st) => {
                        let sidx = self.streams.len();
                        self.streams.push(st);
                        self.cols.push(Column {
                            stream_idx: sidx,
                            status: ColStatus::Open,
                            is_stored: false,
                            current_line: 0,
                            lines_stored: 0,
                            lines_to_print: 0,
                            start_position: 0,
                            numbered: false,
                            full_page_printed: false,
                        });
                        self.total_files += 1;
                    }
                    Err(errno) => {
                        self.failed_opens = true;
                        if !self.cfg.ignore_failed_opens {
                            emit_stderr(
                                sys,
                                &format_error(
                                    &self.cfg.program_name,
                                    Some(errno),
                                    &quote_shell_escape_colon(name, self.cfg.locale),
                                ),
                            );
                        }
                    }
                }
            }
            self.columns = self.cols.len() as i32;
            if self.columns == 0 {
                return false;
            }
            self.init_header(b"", None, sys);
        } else {
            let (name, st) = if let Some(&f) = files.first() {
                match FileStream::open(f, sys) {
                    Ok(st) => (f, st),
                    Err(errno) => {
                        self.failed_opens = true;
                        if !self.cfg.ignore_failed_opens {
                            emit_stderr(
                                sys,
                                &format_error(
                                    &self.cfg.program_name,
                                    Some(errno),
                                    &quote_shell_escape_colon(f, self.cfg.locale),
                                ),
                            );
                        }
                        return false;
                    }
                }
            } else {
                match FileStream::open(b"-", sys) {
                    Ok(st) => (b"-".as_slice(), st),
                    Err(_) => return false,
                }
            };
            self.streams.push(st);
            self.total_files = 1;
            self.init_header(name, Some(0), sys);
            for _ in 0..self.columns {
                self.cols.push(Column {
                    stream_idx: 0,
                    status: ColStatus::Open,
                    is_stored: false,
                    current_line: 0,
                    lines_stored: 0,
                    lines_to_print: 0,
                    start_position: 0,
                    numbered: false,
                    full_page_printed: false,
                });
            }
        }
        self.files_ready_to_read = self.total_files;
        true
    }

    fn init_funcs(&mut self) {
        let mut h = self.cfg.chars_per_margin;
        let mut h_next = if !self.truncate_lines {
            ANYWHERE
        } else if self.parallel_files && self.cfg.numbered_lines {
            h + self.chars_per_column + self.number_width
        } else {
            h + self.chars_per_column
        };
        h += self.col_sep_length;
        let ncols = self.cols.len();
        for i in 0..ncols {
            let col_num = (i + 1) as i32;
            let is_last = i + 1 == ncols;
            self.cols[i].is_stored = if is_last {
                self.storing_columns && self.balance_columns
            } else {
                self.storing_columns
            };
            self.cols[i].numbered = self.cfg.numbered_lines && (!self.parallel_files || col_num == 1);
            self.cols[i].start_position = h;
            if !self.truncate_lines {
                h = ANYWHERE;
                h_next = ANYWHERE;
            } else {
                h = h_next + self.col_sep_length;
                h_next = h + self.chars_per_column;
            }
        }
    }

    fn cols_ready_to_print(&self) -> usize {
        self.cols
            .iter()
            .filter(|q| {
                q.status == ColStatus::Open
                    || q.status == ColStatus::FfFound
                    || (self.storing_columns && q.lines_stored > 0 && q.lines_to_print > 0)
            })
            .count()
    }

    fn close_file(&mut self, col_idx: usize, sys: &mut dyn Sys) -> Result<(), i32> {
        if self.cols[col_idx].status == ColStatus::Closed {
            return Ok(());
        }
        let sidx = self.cols[col_idx].stream_idx;
        if let Err(errno) = self.streams[sidx].close(sys) {
            emit_stderr(
                sys,
                &format_error(
                    &self.cfg.program_name,
                    Some(errno),
                    &quote_shell_escape_colon(&self.streams[sidx].name, self.cfg.locale),
                ),
            );
            return Err(1);
        }
        if !self.parallel_files {
            for q in &mut self.cols {
                q.status = ColStatus::Closed;
                if q.lines_stored == 0 {
                    q.lines_to_print = 0;
                }
            }
        } else {
            self.cols[col_idx].status = ColStatus::Closed;
            self.cols[col_idx].lines_to_print = 0;
        }
        self.files_ready_to_read -= 1;
        Ok(())
    }

    fn hold_file(&mut self, col_idx: usize) {
        if !self.parallel_files {
            let st = if self.storing_columns {
                ColStatus::FfFound
            } else {
                ColStatus::OnHold
            };
            for q in &mut self.cols {
                q.status = st;
            }
        } else {
            self.cols[col_idx].status = ColStatus::OnHold;
        }
        self.cols[col_idx].lines_to_print = 0;
        self.files_ready_to_read -= 1;
    }

    fn reset_status(&mut self) {
        for q in &mut self.cols {
            if q.status == ColStatus::OnHold {
                q.status = ColStatus::Open;
                self.files_ready_to_read += 1;
            }
        }
        if self.storing_columns {
            if self.cols.first().is_some_and(|c| c.status == ColStatus::Closed) {
                self.files_ready_to_read = 0;
            } else {
                self.files_ready_to_read = 1;
            }
        }
    }

    fn read_stream_byte(&mut self, col_idx: usize, sys: &mut dyn Sys) -> Result<Option<u8>, i32> {
        let sidx = self.cols[col_idx].stream_idx;
        match self.streams[sidx].getc(sys) {
            Ok(b) => Ok(b),
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_error(
                        &self.cfg.program_name,
                        Some(errno),
                        &quote_shell_escape_colon(&self.streams[sidx].name, self.cfg.locale),
                    ),
                );
                Err(1)
            }
        }
    }

    fn unget_stream_byte(&mut self, col_idx: usize, b: u8) {
        let sidx = self.cols[col_idx].stream_idx;
        self.streams[sidx].ungetc(b);
    }

    fn print_white_space(&mut self, out: &mut StdoutBuf, sys: &mut dyn Sys) -> Result<(), i32> {
        let mut h_old = self.output_position;
        let goal = h_old + self.spaces_not_printed;
        while goal - h_old > 1 {
            let h_new = pos_after_tab(self.cfg.chars_per_output_tab, h_old);
            if h_new <= goal {
                out.push(self.cfg.output_tab_char, sys, &self.cfg.program_name)?;
                h_old = h_new;
            } else {
                break;
            }
        }
        while h_old < goal {
            out.push(b' ', sys, &self.cfg.program_name)?;
            h_old += 1;
        }
        self.output_position = goal;
        self.spaces_not_printed = 0;
        Ok(())
    }

    fn pad_across_to(&mut self, position: i32, out: &mut StdoutBuf, sys: &mut dyn Sys) -> Result<(), i32> {
        if self.tabify_output {
            self.spaces_not_printed = position - self.output_position;
        } else {
            let mut h = self.output_position;
            while h < position {
                out.push(b' ', sys, &self.cfg.program_name)?;
                h += 1;
            }
            self.output_position = position;
        }
        Ok(())
    }

    fn print_sep_string(&mut self, out: &mut StdoutBuf, sys: &mut dyn Sys) -> Result<(), i32> {
        if self.separators_not_printed <= 0 {
            if self.spaces_not_printed > 0 {
                self.print_white_space(out, sys)?;
            }
            return Ok(());
        }
        let sep = self.col_sep_string.clone();
        while self.separators_not_printed > 0 {
            self.separators_not_printed -= 1;
            for &ch in &sep {
                if ch == b' ' {
                    self.spaces_not_printed += 1;
                } else {
                    if self.spaces_not_printed > 0 {
                        self.print_white_space(out, sys)?;
                    }
                    out.push(ch, sys, &self.cfg.program_name)?;
                    self.output_position += 1;
                }
            }
            if self.spaces_not_printed > 0 {
                self.print_white_space(out, sys)?;
            }
        }
        Ok(())
    }

    fn print_char(&mut self, c: u8, out: &mut StdoutBuf, sys: &mut dyn Sys) -> Result<(), i32> {
        if self.tabify_output {
            if c == b' ' {
                self.spaces_not_printed += 1;
                return Ok(());
            }
            if self.spaces_not_printed > 0 {
                self.print_white_space(out, sys)?;
            }
            if c < 0x20 || c >= 0x7f {
                if c == b'\x08' {
                    self.output_position -= 1;
                }
            } else {
                self.output_position += 1;
            }
        }
        out.push(c, sys, &self.cfg.program_name)
    }

    fn emit_col_char(&mut self, col_idx: usize, c: u8, out: &mut StdoutBuf, sys: &mut dyn Sys) -> Result<(), i32> {
        if self.cols[col_idx].is_stored {
            self.buff.push(c);
            Ok(())
        } else {
            self.print_char(c, out, sys)
        }
    }

    fn print_clump(&mut self, col_idx: usize, out: &mut StdoutBuf, sys: &mut dyn Sys) -> Result<(), i32> {
        if self.cols[col_idx].is_stored {
            self.buff.extend_from_slice(&self.clump_buff);
            return Ok(());
        }
        let n = self.clump_buff.len();
        for idx in 0..n {
            let b = self.clump_buff[idx];
            self.print_char(b, out, sys)?;
        }
        Ok(())
    }

    fn char_to_clump(&mut self, c: u8, sys: &mut dyn Sys) -> Result<(), i32> {
        self.clump_buff.clear();
        let mut chars_per_c = 8i32;
        if c == self.cfg.input_tab_char {
            chars_per_c = self.cfg.chars_per_input_tab;
        }
        let width: i32;
        if c == self.cfg.input_tab_char || c == b'\t' {
            width = tab_width(chars_per_c, self.input_position);
            if self.untabify_input {
                for _ in 0..width {
                    self.clump_buff.push(b' ');
                }
            } else {
                self.clump_buff.push(c);
            }
        } else if c < 0x20 || c >= 0x7f {
            if self.cfg.use_esc_sequence {
                width = 4;
                let oct = format!("\\{c:03o}");
                self.clump_buff.extend_from_slice(oct.as_bytes());
            } else if self.cfg.use_cntrl_prefix {
                if c < 0x80 {
                    width = 2;
                    self.clump_buff.push(b'^');
                    self.clump_buff.push(c ^ 0o100);
                } else {
                    width = 4;
                    let oct = format!("\\{c:03o}");
                    self.clump_buff.extend_from_slice(oct.as_bytes());
                }
            } else if c == b'\x08' {
                width = -1;
                self.clump_buff.push(c);
            } else {
                width = 0;
                self.clump_buff.push(c);
            }
        } else {
            width = 1;
            self.clump_buff.push(c);
        }

        if width < 0 && self.input_position == 0 {
            self.clump_buff.clear();
            self.input_position = 0;
        } else if width < 0 && self.input_position <= -width {
            self.input_position = 0;
        } else {
            match self.input_position.checked_add(width) {
                Some(next) => self.input_position = next,
                None => {
                    emit_stderr(
                        sys,
                        &format_error(&self.cfg.program_name, None, b"integer overflow"),
                    );
                    return Err(1);
                }
            }
        }
        Ok(())
    }

    fn print_header(&mut self, out: &mut StdoutBuf, sys: &mut dyn Sys) -> Result<(), i32> {
        self.output_position = 0;
        self.pad_across_to(self.cfg.chars_per_margin, out, sys)?;
        self.print_white_space(out, sys)?;
        if self.page_number == 0 {
            emit_stderr(
                sys,
                &format_error(&self.cfg.program_name, None, b"page number overflow"),
            );
            return Err(1);
        }
        let page_text = format!("Page {}", self.page_number);
        let available = (self.header_width_available - page_text.len() as i32).max(0) as usize;
        let lhs_spaces = available >> 1;
        let rhs_spaces = available - lhs_spaces;

        out.extend(b"\n\n", sys, &self.cfg.program_name)?;
        for _ in 0..self.cfg.chars_per_margin {
            out.push(b' ', sys, &self.cfg.program_name)?;
        }
        let dt = self.date_text.clone();
        out.extend(&dt, sys, &self.cfg.program_name)?;
        for _ in 0..lhs_spaces.max(1) {
            out.push(b' ', sys, &self.cfg.program_name)?;
        }
        let ft = self.file_text.clone();
        out.extend(&ft, sys, &self.cfg.program_name)?;
        for _ in 0..rhs_spaces.max(1) {
            out.push(b' ', sys, &self.cfg.program_name)?;
        }
        out.extend(page_text.as_bytes(), sys, &self.cfg.program_name)?;
        out.extend(b"\n\n\n", sys, &self.cfg.program_name)?;

        self.print_a_header = false;
        self.output_position = 0;
        Ok(())
    }

    fn add_line_number(&mut self, col_idx: usize, out: &mut StdoutBuf, sys: &mut dyn Sys) -> Result<(), i32> {
        let num_str = format!("{}", self.line_number);
        let num_bytes = num_str.as_bytes();
        let cpn = self.cfg.chars_per_number as usize;
        let (tail_start, pad_len) = if num_bytes.len() <= cpn {
            (0, cpn - num_bytes.len())
        } else {
            (num_bytes.len() - cpn, 0)
        };
        for _ in 0..pad_len {
            self.emit_col_char(col_idx, b' ', out, sys)?;
        }
        for &b in &num_bytes[tail_start..] {
            self.emit_col_char(col_idx, b, out, sys)?;
        }
        self.line_number = self.line_number.wrapping_add(1);

        if self.columns > 1 {
            if self.cfg.number_separator == b'\t' {
                let extra = self.number_width - self.cfg.chars_per_number;
                for _ in 0..extra {
                    self.emit_col_char(col_idx, b' ', out, sys)?;
                }
            } else {
                self.emit_col_char(col_idx, self.cfg.number_separator, out, sys)?;
            }
        } else {
            self.emit_col_char(col_idx, self.cfg.number_separator, out, sys)?;
            if self.cfg.number_separator == b'\t' {
                self.output_position = pos_after_tab(self.cfg.chars_per_output_tab, self.output_position);
            }
        }
        if self.truncate_lines && !self.parallel_files {
            self.input_position += self.number_width;
        }
        Ok(())
    }

    fn align_column(&mut self, col_idx: usize, out: &mut StdoutBuf, sys: &mut dyn Sys) -> Result<(), i32> {
        self.padding_not_printed = self.cols[col_idx].start_position;
        if self.col_sep_length < self.padding_not_printed {
            self.pad_across_to(self.padding_not_printed - self.col_sep_length, out, sys)?;
            self.padding_not_printed = ANYWHERE;
        }
        if self.use_col_separator {
            self.print_sep_string(out, sys)?;
        }
        if self.cols[col_idx].numbered {
            self.add_line_number(col_idx, out, sys)?;
        }
        Ok(())
    }

    fn read_rest_of_line(&mut self, col_idx: usize, sys: &mut dyn Sys) -> Result<(), i32> {
        loop {
            match self.read_stream_byte(col_idx, sys)? {
                Some(b'\n') => break,
                Some(b'\x0c') => {
                    if let Some(next) = self.read_stream_byte(col_idx, sys)? {
                        if next != b'\n' {
                            self.unget_stream_byte(col_idx, next);
                        }
                    }
                    if self.keep_ff {
                        self.print_a_ff = true;
                    }
                    self.hold_file(col_idx);
                    break;
                }
                None => {
                    self.close_file(col_idx, sys)?;
                    break;
                }
                Some(_) => {}
            }
        }
        Ok(())
    }

    fn read_line(&mut self, col_idx: usize, out: &mut StdoutBuf, sys: &mut dyn Sys) -> Result<bool, i32> {
        let mut c = self.read_stream_byte(col_idx, sys)?;
        let mut last_input_position = self.input_position;
        if c == Some(b'\x0c') && self.cols[col_idx].full_page_printed {
            c = self.read_stream_byte(col_idx, sys)?;
            if c == Some(b'\n') {
                c = self.read_stream_byte(col_idx, sys)?;
            }
        }
        self.cols[col_idx].full_page_printed = false;

        match c {
            Some(b'\x0c') => {
                if let Some(next) = self.read_stream_byte(col_idx, sys)? {
                    if next != b'\n' {
                        self.unget_stream_byte(col_idx, next);
                    }
                }
                self.ff_only = true;
                if self.print_a_header && !self.storing_columns {
                    self.pad_vertically = true;
                    self.print_header(out, sys)?;
                } else if self.keep_ff {
                    self.print_a_ff = true;
                }
                self.hold_file(col_idx);
                return Ok(true);
            }
            None => {
                self.close_file(col_idx, sys)?;
                return Ok(true);
            }
            Some(b'\n') => {}
            Some(ch) => {
                self.char_to_clump(ch, sys)?;
            }
        }

        if self.truncate_lines && self.input_position > self.chars_per_column {
            self.input_position = last_input_position;
            return Ok(false);
        }

        if !self.cols[col_idx].is_stored {
            self.pad_vertically = true;
            if self.print_a_header && !self.storing_columns {
                self.print_header(out, sys)?;
            }
            if self.parallel_files && self.align_empty_cols {
                let k = self.separators_not_printed;
                self.separators_not_printed = 0;
                for j in 0..(k as usize) {
                    self.align_column(j, out, sys)?;
                    self.separators_not_printed += 1;
                }
                self.padding_not_printed = self.cols[col_idx].start_position;
                self.spaces_not_printed = if self.truncate_lines {
                    self.chars_per_column
                } else {
                    0
                };
                self.align_empty_cols = false;
            }
            if self.col_sep_length < self.padding_not_printed {
                self.pad_across_to(self.padding_not_printed - self.col_sep_length, out, sys)?;
                self.padding_not_printed = ANYWHERE;
            }
            if self.use_col_separator {
                self.print_sep_string(out, sys)?;
            }
        }

        if self.cols[col_idx].numbered {
            self.add_line_number(col_idx, out, sys)?;
        }
        self.empty_line = false;
        if c == Some(b'\n') {
            return Ok(true);
        }

        self.print_clump(col_idx, out, sys)?;

        loop {
            match self.read_stream_byte(col_idx, sys)? {
                Some(b'\n') => return Ok(true),
                Some(b'\x0c') => {
                    if let Some(next) = self.read_stream_byte(col_idx, sys)? {
                        if next != b'\n' {
                            self.unget_stream_byte(col_idx, next);
                        }
                    }
                    if self.keep_ff {
                        self.print_a_ff = true;
                    }
                    self.hold_file(col_idx);
                    return Ok(true);
                }
                None => {
                    self.close_file(col_idx, sys)?;
                    return Ok(true);
                }
                Some(ch) => {
                    last_input_position = self.input_position;
                    self.char_to_clump(ch, sys)?;
                    if self.truncate_lines && self.input_position > self.chars_per_column {
                        self.input_position = last_input_position;
                        return Ok(false);
                    }
                    self.print_clump(col_idx, out, sys)?;
                }
            }
        }
    }

    fn store_columns(&mut self, out: &mut StdoutBuf, sys: &mut dyn Sys) -> Result<(), i32> {
        self.buff.clear();
        self.line_vector.clear();
        self.end_vector.clear();
        let mut line = 0usize;
        let mut buff_start = 0usize;
        let last_col = if self.balance_columns {
            self.columns as usize
        } else {
            (self.columns - 1) as usize
        };
        for c in &mut self.cols[..last_col] {
            c.lines_stored = 0;
        }
        for i in 0..last_col {
            if self.files_ready_to_read == 0 {
                break;
            }
            self.cols[i].current_line = line;
            for _ in 0..self.lines_per_body {
                if self.files_ready_to_read == 0 {
                    break;
                }
                if self.cols[i].status == ColStatus::Open {
                    self.input_position = 0;
                    if !self.read_line(i, out, sys)? {
                        self.read_rest_of_line(i, sys)?;
                    }
                    if self.cols[i].status == ColStatus::Open || buff_start != self.buff.len() {
                        self.cols[i].lines_stored += 1;
                        self.line_vector.push(buff_start);
                        self.end_vector.push(self.input_position);
                        line += 1;
                        buff_start = self.buff.len();
                    }
                }
            }
        }
        self.line_vector.push(buff_start);

        if self.balance_columns {
            let ncols = self.columns as usize;
            let mut first_line = 0usize;
            for (i, p) in self.cols.iter_mut().enumerate() {
                let mut lines = line / ncols;
                if i < line % ncols {
                    lines += 1;
                }
                p.lines_stored = lines;
                p.current_line = first_line;
                first_line += lines;
            }
        }
        Ok(())
    }

    fn init_page(&mut self, out: &mut StdoutBuf, sys: &mut dyn Sys) -> Result<(), i32> {
        if self.storing_columns {
            self.store_columns(out, sys)?;
            let ncols = self.cols.len();
            for j in 0..ncols.saturating_sub(1) {
                self.cols[j].lines_to_print = self.cols[j].lines_stored as i32;
            }
            if let Some(last) = self.cols.last_mut() {
                if self.balance_columns {
                    last.lines_to_print = last.lines_stored as i32;
                } else if last.status == ColStatus::Open {
                    last.lines_to_print = self.lines_per_body;
                } else {
                    last.lines_to_print = 0;
                }
            }
        } else {
            for p in &mut self.cols {
                p.lines_to_print = if p.status == ColStatus::Open {
                    self.lines_per_body
                } else {
                    0
                };
            }
        }
        Ok(())
    }

    fn print_stored(&mut self, col_idx: usize, out: &mut StdoutBuf, sys: &mut dyn Sys) -> Result<bool, i32> {
        let line = self.cols[col_idx].current_line;
        self.cols[col_idx].current_line += 1;
        self.pad_vertically = true;
        if self.print_a_header {
            self.print_header(out, sys)?;
        }
        if self.cols[col_idx].status == ColStatus::FfFound {
            for q in &mut self.cols {
                q.status = ColStatus::OnHold;
            }
            if self.cols[0].lines_to_print <= 0 {
                if !self.extremities {
                    self.pad_vertically = false;
                }
                return Ok(true);
            }
        }

        if self.col_sep_length < self.padding_not_printed {
            self.pad_across_to(self.padding_not_printed - self.col_sep_length, out, sys)?;
            self.padding_not_printed = ANYWHERE;
        }
        if self.use_col_separator {
            self.print_sep_string(out, sys)?;
        }
        let first = self.line_vector[line];
        let last = self.line_vector[line + 1];
        for idx in first..last {
            let b = self.buff[idx];
            self.print_char(b, out, sys)?;
        }
        if self.spaces_not_printed == 0 {
            self.output_position = self.cols[col_idx].start_position + self.end_vector[line];
            if self.cols[col_idx].start_position - self.col_sep_length == self.cfg.chars_per_margin {
                self.output_position -= self.col_sep_length;
            }
        }
        Ok(true)
    }

    fn pad_down(&mut self, lines: i32, out: &mut StdoutBuf, sys: &mut dyn Sys) -> Result<(), i32> {
        if self.cfg.use_form_feed {
            out.push(b'\x0c', sys, &self.cfg.program_name)?;
        } else {
            for _ in 0..lines {
                out.push(b'\n', sys, &self.cfg.program_name)?;
            }
        }
        Ok(())
    }

    fn print_page(&mut self, out: &mut StdoutBuf, sys: &mut dyn Sys) -> Result<bool, i32> {
        const LINES_PER_FOOTER: i32 = 5;
        self.init_page(out, sys)?;
        if self.cols_ready_to_print() == 0 {
            return Ok(false);
        }
        if self.extremities {
            self.print_a_header = true;
        }
        if self.cfg.pause && sys.is_tty(1) {
            emit_stderr(sys, b"\x07");
        }
        self.pad_vertically = false;
        let mut pv = false;
        let mut lines_left_on_page = self.lines_per_body * if self.cfg.double_space { 2 } else { 1 };

        while lines_left_on_page > 0 && self.cols_ready_to_print() > 0 {
            self.output_position = 0;
            self.spaces_not_printed = 0;
            self.separators_not_printed = 0;
            self.pad_vertically = false;
            self.align_empty_cols = false;
            self.empty_line = true;

            for j in 0..self.cols.len() {
                self.input_position = 0;
                if self.cols[j].lines_to_print > 0 || self.cols[j].status == ColStatus::FfFound {
                    self.ff_only = false;
                    self.padding_not_printed = self.cols[j].start_position;
                    let ok_line = if self.cols[j].is_stored {
                        self.print_stored(j, out, sys)?
                    } else {
                        self.read_line(j, out, sys)?
                    };
                    if !ok_line {
                        self.read_rest_of_line(j, sys)?;
                    }
                    pv |= self.pad_vertically;
                    self.cols[j].lines_to_print -= 1;
                    if self.cols[j].lines_to_print <= 0 && self.cols_ready_to_print() == 0 {
                        break;
                    }
                    if self.parallel_files && self.cols[j].status != ColStatus::Open {
                        if self.empty_line {
                            self.align_empty_cols = true;
                        } else if self.cols[j].status == ColStatus::Closed
                            || (self.cols[j].status == ColStatus::OnHold && self.ff_only)
                        {
                            self.align_column(j, out, sys)?;
                        }
                    }
                } else if self.parallel_files {
                    if self.empty_line {
                        self.align_empty_cols = true;
                    } else {
                        self.align_column(j, out, sys)?;
                    }
                }
                if self.use_col_separator {
                    self.separators_not_printed += 1;
                }
            }

            if self.pad_vertically {
                out.push(b'\n', sys, &self.cfg.program_name)?;
                lines_left_on_page -= 1;
            }
            if self.cols_ready_to_print() == 0 && !self.extremities {
                break;
            }
            if self.cfg.double_space && pv {
                out.push(b'\n', sys, &self.cfg.program_name)?;
                lines_left_on_page -= 1;
            }
        }

        if lines_left_on_page == 0 {
            for p in &mut self.cols {
                if p.status == ColStatus::Open {
                    p.full_page_printed = true;
                }
            }
        }
        self.pad_vertically = pv;
        if self.pad_vertically && self.extremities {
            self.pad_down(lines_left_on_page + LINES_PER_FOOTER, out, sys)?;
        } else if self.keep_ff && self.print_a_ff {
            out.push(b'\x0c', sys, &self.cfg.program_name)?;
            self.print_a_ff = false;
        }
        if self.cfg.last_page_number < self.page_number + 1 {
            self.page_number += 1;
            return Ok(false);
        }
        self.page_number += 1;
        self.reset_status();
        Ok(true)
    }

    fn skip_read(&mut self, col_idx: usize, col_number: i32, sys: &mut dyn Sys) -> Result<(), i32> {
        let mut single_ff = false;
        let mut c = self.read_stream_byte(col_idx, sys)?;
        if c == Some(b'\x0c') && self.cols[col_idx].full_page_printed {
            c = self.read_stream_byte(col_idx, sys)?;
            if c == Some(b'\n') {
                c = self.read_stream_byte(col_idx, sys)?;
            }
        }
        self.cols[col_idx].full_page_printed = false;
        if c == Some(b'\x0c') {
            single_ff = true;
        }
        if self.last_line {
            self.cols[col_idx].full_page_printed = true;
        }
        loop {
            match c {
                Some(b'\n') => break,
                Some(b'\x0c') => {
                    if self.last_line {
                        if !self.parallel_files {
                            for q in &mut self.cols {
                                q.full_page_printed = false;
                            }
                        } else {
                            self.cols[col_idx].full_page_printed = false;
                        }
                    }
                    if let Some(next) = self.read_stream_byte(col_idx, sys)? {
                        if next != b'\n' {
                            self.unget_stream_byte(col_idx, next);
                        }
                    }
                    self.hold_file(col_idx);
                    break;
                }
                None => {
                    self.close_file(col_idx, sys)?;
                    break;
                }
                Some(_) => {
                    c = self.read_stream_byte(col_idx, sys)?;
                }
            }
        }
        if self.cfg.skip_count && (!self.parallel_files || col_number == 1) && !single_ff {
            self.line_count = self.line_count.wrapping_add(1);
        }
        Ok(())
    }

    fn skip_to_page(&mut self, page: u64, sys: &mut dyn Sys) -> Result<bool, i32> {
        for n in 1..page {
            for _ in 1..self.lines_per_body {
                for j in 0..self.cols.len() {
                    if self.cols[j].status == ColStatus::Open {
                        self.skip_read(j, (j + 1) as i32, sys)?;
                    }
                }
            }
            self.last_line = true;
            for j in 0..self.cols.len() {
                if self.cols[j].status == ColStatus::Open {
                    self.skip_read(j, (j + 1) as i32, sys)?;
                }
            }
            if self.storing_columns {
                for q in &mut self.cols {
                    if q.status != ColStatus::Closed {
                        q.status = ColStatus::OnHold;
                    }
                }
            }
            self.reset_status();
            self.last_line = false;
            if self.files_ready_to_read < 1 {
                let msg = format!("starting page number {page} exceeds page count {n}");
                emit_stderr(sys, &format_error(&self.cfg.program_name, None, msg.as_bytes()));
                break;
            }
        }
        Ok(self.files_ready_to_read > 0)
    }

    fn run_files(&mut self, files: &[&[u8]], out: &mut StdoutBuf, sys: &mut dyn Sys) -> Result<bool, i32> {
        self.init_parameters(files.len(), sys)?;
        if !self.init_fps(files, sys) {
            return Ok(self.failed_opens);
        }
        if self.cfg.first_page_number > 1 {
            if !self.skip_to_page(self.cfg.first_page_number, sys)? {
                return Ok(self.failed_opens);
            }
            self.page_number = self.cfg.first_page_number;
        } else {
            self.page_number = 1;
        }
        self.init_funcs();
        self.line_number = self.line_count;
        while self.print_page(out, sys)? {}
        for s in &mut self.streams {
            let _ = s.close(sys);
        }
        Ok(self.failed_opens)
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let _ = SPECS;
    let locale = current_locale(sys);

    let (opt_args, trailing_args): (&[&[u8]], &[&[u8]]) =
        if let Some(dd) = args.iter().position(|&a| a == b"--") {
            (&args[..dd], &args[dd + 1..])
        } else {
            (args, &[])
        };

    let parsed = match parse_getopt_long(
        program_name,
        opt_args,
        &EXTRA_SPECS,
        GetoptMode::Permute,
        false,
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let mut first_page_number: u64 = 0;
    let mut last_page_number: u64 = u64::MAX;
    let mut explicit_columns = false;
    let mut columns_opt: i32 = 1;
    let mut col_digits: Vec<u8> = Vec::new();
    let mut digit_run = false;

    let mut print_across = false;
    let mut balance_columns = false;
    let mut use_cntrl_prefix = false;
    let mut use_esc_sequence = false;
    let mut double_space = false;
    let mut date_format: Option<Vec<u8>> = None;
    let mut untabify_input = false;
    let mut input_tab_char = b'\t';
    let mut chars_per_input_tab = 8i32;
    let mut use_form_feed = false;
    let mut custom_header: Option<Vec<u8>> = None;
    let mut tabify_output = false;
    let mut output_tab_char = b'\t';
    let mut chars_per_output_tab = 8i32;
    let mut join_lines = false;
    let mut lines_per_page = 66i32;
    let mut parallel_files = false;
    let mut numbered_lines = false;
    let mut number_separator = b'\t';
    let mut chars_per_number = 5i32;
    let mut skip_count = true;
    let mut start_line_num = 1i32;
    let mut chars_per_margin = 0i32;
    let mut pause = false;
    let mut ignore_failed_opens = false;
    let mut old_options = false;
    let mut old_w = false;
    let mut old_s = false;
    let mut use_col_separator = false;
    let mut col_sep_string: Vec<u8> = Vec::new();
    let mut extremities = true;
    let mut keep_ff = false;
    let mut chars_per_line = 72i32;
    let mut truncate_lines = false;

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
                let text = format_version("pr", &["Pete TerMaat", "Roland Huebner"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            OptEvent::Option { val, arg } => {
                if (DIGIT_BASE..DIGIT_BASE + 10).contains(&val) {
                    if !digit_run {
                        col_digits.clear();
                        digit_run = true;
                    }
                    col_digits.push(b'0' + (val - DIGIT_BASE) as u8);
                    continue;
                }
                digit_run = false;
                match val {
                    PAGES_VAL => {
                        let Some(s) = arg else {
                            emit_stderr(
                                sys,
                                &format_error(
                                    program_name,
                                    None,
                                    b"'--pages=FIRST_PAGE[:LAST_PAGE]' missing argument",
                                ),
                            );
                            return 1;
                        };
                        match first_last_page(
                            program_name,
                            true,
                            s,
                            &mut first_page_number,
                            &mut last_page_number,
                            locale,
                            sys,
                        ) {
                            Ok(true) => {}
                            Ok(false) => {
                                let mut msg = Vec::from(&b"invalid page range "[..]);
                                msg.extend_from_slice(&quote_locale(s, locale));
                                emit_stderr(sys, &format_error(program_name, None, &msg));
                                return 1;
                            }
                            Err(code) => return code,
                        }
                    }
                    COLUMNS_VAL => {
                        let s = arg.unwrap_or_default();
                        match getoptnum(program_name, s, 1, b"invalid number of columns", locale, sys) {
                            Ok(c) => {
                                columns_opt = c;
                                explicit_columns = true;
                                col_digits.clear();
                            }
                            Err(code) => return code,
                        }
                    }
                    x if x == b'a' as i32 => print_across = true,
                    x if x == b'b' as i32 => balance_columns = true,
                    x if x == b'c' as i32 => use_cntrl_prefix = true,
                    x if x == b'd' as i32 => double_space = true,
                    x if x == b'D' as i32 => date_format = Some(arg.unwrap_or_default().to_vec()),
                    x if x == b'e' as i32 => {
                        if let Some(s) = arg {
                            if let Err(code) = getoptarg(
                                program_name,
                                b'e',
                                s,
                                &mut input_tab_char,
                                &mut chars_per_input_tab,
                                locale,
                                sys,
                            ) {
                                return code;
                            }
                        }
                        untabify_input = true;
                    }
                    x if x == b'f' as i32 => use_form_feed = true,
                    x if x == b'h' as i32 => custom_header = Some(arg.unwrap_or_default().to_vec()),
                    x if x == b'i' as i32 => {
                        if let Some(s) = arg {
                            if let Err(code) = getoptarg(
                                program_name,
                                b'i',
                                s,
                                &mut output_tab_char,
                                &mut chars_per_output_tab,
                                locale,
                                sys,
                            ) {
                                return code;
                            }
                        }
                        tabify_output = true;
                    }
                    x if x == b'J' as i32 => join_lines = true,
                    x if x == b'l' as i32 => {
                        let s = arg.unwrap_or_default();
                        match getoptnum(
                            program_name,
                            s,
                            1,
                            b"'-l PAGE_LENGTH' invalid number of lines",
                            locale,
                            sys,
                        ) {
                            Ok(v) => lines_per_page = v,
                            Err(code) => return code,
                        }
                    }
                    x if x == b'm' as i32 => parallel_files = true,
                    x if x == b'n' as i32 => {
                        numbered_lines = true;
                        if let Some(s) = arg {
                            if let Err(code) = getoptarg(
                                program_name,
                                b'n',
                                s,
                                &mut number_separator,
                                &mut chars_per_number,
                                locale,
                                sys,
                            ) {
                                return code;
                            }
                        }
                    }
                    x if x == b'N' as i32 => {
                        skip_count = false;
                        let s = arg.unwrap_or_default();
                        match getoptnum(
                            program_name,
                            s,
                            i32::MIN,
                            b"'-N NUMBER' invalid starting line number",
                            locale,
                            sys,
                        ) {
                            Ok(v) => start_line_num = v,
                            Err(code) => return code,
                        }
                    }
                    x if x == b'o' as i32 => {
                        let s = arg.unwrap_or_default();
                        match getoptnum(
                            program_name,
                            s,
                            0,
                            b"'-o MARGIN' invalid line offset",
                            locale,
                            sys,
                        ) {
                            Ok(v) => chars_per_margin = v,
                            Err(code) => return code,
                        }
                    }
                    x if x == b'p' as i32 => pause = true,
                    x if x == b'r' as i32 => ignore_failed_opens = true,
                    x if x == b's' as i32 => {
                        old_options = true;
                        old_s = true;
                        if !use_col_separator {
                            if let Some(s) = arg {
                                col_sep_string = s.to_vec();
                            }
                        }
                    }
                    x if x == b'S' as i32 => {
                        old_s = false;
                        col_sep_string.clear();
                        use_col_separator = true;
                        if let Some(s) = arg {
                            col_sep_string = s.to_vec();
                        }
                    }
                    x if x == b't' as i32 => {
                        extremities = false;
                        keep_ff = true;
                    }
                    x if x == b'T' as i32 => {
                        extremities = false;
                        keep_ff = false;
                    }
                    x if x == b'v' as i32 => use_esc_sequence = true,
                    x if x == b'w' as i32 => {
                        old_options = true;
                        old_w = true;
                        let s = arg.unwrap_or_default();
                        match getoptnum(
                            program_name,
                            s,
                            1,
                            b"'-w PAGE_WIDTH' invalid number of characters",
                            locale,
                            sys,
                        ) {
                            Ok(tmp_cpl) => {
                                if !truncate_lines {
                                    chars_per_line = tmp_cpl;
                                }
                            }
                            Err(code) => return code,
                        }
                    }
                    x if x == b'W' as i32 => {
                        old_w = false;
                        truncate_lines = true;
                        let s = arg.unwrap_or_default();
                        match getoptnum(
                            program_name,
                            s,
                            1,
                            b"'-W PAGE_WIDTH' invalid number of characters",
                            locale,
                            sys,
                        ) {
                            Ok(v) => chars_per_line = v,
                            Err(code) => return code,
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    if !col_digits.is_empty() {
        match getoptnum(program_name, &col_digits, 1, b"invalid number of columns", locale, sys) {
            Ok(c) => {
                columns_opt = c;
                explicit_columns = true;
            }
            Err(code) => return code,
        }
    }

    let mut file_names: Vec<&[u8]> = Vec::new();
    for &op in &parsed.operands {
        if first_page_number == 0 && op.starts_with(b"+") {
            match first_last_page(
                program_name,
                false,
                &op[1..],
                &mut first_page_number,
                &mut last_page_number,
                locale,
                sys,
            ) {
                Ok(true) => continue,
                Ok(false) => {}
                Err(code) => return code,
            }
        }
        file_names.push(op);
    }
    file_names.extend_from_slice(trailing_args);

    if first_page_number == 0 {
        first_page_number = 1;
    }

    if parallel_files && explicit_columns {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"cannot specify number of columns when printing in parallel",
            ),
        );
        return 1;
    }
    if parallel_files && print_across {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"cannot specify both printing across and printing in parallel",
            ),
        );
        return 1;
    }

    if old_options {
        if old_w {
            if parallel_files || explicit_columns {
                truncate_lines = true;
                if old_s {
                    use_col_separator = true;
                }
            } else {
                join_lines = true;
            }
        } else if !use_col_separator && old_s && (parallel_files || explicit_columns) {
            if !truncate_lines {
                join_lines = true;
                if !col_sep_string.is_empty() {
                    use_col_separator = true;
                }
            } else {
                use_col_separator = true;
            }
        }
    }

    let eff_date_format = date_format.unwrap_or_else(|| {
        if is_posixly_correct(sys) && locale == LocaleKind::Posix {
            b"%b %e %H:%M %Y".to_vec()
        } else {
            b"%Y-%m-%d %H:%M".to_vec()
        }
    });

    let cached_now = sys.clock_realtime_timespec().unwrap_or((0, 0));
    let mut out = StdoutBuf::new(sys);
    let mut any_failed_opens = false;

    let make_cfg = || PrConfig {
        program_name: program_name.to_vec(),
        locale,
        first_page_number,
        last_page_number,
        columns_opt,
        print_across,
        balance_columns,
        use_cntrl_prefix,
        use_esc_sequence,
        double_space,
        date_format: eff_date_format.clone(),
        untabify_input,
        input_tab_char,
        chars_per_input_tab,
        use_form_feed,
        custom_header: custom_header.clone(),
        tabify_output,
        output_tab_char,
        chars_per_output_tab,
        join_lines,
        lines_per_page,
        parallel_files,
        numbered_lines,
        number_separator,
        chars_per_number,
        skip_count,
        start_line_num,
        chars_per_margin,
        pause,
        ignore_failed_opens,
        use_col_separator,
        col_sep_string: col_sep_string.clone(),
        extremities,
        keep_ff,
        chars_per_line,
        truncate_lines,
        cached_now,
    };

    if file_names.is_empty() {
        let mut run_state = PrRun::new(make_cfg());
        match run_state.run_files(&[], &mut out, sys) {
            Ok(failed) => any_failed_opens |= failed,
            Err(code) => return code,
        }
    } else if parallel_files {
        let mut run_state = PrRun::new(make_cfg());
        match run_state.run_files(&file_names, &mut out, sys) {
            Ok(failed) => any_failed_opens |= failed,
            Err(code) => return code,
        }
    } else {
        for &f in &file_names {
            let mut run_state = PrRun::new(make_cfg());
            match run_state.run_files(&[f], &mut out, sys) {
                Ok(failed) => any_failed_opens |= failed,
                Err(code) => return code,
            }
        }
    }

    if let Err(code) = out.flush(sys, program_name) {
        return code;
    }
    i32::from(any_failed_opens)
}
