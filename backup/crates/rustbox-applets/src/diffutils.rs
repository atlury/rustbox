// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use core::cmp::Ordering;
use rustbox_core::diag::append_strerror;
use rustbox_core::fnmatch_glob::fnmatch_noflags;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::mcel::decode_utf8_char;
use rustbox_core::quote::{QuotingStyle, quote_locale, quote_with_style};
use rustbox_core::regex_bre::{CompiledRegex, RegexSyntax, compile_regex};
use rustbox_core::size::parse_unsigned_with_suffix;
use rustbox_core::text_diff::{
    DiffHunk, ascii_fold_lower, cmp_octal_hi, cmp_octal_lo, cmp_octal_mid, diff_by,
    diff_change_hunks, diff_merge_status, split_lines_no_eol,
};
use rustbox_core::tz_datetime::{TzRule, load_tz_rule};
use rustbox_core::utmp::{MONTH_ABBR, unix_to_ymd_hms_utc};
use rustbox_core::wc_core::unicode_char_width;
use rustbox_sys::{FileStat, Sys};

use crate::common::{current_locale, emit_stderr, finish_stdout, is_posixly_correct, write_stdout_checked};

fn parse_size(s: &[u8]) -> Result<u128, ()> {
    parse_unsigned_with_suffix(s, b"bkKMGTPEZY", false).map_err(|_| ())
}

fn parse_cmp_size(s: &[u8]) -> Result<Option<u64>, ()> {
    if !s.is_empty() && s.iter().all(|b| b.is_ascii_digit()) {
        if let Ok(v) = core::str::from_utf8(s).unwrap_or("").parse::<u64>() {
            return Ok(Some(v));
        }
        return Ok(None);
    }
    match parse_size(s) {
        Ok(v) if v <= u64::MAX as u128 => Ok(Some(v as u64)),
        Ok(_) => Ok(None),
        Err(()) => Err(()),
    }
}

fn cmp_close_fds(sys: &mut dyn Sys, fd1: Option<i32>, fd2: Option<i32>) {
    if let Some(fd) = fd1 {
        let _ = sys.close_fd(fd);
    }
    if let Some(fd) = fd2 {
        let _ = sys.close_fd(fd);
    }
}

fn cmp_skip_bytes(sys: &mut dyn Sys, fd_opt: Option<i32>, st_opt: Option<&FileStat>, skip: u64) {
    if skip == 0 {
        return;
    }
    if let Some(fd) = fd_opt {
        if let Some(st) = st_opt {
            if (st.mode & 0o170000) == 0o100000 && st.size >= 0 {
                let target = (skip as u128).min(st.size as u128) as i64;
                if sys.lseek_set(fd, target).is_ok() {
                    return;
                }
            }
        }
    }
    let mut rem = skip;
    let mut scratch = [0u8; 8192];
    while rem > 0 {
        let want = (rem.min(scratch.len() as u64)) as usize;
        let got = match fd_opt {
            Some(fd) => sys.read_fd(fd, &mut scratch[..want]),
            None => sys.read_stdin(&mut scratch[..want]),
        };
        match got {
            Ok(0) | Err(_) => break,
            Ok(n) => rem -= n as u64,
        }
    }
}

fn cmp_read_chunk(sys: &mut dyn Sys, fd_opt: Option<i32>, buf: &mut [u8]) -> usize {
    let mut filled = 0usize;
    while filled < buf.len() {
        let res = match fd_opt {
            Some(fd) => sys.read_fd(fd, &mut buf[filled..]),
            None => sys.read_stdin(&mut buf[filled..]),
        };
        match res {
            Ok(0) | Err(_) => break,
            Ok(n) => filled += n,
        }
    }
    filled
}

const CMP_VERSION: &[u8] = b"cmp (rustbox) 3.12\n";

const CMP_HELP_TAIL: &[u8] = b"\
 [OPTION]... FILE1 [FILE2 [SKIP1 [SKIP2]]]
Compare two files byte by byte.

  -b, --print-bytes          print differing bytes
  -i, --ignore-initial=SKIP[:SKIP2]  skip initial bytes
  -l, --verbose              output byte numbers and differing byte values
  -n, --bytes=LIMIT          compare at most LIMIT bytes
  -s, --quiet, --silent      suppress all normal output
      --help                 display this help and exit
  -v, --version              output version information and exit
";

const DIFF_VERSION: &[u8] = b"diff (rustbox) 3.12\n";

const DIFF_HELP_TAIL: &[u8] = b"\
 [OPTION]... FILES
Compare FILES line by line.

      --normal                  output a normal diff (the default)
  -q, --brief                   report only when files differ
  -s, --report-identical-files  report when two files are the same
  -c, -C NUM, --context[=NUM]   output NUM (default 3) lines of copied context
  -u, -U NUM, --unified[=NUM]   output NUM (default 3) lines of unified context
  -p, --show-c-function         show which C function each change is in
  -F, --show-function-line=RE   show the most recent line matching RE
  -L, --label LABEL             use LABEL instead of file name and timestamp
  -t, --expand-tabs             expand tabs to spaces in output
  -T, --initial-tab             make tabs line up by prepending a tab
      --tabsize=NUM             tab stops every NUM (default 8) print columns
      --suppress-blank-empty    suppress space or tab before empty output lines
  -r, --recursive               recursively compare any subdirectories found
      --no-dereference          don't follow symbolic links
  -N, --new-file                treat absent files as empty
      --unidirectional-new-file treat absent first files as empty
  -x, --exclude=PAT             exclude files that match PAT
  -X, --exclude-from=FILE       exclude files that match any pattern in FILE
  -S, --starting-file=FILE      start with FILE when comparing directories
      --from-file=FILE1         compare FILE1 to all operands
      --to-file=FILE2           compare all operands to FILE2
  -i, --ignore-case             ignore case differences in file contents
  -E, --ignore-tab-expansion    ignore changes due to tab expansion
  -Z, --ignore-trailing-space   ignore white space at line end
  -b, --ignore-space-change     ignore changes in the amount of white space
  -w, --ignore-all-space        ignore all white space
  -B, --ignore-blank-lines      ignore changes where lines are all blank
  -I, --ignore-matching-lines=RE  ignore changes where all lines match RE
  -a, --text                    treat all files as text
      --strip-trailing-cr       strip trailing carriage return on input
  -d, --minimal                 try hard to find a smaller set of changes
      --color[=WHEN]            color output ('never', 'always', or 'auto')
      --help                    display this help and exit
  -v, --version                 output version information and exit
";

const WD_ABBR: [&[u8; 3]; 7] = [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];

fn emit_diffutils_getopt_err(sys: &mut dyn Sys, prog: &[u8], raw: &[u8]) {
    let needle = b"\nTry '";
    if let Some(pos) = raw.windows(needle.len()).position(|w| w == needle) {
        let mut msg = Vec::new();
        push_bytes!(msg, &raw[..=pos], prog, b": ", &raw[pos + 1..]);
        emit_stderr(sys, &msg);
    } else {
        emit_stderr(sys, raw);
    }
}

fn emit_missing_operand(sys: &mut dyn Sys, prog: &[u8]) -> i32 {
    let mut msg = Vec::new();
    push_bytes!(msg,
        prog, b": missing operand\n", prog, b": Try '", prog, b" --help' for more information.\n"
    );
    emit_stderr(sys, &msg);
    2
}

fn emit_path_errno(sys: &mut dyn Sys, prog: &[u8], path: &[u8], errno: i32) {
    let mut msg = Vec::new();
    push_bytes!(msg, prog, b": ", path, b": ");
    append_strerror(&mut msg, errno);
    msg.push(b'\n');
    emit_stderr(sys, &msg);
}

use crate::common::read_stdin_lossy as read_stdin_all;

fn format_octal_padded(b: u8) -> [u8; 3] {
    let hi = cmp_octal_hi(b);
    let mid = cmp_octal_mid(b);
    let lo = cmp_octal_lo(b);
    let d0 = if hi == 0 { b' ' } else { b'0' + hi };
    let d1 = if hi == 0 && mid == 0 { b' ' } else { b'0' + mid };
    [d0, d1, b'0' + lo]
}

fn format_cmp_byte_char(b: u8) -> Vec<u8> {
    if b == 0x7f {
        b"^?".to_vec()
    } else if b < 0x20 {
        alloc::vec![b'^', b + 0x40]
    } else if b < 0x7f {
        alloc::vec![b]
    } else {
        let low = b & 0x7f;
        let mut out = b"M-".to_vec();
        out.extend_from_slice(&format_cmp_byte_char(low));
        out
    }
}

pub fn run_cmp(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const SPECS: &[OptSpec<'static>] = &[
        OptSpec::flag("print-bytes", b'b'),
        OptSpec::flag("print-chars", b'c'),
        OptSpec::req("ignore-initial", b'i'),
        OptSpec::flag("verbose", b'l'),
        OptSpec::req("bytes", b'n'),
        OptSpec::flag("quiet", b's'),
        OptSpec::long_flag("silent", b's' as i32),
        OptSpec::flag("version", b'v'),
    ];

    let mut print_bytes = false;
    let mut verbose = false;
    let mut quiet = false;
    let mut skip1: u64 = 0;
    let mut skip2: u64 = 0;
    let mut limit: Option<u64> = None;

    let parsed = match parse_getopt_long(
        program_name,
        args,
        SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_diffutils_getopt_err(sys, program_name, &err.stderr);
            return 2;
        }
    };

    for ev in parsed.events {
        match ev {
            OptEvent::Option { val, .. } if val == b'b' as i32 || val == b'c' as i32 => {
                print_bytes = true
            }
            OptEvent::Option { val, .. } if val == b'l' as i32 => {
                if quiet {
                    let mut msg = Vec::new();
                    push_bytes!(msg,
                        program_name, b": options -l and -s are incompatible\n", program_name,
                        b": Try '", program_name, b" --help' for more information.\n"
                    );
                    emit_stderr(sys, &msg);
                    return 2;
                }
                verbose = true;
            }
            OptEvent::Option { val, .. } if val == b's' as i32 => {
                if verbose {
                    let mut msg = Vec::new();
                    push_bytes!(msg,
                        program_name, b": options -l and -s are incompatible\n", program_name,
                        b": Try '", program_name, b" --help' for more information.\n"
                    );
                    emit_stderr(sys, &msg);
                    return 2;
                }
                quiet = true;
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'i' as i32 => {
                if let Some(colon) = a.iter().position(|&b| b == b':') {
                    skip1 = parse_cmp_size(&a[..colon]).ok().flatten().unwrap_or(u64::MAX);
                    skip2 = parse_cmp_size(&a[colon + 1..]).ok().flatten().unwrap_or(u64::MAX);
                } else {
                    let s = parse_cmp_size(a).ok().flatten().unwrap_or(u64::MAX);
                    skip1 = s;
                    skip2 = s;
                }
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'n' as i32 => {
                limit = match parse_cmp_size(a) {
                    Ok(v) => v,
                    Err(()) => Some(0),
                };
            }
            OptEvent::Option { val, .. } if val == b'v' as i32 => {
                return match write_stdout_checked(sys, program_name, CMP_VERSION, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Version => {
                return match write_stdout_checked(sys, program_name, CMP_VERSION, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Help => {
                let mut msg = Vec::new();
                push_bytes!(msg, b"Usage: ", program_name, b' ', CMP_HELP_TAIL);
                return match write_stdout_checked(sys, program_name, &msg, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            _ => {}
        }
    }
    let operands = parsed.operands;

    if operands.is_empty() || operands.len() > 4 {
        return emit_missing_operand(sys, program_name);
    }

    let f1 = operands[0];
    let f2 = operands.get(1).copied().unwrap_or(b"-");
    if let Some(s1) = operands.get(2) {
        skip1 = parse_cmp_size(s1).ok().flatten().unwrap_or(u64::MAX);
    }
    if let Some(s2) = operands.get(3) {
        skip2 = parse_cmp_size(s2).ok().flatten().unwrap_or(u64::MAX);
    }

    let fd1 = if f1 == b"-" {
        None
    } else {
        match sys.open_file_read(f1) {
            Ok(fd) => Some(fd),
            Err(e) => {
                if !quiet {
                    emit_path_errno(sys, program_name, f1, e);
                }
                return 2;
            }
        }
    };
    let fd2 = if f2 == b"-" {
        None
    } else {
        match sys.open_file_read(f2) {
            Ok(fd) => Some(fd),
            Err(e) => {
                cmp_close_fds(sys, fd1, None);
                if !quiet {
                    emit_path_errno(sys, program_name, f2, e);
                }
                return 2;
            }
        }
    };

    if f1 == b"-" && f2 == b"-" && skip1 == skip2 {
        cmp_close_fds(sys, fd1, fd2);
        return 0;
    }

    let st1 = fd1.and_then(|fd| sys.fstat_fd(fd).ok());
    let st2 = fd2.and_then(|fd| sys.fstat_fd(fd).ok());

    if let (Some(a), Some(b)) = (&st1, &st2) {
        if a.dev != 0 && a.dev == b.dev && a.ino == b.ino && skip1 == skip2 {
            cmp_close_fds(sys, fd1, fd2);
            return 0;
        }
    }

    let stdout_is_devnull = if !quiet {
        if let (Ok(out_st), Ok(null_st)) = (sys.fstat_fd(1), sys.stat(b"/dev/null", true)) {
            (out_st.mode & 0o170000) == 0o020000
                && out_st.dev == null_st.dev
                && out_st.ino == null_st.ino
        } else {
            false
        }
    } else {
        false
    };

    if (quiet || stdout_is_devnull)
        && let (Some(a), Some(b)) = (&st1, &st2)
        && (a.mode & 0o170000) == 0o100000
        && (b.mode & 0o170000) == 0o100000
        && a.size > 0
        && b.size > 0
    {
        let rem1 = (a.size as u64).saturating_sub(skip1);
        let rem2 = (b.size as u64).saturating_sub(skip2);
        let min_rem = rem1.min(rem2);
        if rem1 != rem2 && limit.map_or(true, |l| min_rem < l) {
            cmp_close_fds(sys, fd1, fd2);
            return 1;
        }
    }

    cmp_skip_bytes(sys, fd1, st1.as_ref(), skip1);
    cmp_skip_bytes(sys, fd2, st2.as_ref(), skip2);

    let est_max = match (&st1, &st2) {
        (Some(a), Some(b))
            if (a.mode & 0o170000) == 0o100000
                && (b.mode & 0o170000) == 0o100000
                && a.size >= 0
                && b.size >= 0 =>
        {
            let rem1 = (a.size as u64).saturating_sub(skip1);
            let rem2 = (b.size as u64).saturating_sub(skip2);
            let m = rem1.min(rem2);
            limit.map_or(m, |l| l.min(m))
        }
        _ => limit.unwrap_or(0),
    };
    let width = if est_max > 0 {
        format!("{est_max}").len().max(1)
    } else {
        1
    };

    let mut compared_bytes: u64 = 0;
    let mut newlines_seen: u64 = 0;
    let mut last_byte: Option<u8> = None;
    let mut differ = false;
    let mut out = Vec::new();
    let mut buf1 = [0u8; 32768];
    let mut buf2 = [0u8; 32768];
    let mut eof_shorter: Option<&[u8]> = None;

    loop {
        let want = match limit {
            Some(l) if compared_bytes >= l => 0,
            Some(l) => ((l - compared_bytes).min(buf1.len() as u64)) as usize,
            None => buf1.len(),
        };
        if want == 0 {
            break;
        }
        let n1 = cmp_read_chunk(sys, fd1, &mut buf1[..want]);
        let n2 = cmp_read_chunk(sys, fd2, &mut buf2[..want]);
        let n = n1.min(n2);

        for i in 0..n {
            let a = buf1[i];
            let b = buf2[i];
            compared_bytes += 1;
            if a != b {
                differ = true;
                if quiet {
                    cmp_close_fds(sys, fd1, fd2);
                    return 1;
                }
                let line_num = newlines_seen + 1;
                if verbose {
                    let oa = format_octal_padded(a);
                    let ob = format_octal_padded(b);
                    out.extend_from_slice(
                        format!("{:>width$} ", compared_bytes, width = width).as_bytes(),
                    );
                    out.extend_from_slice(&oa);
                    if print_bytes {
                        out.push(b' ');
                        let ca = format_cmp_byte_char(a);
                        let pad = 4usize.saturating_sub(ca.len());
                        out.extend_from_slice(&ca);
                        for _ in 0..pad {
                            out.push(b' ');
                        }
                        push_bytes!(out, b' ', &ob, b' ', &format_cmp_byte_char(b));
                    } else {
                        push_bytes!(out, b' ', &ob);
                    }
                    out.push(b'\n');
                    if out.len() >= 32768 {
                        if let Err(c) = write_stdout_checked(sys, program_name, &out, 2) {
                            cmp_close_fds(sys, fd1, fd2);
                            return c;
                        }
                        out.clear();
                    }
                } else {
                    let mut msg = Vec::new();
                    push_bytes!(msg, f1, b" ", f2);
                    let unit = if print_bytes { "byte" } else { "char" };
                    msg.extend_from_slice(
                        format!(" differ: {unit} {compared_bytes}, line {line_num}").as_bytes(),
                    );
                    if print_bytes {
                        let oa = format_octal_padded(a);
                        let ob = format_octal_padded(b);
                        let ca = format_cmp_byte_char(a);
                        let cb = format_cmp_byte_char(b);
                        push_bytes!(msg, b" is ", &oa, b' ', &ca, b' ', &ob, b' ', &cb);
                    }
                    msg.push(b'\n');
                    cmp_close_fds(sys, fd1, fd2);
                    if let Err(c) = write_stdout_checked(sys, program_name, &msg, 2) {
                        return c;
                    }
                    return 1;
                }
            }
            if a == b'\n' {
                newlines_seen += 1;
            }
            last_byte = Some(a);
        }

        if n1 != n2 {
            eof_shorter = Some(if n1 < n2 { f1 } else { f2 });
            break;
        }
        if n == 0 {
            break;
        }
    }

    cmp_close_fds(sys, fd1, fd2);

    if let Some(shorter) = eof_shorter {
        if !verbose {
            out.clear();
        }
        if verbose && !out.is_empty() {
            if let Err(c) = write_stdout_checked(sys, program_name, &out, 2) {
                return c;
            }
            out.clear();
        }
        if !quiet {
            let loc = current_locale(sys);
            let qshorter = quote_with_style(shorter, QuotingStyle::ShellAlways, loc);
            let mut msg = Vec::new();
            push_bytes!(msg, program_name, b": EOF on ", &qshorter);
            if compared_bytes == 0 {
                msg.extend_from_slice(b" which is empty\n");
            } else if verbose {
                msg.extend_from_slice(format!(" after byte {compared_bytes}\n").as_bytes());
            } else if last_byte == Some(b'\n') {
                msg.extend_from_slice(
                    format!(" after byte {compared_bytes}, line {newlines_seen}\n").as_bytes(),
                );
            } else {
                msg.extend_from_slice(
                    format!(
                        " after byte {compared_bytes}, in line {}\n",
                        newlines_seen + 1
                    )
                    .as_bytes(),
                );
            }
            emit_stderr(sys, &msg);
        }
        return 1;
    }

    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, program_name, &out, 2) {
            return c;
        }
    }
    finish_stdout(sys, program_name, if differ { 1 } else { 0 }, 2)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DiffFormat {
    Normal,
    Unified(usize),
    Context(usize),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ColorMode {
    Never,
    Auto,
    Always,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ColorCtx {
    Reset,
    Header,
    LineNumber,
    Add,
    Delete,
}

fn set_diff_color(out: &mut Vec<u8>, last: &mut ColorCtx, next: ColorCtx, enabled: bool) {
    if !enabled || *last == next {
        return;
    }
    let code: &[u8] = match next {
        ColorCtx::Reset => b"\x1b[0m",
        ColorCtx::Header => b"\x1b[1m",
        ColorCtx::LineNumber => b"\x1b[36m",
        ColorCtx::Add => b"\x1b[32m",
        ColorCtx::Delete => b"\x1b[31m",
    };
    out.extend_from_slice(code);
    *last = next;
}

#[derive(Clone, Copy, Default)]
struct CompareOpts {
    ignore_case: bool,
    ignore_all_space: bool,
    ignore_space_change: bool,
    ignore_blank_lines: bool,
    ignore_tab_expansion: bool,
    ignore_trailing_space: bool,
    text: bool,
    strip_trailing_cr: bool,
}

#[derive(Clone)]
struct ExcludePattern {
    pattern: Vec<u8>,
    casefold: bool,
}

#[derive(Clone)]
struct TzSpec(TzRule);

impl Default for TzSpec {
    fn default() -> Self {
        Self(TzRule::utc())
    }
}

impl TzSpec {
    fn from_sys(sys: &dyn Sys) -> Self {
        if let Some(raw) = sys.env_var(b"TZ") {
            let trimmed = raw.strip_prefix(b":").unwrap_or(&raw);
            if trimmed.is_empty() {
                return Self::default();
            }
            if trimmed.starts_with(b"/") {
                let tzif = sys.read_file(trimmed).ok();
                return Self(TzRule::from_env_or_zoneinfo(trimmed, tzif.as_deref()));
            }
            let mut loader = |path: &[u8]| sys.read_file(path).ok();
            return Self(load_tz_rule(&raw, &mut loader));
        }
        if let Ok(bytes) = sys.read_file(b"/etc/localtime") {
            return Self(TzRule::from_env_or_zoneinfo(b"/etc/localtime", Some(&bytes)));
        }
        Self::default()
    }

    fn offset_at(&self, secs: i64) -> i64 {
        i64::from(self.0.resolve_utc(secs).0)
    }
}

fn quote_diff_filename(name: &[u8], loc: LocaleKind) -> Vec<u8> {
    if name.contains(&b' ') || name.contains(&b'"') || name.contains(&b'\\') {
        return quote_with_style(name, QuotingStyle::C, loc);
    }
    let mut i = 0usize;
    while i < name.len() {
        let b = name[i];
        if b < 0x20 || b == 0x7f {
            return quote_with_style(name, QuotingStyle::C, loc);
        }
        if b >= 0x80 {
            match loc {
                LocaleKind::Utf8 => {
                    if let Some((ch, len)) = decode_utf8_char(&name[i..]) {
                        let cp = ch as u32;
                        if (0x7f..=0x9f).contains(&cp) || matches!(cp, 0x00ad | 0x2028 | 0x2029) {
                            return quote_with_style(name, QuotingStyle::C, loc);
                        }
                        i += len;
                        continue;
                    }
                    return quote_with_style(name, QuotingStyle::C, loc);
                }
                LocaleKind::Iso88591 if b >= 0xa0 => {}
                _ => return quote_with_style(name, QuotingStyle::C, loc),
            }
        }
        i += 1;
    }
    name.to_vec()
}

fn squote_diff(name: &[u8], loc: LocaleKind) -> Vec<u8> {
    quote_with_style(name, QuotingStyle::ShellEscape, loc)
}

struct DiffConfig {
    fmt: DiffFormat,
    brief: bool,
    opts: CompareOpts,
    report_identical: bool,
    recursive: bool,
    new_file: bool,
    unidirectional_new_file: bool,
    no_dereference: bool,
    no_directory: bool,
    ignore_file_name_case: bool,
    tabsize: usize,
    expand_tabs: bool,
    initial_tab: bool,
    suppress_blank_empty: bool,
    binary: bool,
    colors_enabled: bool,
    ignore_regexes: Vec<CompiledRegex>,
    function_regexes: Vec<CompiledRegex>,
    excludes: Vec<ExcludePattern>,
    starting_file: Option<Vec<u8>>,
    switch_string: Vec<u8>,
    locale: LocaleKind,
    tz: TzSpec,
}

fn strip_cr_before_lf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn expand_tabs_line(line: &[u8], tabsize: usize, locale: LocaleKind) -> Vec<u8> {
    let ts = tabsize.max(1);
    let mut out = Vec::with_capacity(line.len());
    let mut tab = 0usize;
    let mut col = 0usize;
    let mut i = 0usize;
    while i < line.len() {
        match line[i] {
            b'\t' => {
                let adv = ts - col;
                for _ in 0..adv {
                    out.push(b' ');
                }
                tab += 1;
                col = 0;
                i += 1;
            }
            b'\r' => {
                out.push(b'\r');
                tab = 0;
                col = 0;
                i += 1;
            }
            b'\x08' => {
                out.push(b'\x08');
                if col > 0 {
                    col -= 1;
                } else if tab > 0 {
                    tab -= 1;
                    col = ts - 1;
                }
                i += 1;
            }
            0x00 | 0x07 | 0x0b | 0x0c => {
                out.push(line[i]);
                i += 1;
            }
            b => {
                if locale == LocaleKind::Utf8 && b >= 0x80 {
                    if let Some((ch, len)) = decode_utf8_char(&line[i..]) {
                        let w = unicode_char_width(ch as u32);
                        col += w;
                        tab += col / ts;
                        col %= ts;
                        out.extend_from_slice(&line[i..i + len]);
                        i += len;
                        continue;
                    }
                }
                let w = if (0x20..=0x7e).contains(&b)
                    || (locale == LocaleKind::Iso88591 && b >= 0xa0)
                    || (locale == LocaleKind::Utf8 && b >= 0x80)
                {
                    1
                } else {
                    0
                };
                col += w;
                tab += col / ts;
                col %= ts;
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

fn emit_output_line_text(
    out: &mut Vec<u8>,
    line: &[u8],
    expand_tabs: bool,
    tabsize: usize,
    flag_on_cr: Option<&[u8]>,
) {
    if !expand_tabs {
        out.extend_from_slice(line);
        return;
    }
    let ts = tabsize.max(1);
    let mut tab = 0usize;
    let mut col = 0usize;
    let mut i = 0usize;
    while i < line.len() {
        match line[i] {
            b'\t' => {
                i += 1;
                loop {
                    out.push(b' ');
                    col += 1;
                    if col >= ts {
                        break;
                    }
                }
                tab += 1;
                col = 0;
            }
            b'\r' => {
                i += 1;
                out.push(b'\r');
                if let Some(pfx) = flag_on_cr {
                    if i < line.len() && line[i] != b'\n' {
                        out.extend_from_slice(pfx);
                    }
                }
                tab = 0;
                col = 0;
            }
            b'\x08' => {
                i += 1;
                if col > 0 {
                    col -= 1;
                } else if tab > 0 {
                    tab -= 1;
                    col = ts - 1;
                } else {
                    continue;
                }
                out.push(b'\x08');
            }
            b => {
                let (w, len) = if b < 0x80 {
                    let w = if (0x20..=0x7e).contains(&b) { 1 } else { 0 };
                    (w, 1)
                } else if let Some((ch, len)) = decode_utf8_char(&line[i..]) {
                    (unicode_char_width(ch as u32), len)
                } else {
                    (1, 1)
                };
                col += w;
                tab += col / ts;
                col %= ts;
                out.extend_from_slice(&line[i..i + len]);
                i += len;
            }
        }
    }
}

fn emit_flagged_line(
    out: &mut Vec<u8>,
    flag: &[u8],
    line: &[u8],
    expand_tabs: bool,
    initial_tab: bool,
    suppress_blank_empty: bool,
    tabsize: usize,
) {
    let mut cr_pfx: Option<Vec<u8>> = None;
    if !flag.is_empty() {
        let mut pfx = flag.to_vec();
        pfx.push(if initial_tab { b'\t' } else { b' ' });
        if suppress_blank_empty && line.is_empty() {
            if flag == b" " {
                // Omitted entirely
            } else {
                out.extend_from_slice(flag);
            }
        } else {
            out.extend_from_slice(&pfx);
        }
        cr_pfx = Some(pfx);
    }
    emit_output_line_text(out, line, expand_tabs, tabsize, cr_pfx.as_deref());
}

fn normalize_diff_line(
    line: &[u8],
    opts: CompareOpts,
    tabsize: usize,
    locale: LocaleKind,
) -> Vec<u8> {
    let base = if opts.ignore_tab_expansion {
        expand_tabs_line(line, tabsize, locale)
    } else {
        line.to_vec()
    };
    let mut out = Vec::with_capacity(base.len());
    let mut i = 0usize;
    while i < base.len() {
        let b = base[i];
        if matches!(b, b' ' | b'\t') {
            if opts.ignore_all_space {
                i += 1;
                continue;
            }
            if opts.ignore_space_change {
                while i < base.len() && matches!(base[i], b' ' | b'\t') {
                    i += 1;
                }
                if !(opts.ignore_trailing_space && i == base.len()) {
                    out.push(b' ');
                }
                continue;
            }
        }
        if opts.ignore_case {
            if locale == LocaleKind::Utf8 && b >= 0x80 {
                if let Some((ch, len)) = decode_utf8_char(&base[i..]) {
                    let mut buf = [0u8; 4];
                    for lc in ch.to_lowercase() {
                        let enc = lc.encode_utf8(&mut buf);
                        out.extend_from_slice(enc.as_bytes());
                    }
                    i += len;
                    continue;
                }
            }
            out.push(ascii_fold_lower(b));
        } else {
            out.push(b);
        }
        i += 1;
    }
    if opts.ignore_trailing_space {
        while out.last().is_some_and(|b| matches!(*b, b' ' | b'\t')) {
            out.pop();
        }
    }
    out
}

fn format_unified_mtime(secs: i64, nsec: i64, tz: &TzSpec) -> Vec<u8> {
    let off = tz.offset_at(secs);
    let (y, m, d, hh, mm, ss) = unix_to_ymd_hms_utc(secs + off);
    let sign = if off < 0 { '-' } else { '+' };
    let abs_off = off.abs();
    let oh = abs_off / 3600;
    let om = (abs_off % 3600) / 60;
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}.{nsec:09} {sign}{oh:02}{om:02}")
        .into_bytes()
}

fn format_context_mtime(secs: i64, tz: &TzSpec) -> Vec<u8> {
    let adj = secs + tz.offset_at(secs);
    let wd = (adj.div_euclid(86400) + 4).rem_euclid(7) as usize;
    let (y, m, d, hh, mm, ss) = unix_to_ymd_hms_utc(adj);
    let mname = core::str::from_utf8(MONTH_ABBR[(m as usize).saturating_sub(1)]).unwrap_or("Jan");
    let wname = core::str::from_utf8(WD_ABBR[wd]).unwrap_or("Thu");
    format!("{wname} {mname} {d:2} {hh:02}:{mm:02}:{ss:02} {y:04}").into_bytes()
}

fn format_range_pair(start1: usize, len: usize) -> Vec<u8> {
    if len == 0 {
        format!("{},0", start1).into_bytes()
    } else if len == 1 {
        format!("{start1}").into_bytes()
    } else {
        format!("{start1},{len}").into_bytes()
    }
}

fn format_ctx_range(start: usize, len: usize) -> Vec<u8> {
    if len == 0 {
        format!("{start}").into_bytes()
    } else if len == 1 {
        format!("{}", start + 1).into_bytes()
    } else {
        format!("{},{}", start + 1, start + len).into_bytes()
    }
}

fn format_normal_range(start: usize, len: usize) -> Vec<u8> {
    if len == 0 {
        format!("{start}").into_bytes()
    } else if len == 1 {
        format!("{}", start + 1).into_bytes()
    } else {
        format!("{},{}", start + 1, start + len).into_bytes()
    }
}

fn find_function_line<'a>(
    alines: &[&'a [u8]],
    linenum: usize,
    last_search: &mut usize,
    last_match: &mut Option<usize>,
    regexes: &[CompiledRegex],
) -> Option<&'a [u8]> {
    if regexes.is_empty() {
        return None;
    }
    let last = *last_search;
    *last_search = linenum;
    let mut i = linenum;
    while i > last {
        i -= 1;
        let line = alines[i];
        if regexes.iter().any(|re| re.has_match(line)) {
            *last_match = Some(i);
            return Some(line);
        }
    }
    last_match.map(|idx| alines[idx])
}

fn push_context_function(out: &mut Vec<u8>, func: &[u8]) {
    out.push(b' ');
    let mut i = 0usize;
    while i < func.len() && matches!(func[i], b' ' | b'\t' | 0x0b | 0x0c | b'\r') {
        i += 1;
    }
    let mut j = (i + 40).min(func.len());
    while j > i && matches!(func[j - 1], b' ' | b'\t' | 0x0b | 0x0c | b'\r') {
        j -= 1;
    }
    out.extend_from_slice(&func[i..j]);
}

fn is_ignorable_line(line: &[u8], cfg: &DiffConfig) -> bool {
    if cfg.opts.ignore_blank_lines {
        if cfg.opts.ignore_all_space || cfg.opts.ignore_space_change {
            if line.iter().all(|b| matches!(*b, b' ' | b'\t')) {
                return true;
            }
        } else if line.is_empty() {
            return true;
        }
    }
    cfg.ignore_regexes.iter().any(|re| re.has_match(line))
}

struct HunkEntry {
    hunk: DiffHunk,
    ignore: bool,
}

#[allow(clippy::too_many_arguments)]
fn diff_file_pair(
    raw_a: &[u8],
    raw_b: &[u8],
    label_a: &[u8],
    label_b: &[u8],
    mtime_a: Option<(i64, i64)>,
    mtime_b: Option<(i64, i64)>,
    cfg: &DiffConfig,
    recursive_header: Option<(&[u8], &[u8])>,
) -> (u8, Vec<u8>) {
    let a_owned;
    let b_owned;
    let (a_bytes, b_bytes): (&[u8], &[u8]) = if cfg.opts.strip_trailing_cr {
        a_owned = strip_cr_before_lf(raw_a);
        b_owned = strip_cr_before_lf(raw_b);
        (&a_owned, &b_owned)
    } else {
        (raw_a, raw_b)
    };

    let msg_la = if mtime_a.is_some() {
        squote_diff(label_a, cfg.locale)
    } else {
        label_a.to_vec()
    };
    let msg_lb = if mtime_b.is_some() {
        squote_diff(label_b, cfg.locale)
    } else {
        label_b.to_vec()
    };

    let is_bin = !cfg.opts.text && (a_bytes.contains(&0) || b_bytes.contains(&0));
    if is_bin {
        if a_bytes == b_bytes {
            return (0, Vec::new());
        }
        let mut out = b"Binary files ".to_vec();
        push_bytes!(out, &msg_la, b" and ", &msg_lb, b" differ\n");
        return (1, out);
    }

    let (alines, a_nl) = split_lines_no_eol(a_bytes);
    let (blines, b_nl) = split_lines_no_eol(b_bytes);

    let check_eof_nl = !cfg.opts.ignore_trailing_space
        && !cfg.opts.ignore_space_change
        && !cfg.opts.ignore_all_space;

    let anorm: Vec<(Vec<u8>, bool)> = alines
        .iter()
        .enumerate()
        .map(|(i, l)| {
            let nl = if check_eof_nl && i + 1 == alines.len() {
                a_nl
            } else {
                true
            };
            (normalize_diff_line(l, cfg.opts, cfg.tabsize, cfg.locale), nl)
        })
        .collect();
    let bnorm: Vec<(Vec<u8>, bool)> = blines
        .iter()
        .enumerate()
        .map(|(j, l)| {
            let nl = if check_eof_nl && j + 1 == blines.len() {
                b_nl
            } else {
                true
            };
            (normalize_diff_line(l, cfg.opts, cfg.tabsize, cfg.locale), nl)
        })
        .collect();
    let ops = diff_by(&anorm, &bnorm, |x, y| x == y);
    let raw_hunks = diff_change_hunks(&ops);
    let check_ignore = cfg.opts.ignore_blank_lines || !cfg.ignore_regexes.is_empty();
    let hunks: Vec<HunkEntry> = raw_hunks
        .into_iter()
        .map(|h| {
            let ignore = if check_ignore {
                let a_skip = (h.a_start..h.a_start + h.a_len)
                    .all(|i| is_ignorable_line(alines[i], cfg));
                let b_skip = (h.b_start..h.b_start + h.b_len)
                    .all(|j| is_ignorable_line(blines[j], cfg));
                a_skip && b_skip
            } else {
                false
            };
            HunkEntry { hunk: h, ignore }
        })
        .collect();

    let has_diff = hunks.iter().any(|h| !h.ignore);
    let status = if has_diff { 1u8 } else { 0u8 };

    if cfg.brief {
        if has_diff {
            let mut out = b"Files ".to_vec();
            push_bytes!(out, &msg_la, b" and ", &msg_lb, b" differ\n");
            return (1, out);
        }
        return (0, Vec::new());
    }

    if !has_diff {
        return (0, Vec::new());
    }

    let mut out = Vec::new();
    let mut last_ctx = ColorCtx::Reset;
    let ce = cfg.colors_enabled;

    if let Some((pa, pb)) = recursive_header {
        push_bytes!(
            out,
            b"diff",
            &cfg.switch_string,
            b' ',
            &quote_diff_filename(pa, cfg.locale),
            b' ',
            &quote_diff_filename(pb, cfg.locale),
            b'\n'
        );
    }

    let active_hunks: Vec<DiffHunk> = hunks
        .iter()
        .filter(|h| !h.ignore)
        .map(|h| h.hunk)
        .collect();
    let hdr_la = if mtime_a.is_some() {
        quote_diff_filename(label_a, cfg.locale)
    } else {
        label_a.to_vec()
    };
    let hdr_lb = if mtime_b.is_some() {
        quote_diff_filename(label_b, cfg.locale)
    } else {
        label_b.to_vec()
    };

    match cfg.fmt {
        DiffFormat::Normal => {
            for h in &active_hunks {
                let kind = if h.a_len == 0 {
                    b'a'
                } else if h.b_len == 0 {
                    b'd'
                } else {
                    b'c'
                };
                set_diff_color(&mut out, &mut last_ctx, ColorCtx::LineNumber, ce);
                out.extend_from_slice(&format_normal_range(h.a_start, h.a_len));
                out.push(kind);
                out.extend_from_slice(&format_normal_range(h.b_start, h.b_len));
                set_diff_color(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                out.push(b'\n');
                for i in h.a_start..h.a_start + h.a_len {
                    set_diff_color(&mut out, &mut last_ctx, ColorCtx::Delete, ce);
                    emit_flagged_line(
                        &mut out,
                        b"<",
                        alines[i],
                        cfg.expand_tabs,
                        cfg.initial_tab,
                        cfg.suppress_blank_empty,
                        cfg.tabsize,
                    );
                    set_diff_color(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                    out.push(b'\n');
                    if i + 1 == alines.len() && !a_nl {
                        out.extend_from_slice(b"\\ No newline at end of file\n");
                    }
                }
                if h.a_len > 0 && h.b_len > 0 {
                    out.extend_from_slice(b"---\n");
                }
                for j in h.b_start..h.b_start + h.b_len {
                    set_diff_color(&mut out, &mut last_ctx, ColorCtx::Add, ce);
                    emit_flagged_line(
                        &mut out,
                        b">",
                        blines[j],
                        cfg.expand_tabs,
                        cfg.initial_tab,
                        cfg.suppress_blank_empty,
                        cfg.tabsize,
                    );
                    set_diff_color(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                    out.push(b'\n');
                    if j + 1 == blines.len() && !b_nl {
                        out.extend_from_slice(b"\\ No newline at end of file\n");
                    }
                }
            }
        }
        DiffFormat::Unified(ctx) => {
            set_diff_color(&mut out, &mut last_ctx, ColorCtx::Header, ce);
            push_bytes!(out, b"--- ", &hdr_la);
            if let Some((sec, nsec)) = mtime_a {
                push_bytes!(out, b'\t', &format_unified_mtime(sec, nsec, &cfg.tz));
            }
            set_diff_color(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
            out.push(b'\n');
            set_diff_color(&mut out, &mut last_ctx, ColorCtx::Header, ce);
            push_bytes!(out, b"+++ ", &hdr_lb);
            if let Some((sec, nsec)) = mtime_b {
                push_bytes!(out, b'\t', &format_unified_mtime(sec, nsec, &cfg.tz));
            }
            set_diff_color(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
            out.push(b'\n');

            let mut fn_last_search = 0usize;
            let mut fn_last_match: Option<usize> = None;

            let mut gi = 0usize;
            while gi < hunks.len() {
                let mut gj = gi + 1;
                while gj < hunks.len() {
                    let prev_end = hunks[gj - 1].hunk.a_start + hunks[gj - 1].hunk.a_len;
                    let next_beg = hunks[gj].hunk.a_start;
                    let thresh = if hunks[gj].ignore {
                        ctx
                    } else {
                        ctx.saturating_mul(2).saturating_add(1)
                    };
                    if next_beg.saturating_sub(prev_end) < thresh {
                        gj += 1;
                    } else {
                        break;
                    }
                }
                if hunks[gi..gj].iter().all(|h| h.ignore) {
                    gi = gj;
                    continue;
                }
                let a_beg = hunks[gi].hunk.a_start.saturating_sub(ctx);
                let b_beg = hunks[gi].hunk.b_start.saturating_sub(ctx);
                let a_end =
                    (hunks[gj - 1].hunk.a_start + hunks[gj - 1].hunk.a_len + ctx).min(alines.len());
                let b_end =
                    (hunks[gj - 1].hunk.b_start + hunks[gj - 1].hunk.b_len + ctx).min(blines.len());
                let a_cnt = a_end - a_beg;
                let b_cnt = b_end - b_beg;
                let hdr_a1 = if a_cnt == 0 { a_beg } else { a_beg + 1 };
                let hdr_b1 = if b_cnt == 0 { b_beg } else { b_beg + 1 };
                let func = find_function_line(
                    &alines,
                    a_beg,
                    &mut fn_last_search,
                    &mut fn_last_match,
                    &cfg.function_regexes,
                );

                set_diff_color(&mut out, &mut last_ctx, ColorCtx::LineNumber, ce);
                push_bytes!(out,
                    b"@@ -", &format_range_pair(hdr_a1, a_cnt), b" +",
                    &format_range_pair(hdr_b1, b_cnt), b" @@"
                );
                set_diff_color(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                if let Some(fline) = func {
                    push_context_function(&mut out, fline);
                }
                out.push(b'\n');

                let mut ca = a_beg;
                for he in &hunks[gi..gj] {
                    let h = he.hunk;
                    while ca < h.a_start {
                        if !(cfg.suppress_blank_empty && alines[ca].is_empty()) {
                            out.push(if cfg.initial_tab { b'\t' } else { b' ' });
                        }
                        let cr_pfx = if cfg.initial_tab { &b"\t"[..] } else { &b" "[..] };
                        emit_output_line_text(
                            &mut out,
                            alines[ca],
                            cfg.expand_tabs,
                            cfg.tabsize,
                            Some(cr_pfx),
                        );
                        out.push(b'\n');
                        if ca + 1 == alines.len() && !a_nl {
                            out.extend_from_slice(b"\\ No newline at end of file\n");
                        }
                        ca += 1;
                    }
                    for i in h.a_start..h.a_start + h.a_len {
                        set_diff_color(&mut out, &mut last_ctx, ColorCtx::Delete, ce);
                        out.push(b'-');
                        if cfg.initial_tab && !(cfg.suppress_blank_empty && alines[i].is_empty()) {
                            out.push(b'\t');
                        }
                        let cr_pfx = if cfg.initial_tab { &b"-\t"[..] } else { &b"-"[..] };
                        emit_output_line_text(
                            &mut out,
                            alines[i],
                            cfg.expand_tabs,
                            cfg.tabsize,
                            Some(cr_pfx),
                        );
                        set_diff_color(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                        out.push(b'\n');
                        if i + 1 == alines.len() && !a_nl {
                            out.extend_from_slice(b"\\ No newline at end of file\n");
                        }
                    }
                    for j in h.b_start..h.b_start + h.b_len {
                        set_diff_color(&mut out, &mut last_ctx, ColorCtx::Add, ce);
                        out.push(b'+');
                        if cfg.initial_tab && !(cfg.suppress_blank_empty && blines[j].is_empty()) {
                            out.push(b'\t');
                        }
                        let cr_pfx = if cfg.initial_tab { &b"+\t"[..] } else { &b"+"[..] };
                        emit_output_line_text(
                            &mut out,
                            blines[j],
                            cfg.expand_tabs,
                            cfg.tabsize,
                            Some(cr_pfx),
                        );
                        set_diff_color(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                        out.push(b'\n');
                        if j + 1 == blines.len() && !b_nl {
                            out.extend_from_slice(b"\\ No newline at end of file\n");
                        }
                    }
                    ca = h.a_start + h.a_len;
                }
                while ca < a_end {
                    if !(cfg.suppress_blank_empty && alines[ca].is_empty()) {
                        out.push(if cfg.initial_tab { b'\t' } else { b' ' });
                    }
                    let cr_pfx = if cfg.initial_tab { &b"\t"[..] } else { &b" "[..] };
                    emit_output_line_text(
                        &mut out,
                        alines[ca],
                        cfg.expand_tabs,
                        cfg.tabsize,
                        Some(cr_pfx),
                    );
                    out.push(b'\n');
                    if ca + 1 == alines.len() && !a_nl {
                        out.extend_from_slice(b"\\ No newline at end of file\n");
                    }
                    ca += 1;
                }
                gi = gj;
            }
        }
        DiffFormat::Context(ctx) => {
            set_diff_color(&mut out, &mut last_ctx, ColorCtx::Header, ce);
            push_bytes!(out, b"*** ", &hdr_la);
            if let Some((sec, _)) = mtime_a {
                push_bytes!(out, b'\t', &format_context_mtime(sec, &cfg.tz));
            }
            set_diff_color(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
            out.push(b'\n');
            set_diff_color(&mut out, &mut last_ctx, ColorCtx::Header, ce);
            push_bytes!(out, b"--- ", &hdr_lb);
            if let Some((sec, _)) = mtime_b {
                push_bytes!(out, b'\t', &format_context_mtime(sec, &cfg.tz));
            }
            set_diff_color(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
            out.push(b'\n');

            let mut fn_last_search = 0usize;
            let mut fn_last_match: Option<usize> = None;

            let mut gi = 0usize;
            while gi < hunks.len() {
                let mut gj = gi + 1;
                while gj < hunks.len() {
                    let prev_end = hunks[gj - 1].hunk.a_start + hunks[gj - 1].hunk.a_len;
                    let next_beg = hunks[gj].hunk.a_start;
                    let thresh = if hunks[gj].ignore {
                        ctx
                    } else {
                        ctx.saturating_mul(2).saturating_add(1)
                    };
                    if next_beg.saturating_sub(prev_end) < thresh {
                        gj += 1;
                    } else {
                        break;
                    }
                }
                if hunks[gi..gj].iter().all(|h| h.ignore) {
                    gi = gj;
                    continue;
                }
                let a_beg = hunks[gi].hunk.a_start.saturating_sub(ctx);
                let b_beg = hunks[gi].hunk.b_start.saturating_sub(ctx);
                let a_end =
                    (hunks[gj - 1].hunk.a_start + hunks[gj - 1].hunk.a_len + ctx).min(alines.len());
                let b_end =
                    (hunks[gj - 1].hunk.b_start + hunks[gj - 1].hunk.b_len + ctx).min(blines.len());
                let a_cnt = a_end - a_beg;
                let b_cnt = b_end - b_beg;
                let func = find_function_line(
                    &alines,
                    a_beg,
                    &mut fn_last_search,
                    &mut fn_last_match,
                    &cfg.function_regexes,
                );
                out.extend_from_slice(b"***************");
                if let Some(fline) = func {
                    push_context_function(&mut out, fline);
                }
                out.push(b'\n');
                set_diff_color(&mut out, &mut last_ctx, ColorCtx::LineNumber, ce);
                push_bytes!(out, b"*** ", &format_ctx_range(a_beg, a_cnt), b" ****");
                set_diff_color(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                out.push(b'\n');
                let has_old_changes = hunks[gi..gj].iter().any(|h| h.hunk.a_len > 0);
                if has_old_changes {
                    let mut ca = a_beg;
                    for he in &hunks[gi..gj] {
                        let h = he.hunk;
                        while ca < h.a_start {
                            set_diff_color(&mut out, &mut last_ctx, ColorCtx::Delete, ce);
                            emit_flagged_line(
                                &mut out,
                                b" ",
                                alines[ca],
                                cfg.expand_tabs,
                                cfg.initial_tab,
                                cfg.suppress_blank_empty,
                                cfg.tabsize,
                            );
                            set_diff_color(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                            out.push(b'\n');
                            if ca + 1 == alines.len() && !a_nl {
                                out.extend_from_slice(b"\\ No newline at end of file\n");
                            }
                            ca += 1;
                        }
                        let ch = if h.b_len > 0 { b"!" } else { b"-" };
                        for i in h.a_start..h.a_start + h.a_len {
                            set_diff_color(&mut out, &mut last_ctx, ColorCtx::Delete, ce);
                            emit_flagged_line(
                                &mut out,
                                ch,
                                alines[i],
                                cfg.expand_tabs,
                                cfg.initial_tab,
                                cfg.suppress_blank_empty,
                                cfg.tabsize,
                            );
                            set_diff_color(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                            out.push(b'\n');
                            if i + 1 == alines.len() && !a_nl {
                                out.extend_from_slice(b"\\ No newline at end of file\n");
                            }
                        }
                        ca = h.a_start + h.a_len;
                    }
                    while ca < a_end {
                        set_diff_color(&mut out, &mut last_ctx, ColorCtx::Delete, ce);
                        emit_flagged_line(
                            &mut out,
                            b" ",
                            alines[ca],
                            cfg.expand_tabs,
                            cfg.initial_tab,
                            cfg.suppress_blank_empty,
                            cfg.tabsize,
                        );
                        set_diff_color(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                        out.push(b'\n');
                        if ca + 1 == alines.len() && !a_nl {
                            out.extend_from_slice(b"\\ No newline at end of file\n");
                        }
                        ca += 1;
                    }
                }
                set_diff_color(&mut out, &mut last_ctx, ColorCtx::LineNumber, ce);
                push_bytes!(out, b"--- ", &format_ctx_range(b_beg, b_cnt), b" ----");
                set_diff_color(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                out.push(b'\n');
                let has_new_changes = hunks[gi..gj].iter().any(|h| h.hunk.b_len > 0);
                if has_new_changes {
                    let mut cb = b_beg;
                    for he in &hunks[gi..gj] {
                        let h = he.hunk;
                        while cb < h.b_start {
                            set_diff_color(&mut out, &mut last_ctx, ColorCtx::Add, ce);
                            emit_flagged_line(
                                &mut out,
                                b" ",
                                blines[cb],
                                cfg.expand_tabs,
                                cfg.initial_tab,
                                cfg.suppress_blank_empty,
                                cfg.tabsize,
                            );
                            set_diff_color(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                            out.push(b'\n');
                            if cb + 1 == blines.len() && !b_nl {
                                out.extend_from_slice(b"\\ No newline at end of file\n");
                            }
                            cb += 1;
                        }
                        let ch = if h.a_len > 0 { b"!" } else { b"+" };
                        for j in h.b_start..h.b_start + h.b_len {
                            set_diff_color(&mut out, &mut last_ctx, ColorCtx::Add, ce);
                            emit_flagged_line(
                                &mut out,
                                ch,
                                blines[j],
                                cfg.expand_tabs,
                                cfg.initial_tab,
                                cfg.suppress_blank_empty,
                                cfg.tabsize,
                            );
                            set_diff_color(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                            out.push(b'\n');
                            if j + 1 == blines.len() && !b_nl {
                                out.extend_from_slice(b"\\ No newline at end of file\n");
                            }
                        }
                        cb = h.b_start + h.b_len;
                    }
                    while cb < b_end {
                        set_diff_color(&mut out, &mut last_ctx, ColorCtx::Add, ce);
                        emit_flagged_line(
                            &mut out,
                            b" ",
                            blines[cb],
                            cfg.expand_tabs,
                            cfg.initial_tab,
                            cfg.suppress_blank_empty,
                            cfg.tabsize,
                        );
                        set_diff_color(&mut out, &mut last_ctx, ColorCtx::Reset, ce);
                        out.push(b'\n');
                        if cb + 1 == blines.len() && !b_nl {
                            out.extend_from_slice(b"\\ No newline at end of file\n");
                        }
                        cb += 1;
                    }
                }
                gi = gj;
            }
        }
    }

    (status, out)
}

fn emit_diff_fatal(sys: &mut dyn Sys, prog: &[u8], body: &[u8]) -> i32 {
    let mut msg = Vec::new();
    push_bytes!(msg, prog, b": ", body);
    msg.push(b'\n');
    emit_stderr(sys, &msg);
    2
}

fn emit_diff_try_help(sys: &mut dyn Sys, prog: &[u8], body: &[u8]) -> i32 {
    let mut msg = Vec::new();
    push_bytes!(msg, prog, b": ", body);
    msg.push(b'\n');
    push_bytes!(msg, prog, b": Try '", prog, b" --help' for more information.\n");
    emit_stderr(sys, &msg);
    2
}

fn lower_ascii_vec(s: &[u8]) -> Vec<u8> {
    s.iter().map(|&b| ascii_fold_lower(b)).collect()
}

fn compare_entry_names(a: &[u8], b: &[u8], ignore_case: bool) -> Ordering {
    if ignore_case {
        for (&x, &y) in a.iter().zip(b.iter()) {
            let ord = ascii_fold_lower(x).cmp(&ascii_fold_lower(y));
            if ord != Ordering::Equal {
                return ord;
            }
        }
        a.len().cmp(&b.len())
    } else {
        a.cmp(b)
    }
}

fn is_excluded_name(name: &[u8], excludes: &[ExcludePattern]) -> bool {
    for ex in excludes {
        if ex.casefold {
            let pl = lower_ascii_vec(&ex.pattern);
            let nl = lower_ascii_vec(name);
            if fnmatch_noflags(&pl, &nl) {
                return true;
            }
        } else if fnmatch_noflags(&ex.pattern, name) {
            return true;
        }
    }
    false
}

fn file_type_label(mode: u32) -> &'static [u8] {
    match mode & 0o170000 {
        0o100000 => b"regular file",
        0o040000 => b"directory",
        0o120000 => b"symbolic link",
        0o010000 => b"fifo",
        0o020000 => b"character special file",
        0o060000 => b"block special file",
        0o140000 => b"socket",
        _ => b"weird file",
    }
}

fn last_path_component(path: &[u8]) -> &[u8] {
    let mut end = path.len();
    while end > 1 && path[end - 1] == b'/' {
        end -= 1;
    }
    let trimmed = &path[..end];
    match trimmed.iter().rposition(|&b| b == b'/') {
        Some(pos) => &trimmed[pos + 1..],
        None => trimmed,
    }
}

fn join_dir_entry(dir: &[u8], name: &[u8]) -> Vec<u8> {
    let mut p = dir.to_vec();
    if !p.ends_with(b"/") {
        p.push(b'/');
    }
    p.extend_from_slice(name);
    p
}

fn find_dir_file_pathname(
    sys: &dyn Sys,
    dir: &[u8],
    base: &[u8],
    ignore_case: bool,
) -> Vec<u8> {
    if !ignore_case {
        return join_dir_entry(dir, base);
    }
    let mut matched: Option<Vec<u8>> = None;
    if let Ok(entries) = sys.read_dir(dir) {
        for (name, _) in entries {
            if name.as_slice() == b"." || name.as_slice() == b".." {
                continue;
            }
            if compare_entry_names(&name, base, true) == Ordering::Equal {
                if name.as_slice() == base {
                    return join_dir_entry(dir, &name);
                }
                if matched.is_none() {
                    matched = Some(name);
                }
            }
        }
    }
    join_dir_entry(dir, matched.as_deref().unwrap_or(base))
}

pub fn run_diff(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const OPT_NORMAL: i32 = 256;
    const OPT_BINARY: i32 = 260;
    const OPT_COLOR: i32 = 269;
    const OPT_FROM_FILE: i32 = 271;
    const OPT_TO_FILE: i32 = 272;
    const OPT_HORIZON_LINES: i32 = 273;
    const OPT_IGNORE_FN_CASE: i32 = 274;
    const OPT_NO_IGNORE_FN_CASE: i32 = 275;
    const OPT_INHIBIT_HUNK_MERGE: i32 = 276;
    const OPT_NO_DEREF: i32 = 277;
    const OPT_STRIP_TRAILING_CR: i32 = 279;
    const OPT_SUPPRESS_BLANK_EMPTY: i32 = 280;
    const OPT_TABSIZE: i32 = 281;
    const OPT_NO_DIRECTORY: i32 = 282;
    const OPT_PRESUME_TTY: i32 = 283;

    const SPECS: &[OptSpec<'static>] = &[
        OptSpec::long_flag("normal", OPT_NORMAL),
        OptSpec::flag("brief", b'q'),
        OptSpec::flag("report-identical-files", b's'),
        OptSpec::long_opt("context", b'C' as i32),
        OptSpec::short_req(b'C'),
        OptSpec::short_flag(b'c'),
        OptSpec::long_opt("unified", b'U' as i32),
        OptSpec::short_req(b'U'),
        OptSpec::short_flag(b'u'),
        OptSpec::req("label", b'L'),
        OptSpec::flag("recursive", b'r'),
        OptSpec::flag("new-file", b'N'),
        OptSpec::flag("unidirectional-new-file", b'P'),
        OptSpec::flag("ignore-case", b'i'),
        OptSpec::flag("ignore-tab-expansion", b'E'),
        OptSpec::flag("ignore-trailing-space", b'Z'),
        OptSpec::flag("ignore-space-change", b'b'),
        OptSpec::flag("ignore-all-space", b'w'),
        OptSpec::flag("ignore-blank-lines", b'B'),
        OptSpec::flag("text", b'a'),
        OptSpec::req("ignore-matching-lines", b'I'),
        OptSpec::req("exclude", b'x'),
        OptSpec::req("exclude-from", b'X'),
        OptSpec::flag("minimal", b'd'),
        OptSpec::flag("speed-large-files", b'H'),
        OptSpec::flag("expand-tabs", b't'),
        OptSpec::flag("initial-tab", b'T'),
        OptSpec::flag("show-c-function", b'p'),
        OptSpec::req("show-function-line", b'F'),
        OptSpec::req("starting-file", b'S'),
        OptSpec::flag("version", b'v'),
        OptSpec::short_flag(b'h'),
        OptSpec::long_flag("binary", OPT_BINARY),
        OptSpec::long_opt("color", OPT_COLOR),
        OptSpec::long_req("from-file", OPT_FROM_FILE),
        OptSpec::long_req("to-file", OPT_TO_FILE),
        OptSpec::long_req("horizon-lines", OPT_HORIZON_LINES),
        OptSpec::long_flag("ignore-file-name-case", OPT_IGNORE_FN_CASE),
        OptSpec::long_flag("no-ignore-file-name-case", OPT_NO_IGNORE_FN_CASE),
        OptSpec::long_flag("inhibit-hunk-merge", OPT_INHIBIT_HUNK_MERGE),
        OptSpec::long_flag("no-dereference", OPT_NO_DEREF),
        OptSpec::long_flag("strip-trailing-cr", OPT_STRIP_TRAILING_CR),
        OptSpec::long_flag("suppress-blank-empty", OPT_SUPPRESS_BLANK_EMPTY),
        OptSpec::long_req("tabsize", OPT_TABSIZE),
        OptSpec::long_flag("-no-directory", OPT_NO_DIRECTORY),
        OptSpec::long_flag("-presume-output-tty", OPT_PRESUME_TTY),
        OptSpec::short_flag(b'0'),
        OptSpec::short_flag(b'1'),
        OptSpec::short_flag(b'2'),
        OptSpec::short_flag(b'3'),
        OptSpec::short_flag(b'4'),
        OptSpec::short_flag(b'5'),
        OptSpec::short_flag(b'6'),
        OptSpec::short_flag(b'7'),
        OptSpec::short_flag(b'8'),
        OptSpec::short_flag(b'9'),
    ];

    let loc = current_locale(sys);
    let mut fmt_opt: Option<DiffFormat> = None;
    let mut explicit_context = false;
    let mut ocontext: Option<usize> = None;
    let mut brief = false;
    let mut opts = CompareOpts::default();
    let mut report_identical = false;
    let mut recursive = false;
    let mut new_file = false;
    let mut unidirectional_new_file = false;
    let mut no_dereference = false;
    let mut no_directory = false;
    let mut ignore_file_name_case = false;
    let mut tabsize: Option<usize> = None;
    let mut expand_tabs = false;
    let mut initial_tab = false;
    let mut suppress_blank_empty = false;
    let mut binary = false;
    let mut presume_output_tty = false;
    let mut color_mode = ColorMode::Never;
    let mut labels: Vec<Vec<u8>> = Vec::new();
    let mut ignore_regexes: Vec<CompiledRegex> = Vec::new();
    let mut function_regexes: Vec<CompiledRegex> = Vec::new();
    let mut show_c_function = false;
    let mut excludes: Vec<ExcludePattern> = Vec::new();
    let mut starting_file: Option<Vec<u8>> = None;
    let mut from_file: Option<Vec<u8>> = None;
    let mut to_file: Option<Vec<u8>> = None;
    let mut horizon_lines: usize = 0;

    let parsed = match parse_getopt_long(
        program_name,
        args,
        SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        loc,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_diffutils_getopt_err(sys, program_name, &err.stderr);
            return 2;
        }
    };

    let mut prev_digit = false;
    for ev in parsed.events {
        let is_digit = matches!(ev, OptEvent::Option { val, .. } if (b'0' as i32..=b'9' as i32).contains(&val));
        if !is_digit {
            prev_digit = false;
        }
        let mut specify_style = |new_fmt: DiffFormat| -> Result<(), i32> {
            let same_kind = matches!(
                (fmt_opt, new_fmt),
                (Some(DiffFormat::Normal), DiffFormat::Normal)
                    | (Some(DiffFormat::Context(_)), DiffFormat::Context(_))
                    | (Some(DiffFormat::Unified(_)), DiffFormat::Unified(_))
            );
            if fmt_opt.is_some() && !same_kind {
                return Err(emit_diff_try_help(
                    sys,
                    program_name,
                    b"conflicting output style options",
                ));
            }
            match (fmt_opt, new_fmt) {
                (Some(DiffFormat::Context(old)), DiffFormat::Context(n)) => {
                    fmt_opt = Some(DiffFormat::Context(old.max(n)));
                }
                (Some(DiffFormat::Unified(old)), DiffFormat::Unified(n)) => {
                    fmt_opt = Some(DiffFormat::Unified(old.max(n)));
                }
                _ => fmt_opt = Some(new_fmt),
            }
            Ok(())
        };

        match ev {
            OptEvent::Option { val, .. } if (b'0' as i32..=b'9' as i32).contains(&val) => {
                let d = (val - b'0' as i32) as usize;
                let cur = if prev_digit { ocontext.unwrap_or(0) } else { 0 };
                ocontext = Some(cur.saturating_mul(10).saturating_add(d));
                prev_digit = true;
            }
            OptEvent::Option { val: OPT_NORMAL, .. } => {
                if let Err(c) = specify_style(DiffFormat::Normal) {
                    return c;
                }
            }
            OptEvent::Option { val, .. } if val == b'q' as i32 => brief = true,
            OptEvent::Option { val, .. } if val == b's' as i32 => report_identical = true,
            OptEvent::Option { val, .. } if val == b'c' as i32 => {
                if let Err(c) = specify_style(DiffFormat::Context(3)) {
                    return c;
                }
            }
            OptEvent::Option { val, arg } if val == b'C' as i32 => {
                let n = if let Some(a) = arg {
                    match core::str::from_utf8(a).ok().and_then(|s| s.parse::<usize>().ok()) {
                        Some(v) => v,
                        None => {
                            let mut body = b"invalid context length ".to_vec();
                            body.extend_from_slice(&quote_locale(a, loc));
                            return emit_diff_try_help(sys, program_name, &body);
                        }
                    }
                } else {
                    3
                };
                if let Err(c) = specify_style(DiffFormat::Context(n)) {
                    return c;
                }
                explicit_context = true;
            }
            OptEvent::Option { val, .. } if val == b'u' as i32 => {
                if let Err(c) = specify_style(DiffFormat::Unified(3)) {
                    return c;
                }
            }
            OptEvent::Option { val, arg } if val == b'U' as i32 => {
                let n = if let Some(a) = arg {
                    match core::str::from_utf8(a).ok().and_then(|s| s.parse::<usize>().ok()) {
                        Some(v) => v,
                        None => {
                            let mut body = b"invalid context length ".to_vec();
                            body.extend_from_slice(&quote_locale(a, loc));
                            return emit_diff_try_help(sys, program_name, &body);
                        }
                    }
                } else {
                    3
                };
                if let Err(c) = specify_style(DiffFormat::Unified(n)) {
                    return c;
                }
                explicit_context = true;
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'L' as i32 => {
                if labels.len() >= 2 {
                    return emit_diff_fatal(sys, program_name, b"too many file label options");
                }
                labels.push(a.to_vec());
            }
            OptEvent::Option { val, .. } if val == b'r' as i32 => recursive = true,
            OptEvent::Option { val, .. } if val == b'N' as i32 => new_file = true,
            OptEvent::Option { val, .. } if val == b'P' as i32 => unidirectional_new_file = true,
            OptEvent::Option { val, .. } if val == b'i' as i32 => opts.ignore_case = true,
            OptEvent::Option { val, .. } if val == b'E' as i32 => opts.ignore_tab_expansion = true,
            OptEvent::Option { val, .. } if val == b'Z' as i32 => opts.ignore_trailing_space = true,
            OptEvent::Option { val, .. } if val == b'b' as i32 => opts.ignore_space_change = true,
            OptEvent::Option { val, .. } if val == b'w' as i32 => opts.ignore_all_space = true,
            OptEvent::Option { val, .. } if val == b'B' as i32 => opts.ignore_blank_lines = true,
            OptEvent::Option { val, .. } if val == b'a' as i32 => opts.text = true,
            OptEvent::Option { val, .. } if val == b't' as i32 => expand_tabs = true,
            OptEvent::Option { val, .. } if val == b'T' as i32 => initial_tab = true,
            OptEvent::Option { val, .. } if val == b'd' as i32 => {}
            OptEvent::Option { val, .. } if val == b'H' as i32 => {}
            OptEvent::Option { val, .. } if val == b'h' as i32 => {}
            OptEvent::Option { val, .. } if val == b'p' as i32 => {
                show_c_function = true;
                if let Ok(re) = compile_regex(b"^[[:alpha:]$_]", RegexSyntax::PosixBasicNewline) {
                    function_regexes.push(re);
                }
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'F' as i32 => {
                match compile_regex(a, RegexSyntax::PosixBasicNewline) {
                    Ok(re) => function_regexes.push(re),
                    Err(err_msg) => {
                        let mut body = squote_diff(a, loc);
                        push_bytes!(body, b": ", err_msg);
                        return emit_diff_fatal(sys, program_name, &body);
                    }
                }
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'I' as i32 => {
                match compile_regex(a, RegexSyntax::PosixBasicNewline) {
                    Ok(re) => ignore_regexes.push(re),
                    Err(err_msg) => {
                        let mut body = squote_diff(a, loc);
                        push_bytes!(body, b": ", err_msg);
                        return emit_diff_fatal(sys, program_name, &body);
                    }
                }
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'x' as i32 => {
                excludes.push(ExcludePattern {
                    pattern: a.to_vec(),
                    casefold: ignore_file_name_case,
                });
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'X' as i32 => {
                let data = if a == b"-" {
                    read_stdin_all(sys)
                } else {
                    match sys.read_file(a) {
                        Ok(d) => d,
                        Err(e) => {
                            emit_path_errno(sys, program_name, a, e);
                            return 2;
                        }
                    }
                };
                let (lines, _) = split_lines_no_eol(&data);
                for pat in lines {
                    excludes.push(ExcludePattern {
                        pattern: pat.to_vec(),
                        casefold: ignore_file_name_case,
                    });
                }
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'S' as i32 => {
                if let Some(ref prev) = starting_file {
                    if prev.as_slice() != a {
                        let mut body = b"conflicting -S option value ".to_vec();
                        body.extend_from_slice(&quote_locale(a, loc));
                        return emit_diff_try_help(sys, program_name, &body);
                    }
                }
                starting_file = Some(a.to_vec());
            }
            OptEvent::Option { val: OPT_BINARY, .. } => binary = true,
            OptEvent::Option { val: OPT_COLOR, arg } => {
                color_mode = match arg {
                    None | Some(b"auto") => ColorMode::Auto,
                    Some(b"always") => ColorMode::Always,
                    Some(b"never") => ColorMode::Never,
                    Some(other) => {
                        let mut body = b"invalid color ".to_vec();
                        body.extend_from_slice(&quote_locale(other, loc));
                        return emit_diff_try_help(sys, program_name, &body);
                    }
                };
            }
            OptEvent::Option { val: OPT_FROM_FILE, arg: Some(a) } => {
                if let Some(ref prev) = from_file {
                    if prev.as_slice() != a {
                        let mut body = b"conflicting --from-file option value ".to_vec();
                        body.extend_from_slice(&quote_locale(a, loc));
                        return emit_diff_try_help(sys, program_name, &body);
                    }
                }
                from_file = Some(a.to_vec());
            }
            OptEvent::Option { val: OPT_TO_FILE, arg: Some(a) } => {
                if let Some(ref prev) = to_file {
                    if prev.as_slice() != a {
                        let mut body = b"conflicting --to-file option value ".to_vec();
                        body.extend_from_slice(&quote_locale(a, loc));
                        return emit_diff_try_help(sys, program_name, &body);
                    }
                }
                to_file = Some(a.to_vec());
            }
            OptEvent::Option { val: OPT_HORIZON_LINES, arg: Some(a) } => {
                let h = match core::str::from_utf8(a).ok().and_then(|s| s.parse::<usize>().ok()) {
                    Some(v) => v,
                    None => {
                        let mut body = b"invalid horizon length ".to_vec();
                        body.extend_from_slice(&quote_locale(a, loc));
                        return emit_diff_try_help(sys, program_name, &body);
                    }
                };
                horizon_lines = horizon_lines.max(h);
            }
            OptEvent::Option { val: OPT_IGNORE_FN_CASE, .. } => ignore_file_name_case = true,
            OptEvent::Option { val: OPT_NO_IGNORE_FN_CASE, .. } => ignore_file_name_case = false,
            OptEvent::Option { val: OPT_INHIBIT_HUNK_MERGE, .. } => {}
            OptEvent::Option { val: OPT_NO_DEREF, .. } => no_dereference = true,
            OptEvent::Option { val: OPT_STRIP_TRAILING_CR, .. } => opts.strip_trailing_cr = true,
            OptEvent::Option { val: OPT_SUPPRESS_BLANK_EMPTY, .. } => suppress_blank_empty = true,
            OptEvent::Option { val: OPT_TABSIZE, arg: Some(a) } => {
                let ts = match core::str::from_utf8(a).ok().and_then(|s| s.parse::<usize>().ok()) {
                    Some(v) if v > 0 && v <= usize::MAX - 3 => v,
                    _ => {
                        let mut body = b"invalid tabsize ".to_vec();
                        body.extend_from_slice(&quote_locale(a, loc));
                        return emit_diff_try_help(sys, program_name, &body);
                    }
                };
                if tabsize.is_some_and(|prev| prev != ts) {
                    return emit_diff_fatal(sys, program_name, b"conflicting tabsize options");
                }
                tabsize = Some(ts);
            }
            OptEvent::Option { val: OPT_NO_DIRECTORY, .. } => no_directory = true,
            OptEvent::Option { val: OPT_PRESUME_TTY, .. } => presume_output_tty = true,
            OptEvent::Option { val, .. } if val == b'v' as i32 => {
                return match write_stdout_checked(sys, program_name, DIFF_VERSION, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Version => {
                return match write_stdout_checked(sys, program_name, DIFF_VERSION, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Help => {
                let mut msg = Vec::new();
                push_bytes!(msg, b"Usage: ", program_name, b' ', DIFF_HELP_TAIL);
                return match write_stdout_checked(sys, program_name, &msg, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            _ => {}
        }
    }
    let operands = parsed.operands;

    if color_mode == ColorMode::Auto && sys.env_var(b"TERM").as_deref() == Some(b"dumb") {
        color_mode = ColorMode::Never;
    }
    let output_is_tty = presume_output_tty || sys.is_tty(1);
    let colors_enabled = match color_mode {
        ColorMode::Never => false,
        ColorMode::Always => true,
        ColorMode::Auto => output_is_tty,
    };

    let mut fmt = match fmt_opt {
        Some(f) => f,
        None => {
            if show_c_function {
                DiffFormat::Context(3)
            } else {
                DiffFormat::Normal
            }
        }
    };
    if let Some(oc) = ocontext {
        match fmt {
            DiffFormat::Context(c) if c < oc || (oc < c && !explicit_context) => {
                fmt = DiffFormat::Context(oc);
            }
            DiffFormat::Unified(c) if c < oc || (oc < c && !explicit_context) => {
                fmt = DiffFormat::Unified(oc);
            }
            _ => {}
        }
    }
    let _ = horizon_lines;

    let posixly_correct = is_posixly_correct(sys);
    let switch_string = build_switch_string(args, SPECS, posixly_correct, loc);
    let tz = TzSpec::from_sys(sys);

    let cfg = DiffConfig {
        fmt,
        brief,
        opts,
        report_identical,
        recursive,
        new_file,
        unidirectional_new_file,
        no_dereference,
        no_directory,
        ignore_file_name_case,
        tabsize: tabsize.unwrap_or(8),
        expand_tabs,
        initial_tab,
        suppress_blank_empty,
        binary,
        colors_enabled,
        ignore_regexes,
        function_regexes,
        excludes,
        starting_file,
        switch_string,
        locale: loc,
        tz,
    };

    let mut status = 0u8;
    let mut out = Vec::new();

    if let Some(ref ff) = from_file {
        if to_file.is_some() {
            return emit_diff_fatal(sys, program_name, b"--from-file and --to-file both specified");
        }
        for &op in &operands {
            let st = compare_top_pair(sys, program_name, ff, op, &labels, &cfg, &mut out);
            status = diff_merge_status(status, st);
        }
    } else if let Some(ref tf) = to_file {
        for &op in &operands {
            let st = compare_top_pair(sys, program_name, op, tf, &labels, &cfg, &mut out);
            status = diff_merge_status(status, st);
        }
    } else {
        if operands.len() < 2 {
            return emit_missing_operand(sys, program_name);
        }
        if operands.len() > 2 {
            let mut body = b"extra operand ".to_vec();
            body.extend_from_slice(&quote_locale(operands[2], loc));
            return emit_diff_try_help(sys, program_name, &body);
        }
        status = compare_top_pair(
            sys,
            program_name,
            operands[0],
            operands[1],
            &labels,
            &cfg,
            &mut out,
        );
    }

    if !out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, program_name, &out, 2) {
            return c;
        }
    }
    finish_stdout(sys, program_name, status as i32, 2)
}

fn build_switch_string(
    args: &[&[u8]],
    specs: &[OptSpec<'_>],
    posixly_correct: bool,
    locale: LocaleKind,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if a == b"--" {
            break;
        }
        if a == b"-" || !a.starts_with(b"-") {
            if posixly_correct {
                break;
            }
            i += 1;
            continue;
        }
        let mut take_next = false;
        if let Some(long_part) = a.strip_prefix(b"--") {
            if !long_part.contains(&b'=') {
                if let Some(sp) = specs.iter().find(|s| {
                    !s.long.is_empty() && s.long.as_bytes().starts_with(long_part)
                }) {
                    if sp.arg_kind == OptArgKind::Required {
                        take_next = true;
                    }
                }
            }
        } else {
            let short_bytes = &a[1..];
            let mut k = 0usize;
            while k < short_bytes.len() {
                let ch = short_bytes[k];
                if let Some(sp) = specs.iter().find(|s| s.short == Some(ch)) {
                    if sp.arg_kind == OptArgKind::Required {
                        if k + 1 >= short_bytes.len() {
                            take_next = true;
                        }
                        break;
                    } else if sp.arg_kind == OptArgKind::Optional {
                        break;
                    }
                }
                k += 1;
            }
        }
        push_bytes!(out, b' ', &quote_with_style(a, QuotingStyle::Shell, locale));
        if take_next && i + 1 < args.len() {
            i += 1;
            push_bytes!(out, b' ', &quote_with_style(args[i], QuotingStyle::Shell, locale));
        }
        i += 1;
    }
    out
}

fn read_stdin_dir_entry(
    sys: &mut dyn Sys,
    base: &[u8],
    ignore_case: bool,
    no_dereference: bool,
) -> Result<(Vec<u8>, FileStat, Option<Vec<u8>>), i32> {
    let saved_fd = sys.open_dir_readonly(b".");
    let saved_cwd = if saved_fd.is_err() {
        sys.getcwd().ok()
    } else {
        None
    };
    if let Err(e) = sys.fchdir_fd(0) {
        if let Ok(fd) = saved_fd {
            let _ = sys.close_fd(fd);
        }
        return Err(e);
    }
    let rel_path = find_dir_file_pathname(sys, b".", base, ignore_case);
    let entry_name = rel_path.strip_prefix(b"./").unwrap_or(&rel_path).to_vec();
    let st_res = sys.stat(&entry_name, !no_dereference);
    let data_res = match &st_res {
        Ok(s) if (s.mode & 0o170000) == 0o100000 => Some(sys.read_file(&entry_name)),
        _ => None,
    };
    if let Ok(fd) = saved_fd {
        let _ = sys.fchdir_fd(fd);
        let _ = sys.close_fd(fd);
    } else if let Some(ref cwd) = saved_cwd {
        let _ = sys.chdir(cwd);
    }
    let st = st_res?;
    let data = match data_res {
        Some(Ok(d)) => Some(d),
        Some(Err(e)) => return Err(e),
        None => None,
    };
    Ok((entry_name, st, data))
}

fn compare_top_pair(
    sys: &mut dyn Sys,
    prog: &[u8],
    raw_p1: &[u8],
    raw_p2: &[u8],
    labels: &[Vec<u8>],
    cfg: &DiffConfig,
    out: &mut Vec<u8>,
) -> u8 {
    if raw_p1 == b"-" && raw_p2 == b"-" {
        return 0;
    }

    let mut p1_buf = raw_p1.to_vec();
    let mut p2_buf = raw_p2.to_vec();
    let mut preloaded_d1: Option<Vec<u8>> = None;
    let mut preloaded_d2: Option<Vec<u8>> = None;

    let mut st1 = if raw_p1 == b"-" {
        sys.fstat_fd(0).ok().map(Ok)
    } else {
        Some(sys.stat(raw_p1, !cfg.no_dereference))
    };
    let mut st2 = if raw_p2 == b"-" {
        sys.fstat_fd(0).ok().map(Ok)
    } else {
        Some(sys.stat(raw_p2, !cfg.no_dereference))
    };

    let is_dir1 = matches!(st1, Some(Ok(s)) if (s.mode & 0o170000) == 0o040000);
    let is_dir2 = matches!(st2, Some(Ok(s)) if (s.mode & 0o170000) == 0o040000);

    if !cfg.no_directory && is_dir1 != is_dir2 {
        if is_dir1 {
            if raw_p2 == b"-" {
                let _ = emit_diff_fatal(sys, prog, b"cannot compare '-' to a directory");
                return 2;
            }
            if raw_p1 == b"-" {
                match read_stdin_dir_entry(
                    sys,
                    last_path_component(raw_p2),
                    cfg.ignore_file_name_case,
                    cfg.no_dereference,
                ) {
                    Ok((entry_name, st, data_opt)) => {
                        p1_buf = join_dir_entry(b"-", &entry_name);
                        st1 = Some(Ok(st));
                        preloaded_d1 = data_opt;
                    }
                    Err(e) => {
                        p1_buf = join_dir_entry(b"-", last_path_component(raw_p2));
                        st1 = Some(Err(e));
                    }
                }
            } else {
                p1_buf = find_dir_file_pathname(
                    sys,
                    raw_p1,
                    last_path_component(raw_p2),
                    cfg.ignore_file_name_case,
                );
                st1 = Some(sys.stat(&p1_buf, !cfg.no_dereference));
            }
        } else {
            if raw_p1 == b"-" {
                let _ = emit_diff_fatal(sys, prog, b"cannot compare '-' to a directory");
                return 2;
            }
            if raw_p2 == b"-" {
                match read_stdin_dir_entry(
                    sys,
                    last_path_component(raw_p1),
                    cfg.ignore_file_name_case,
                    cfg.no_dereference,
                ) {
                    Ok((entry_name, st, data_opt)) => {
                        p2_buf = join_dir_entry(b"-", &entry_name);
                        st2 = Some(Ok(st));
                        preloaded_d2 = data_opt;
                    }
                    Err(e) => {
                        p2_buf = join_dir_entry(b"-", last_path_component(raw_p1));
                        st2 = Some(Err(e));
                    }
                }
            } else {
                p2_buf = find_dir_file_pathname(
                    sys,
                    raw_p2,
                    last_path_component(raw_p1),
                    cfg.ignore_file_name_case,
                );
                st2 = Some(sys.stat(&p2_buf, !cfg.no_dereference));
            }
        }
    }

    let p1 = p1_buf.as_slice();
    let p2 = p2_buf.as_slice();

    let miss1 = matches!(st1, Some(Err(e)) if e == 2 || e == 20)
        && !matches!(st2, Some(Err(e)) if e == 2 || e == 20);
    let miss2 = matches!(st2, Some(Err(e)) if e == 2 || e == 20)
        && !matches!(st1, Some(Err(e)) if e == 2 || e == 20);
    let treat_miss1 = miss1 && (cfg.new_file || cfg.unidirectional_new_file);
    let treat_miss2 = miss2 && cfg.new_file;

    if !treat_miss1 {
        if let Some(Err(e)) = st1 {
            emit_path_errno(sys, prog, p1, e);
            return 2;
        }
    }
    if !treat_miss2 {
        if let Some(Err(e)) = st2 {
            emit_path_errno(sys, prog, p2, e);
            return 2;
        }
    }

    let s1_ok = st1.and_then(|r| r.ok());
    let s2_ok = st2.and_then(|r| r.ok());
    let d1_is_dir = s1_ok.is_some_and(|s| (s.mode & 0o170000) == 0o040000);
    let d2_is_dir = s2_ok.is_some_and(|s| (s.mode & 0o170000) == 0o040000);

    if (d1_is_dir && d2_is_dir)
        || (cfg.recursive && ((d1_is_dir && treat_miss2) || (d2_is_dir && treat_miss1)))
    {
        if let (Some(left), Some(right)) = (s1_ok, s2_ok) {
            if same_directory(&left, &right) {
                return 0;
            }
        }
        let mut status = 0u8;
        compare_dirs(
            sys,
            prog,
            p1,
            p2,
            d1_is_dir,
            d2_is_dir,
            true,
            cfg,
            &mut status,
            out,
        );
        return status;
    }

    if let (Some(s1), Some(s2)) = (s1_ok, s2_ok) {
        let lnk1 = (s1.mode & 0o170000) == 0o120000;
        let lnk2 = (s2.mode & 0o170000) == 0o120000;
        if lnk1 != lnk2 {
            let la = labels.first().map_or(p1, |v| v.as_slice());
            let lb = labels.get(1).map_or(p2, |v| v.as_slice());
            push_bytes!(out,
                b"File ", la, b" is a ", file_type_label(s1.mode), b" while file ", lb, b" is a ",
                file_type_label(s2.mode)
            );
            out.push(b'\n');
            return 1;
        }
        if lnk1 && lnk2 {
            let t1 = match sys.readlink(p1) {
                Ok(t) => t,
                Err(e) => {
                    emit_path_errno(sys, prog, p1, e);
                    return 2;
                }
            };
            let t2 = match sys.readlink(p2) {
                Ok(t) => t,
                Err(e) => {
                    emit_path_errno(sys, prog, p2, e);
                    return 2;
                }
            };
            if t1 == t2 {
                if cfg.report_identical {
                    let la = labels.first().map_or(p1, |v| v.as_slice());
                    let lb = labels.get(1).map_or(p2, |v| v.as_slice());
                    push_bytes!(out, b"Files ", la, b" and ", lb, b" are identical\n");
                }
                return 0;
            }
            let loc = current_locale(sys);
            push_bytes!(out,
                b"Symbolic links ", &quote_locale(p1, loc), b" -> ", &quote_locale(&t1, loc),
                b" and ", &quote_locale(p2, loc), b" -> ", &quote_locale(&t2, loc), b" differ\n"
            );
            return 1;
        }
    }

    let d1 = if treat_miss1 {
        Vec::new()
    } else if let Some(d) = preloaded_d1 {
        d
    } else if p1 == b"-" {
        read_stdin_all(sys)
    } else {
        match sys.read_file(p1) {
            Ok(d) => d,
            Err(e) => {
                emit_path_errno(sys, prog, p1, e);
                return 2;
            }
        }
    };
    let d2 = if treat_miss2 {
        Vec::new()
    } else if let Some(d) = preloaded_d2 {
        d
    } else if p2 == b"-" {
        read_stdin_all(sys)
    } else {
        match sys.read_file(p2) {
            Ok(d) => d,
            Err(e) => {
                emit_path_errno(sys, prog, p2, e);
                return 2;
            }
        }
    };

    if cfg.brief
        && cfg.binary
        && !cfg.opts.ignore_case
        && !cfg.opts.ignore_blank_lines
        && !cfg.opts.strip_trailing_cr
        && !cfg.opts.ignore_all_space
        && !cfg.opts.ignore_space_change
        && !cfg.opts.ignore_tab_expansion
        && !cfg.opts.ignore_trailing_space
        && cfg.ignore_regexes.is_empty()
        && d1.len() != d2.len()
    {
        let la = labels.first().map_or_else(|| squote_diff(p1, cfg.locale), |v| v.clone());
        let lb = labels.get(1).map_or_else(|| squote_diff(p2, cfg.locale), |v| v.clone());
        push_bytes!(out, b"Files ", &la, b" and ", &lb, b" differ\n");
        return 1;
    }

    let mt1 = if raw_p1 == b"-" && !is_dir1 {
        sys.clock_realtime_timespec().unwrap_or((0, 0))
    } else {
        s1_ok.map_or((0, 0), |s| (s.mtime_sec, s.mtime_nsec))
    };
    let mt2 = if raw_p2 == b"-" && !is_dir2 {
        sys.clock_realtime_timespec().unwrap_or((0, 0))
    } else {
        s2_ok.map_or((0, 0), |s| (s.mtime_sec, s.mtime_nsec))
    };
    let la = labels.first().map_or(p1, |v| v.as_slice());
    let lb = labels.get(1).map_or(p2, |v| v.as_slice());
    let mta_opt = if !labels.is_empty() { None } else { Some(mt1) };
    let mtb_opt = if labels.len() >= 2 { None } else { Some(mt2) };
    let (st, file_out) = diff_file_pair(&d1, &d2, la, lb, mta_opt, mtb_opt, cfg, None);
    out.extend_from_slice(&file_out);
    if st == 0 && cfg.report_identical {
        push_bytes!(out, b"Files ", la, b" and ", lb, b" are identical\n");
    }
    st
}

fn same_directory(left: &FileStat, right: &FileStat) -> bool {
    left.ino != 0 && crate::copy_common::check_same_file(left, right)
}

#[allow(clippy::too_many_arguments)]
fn compare_dirs(
    sys: &mut dyn Sys,
    prog: &[u8],
    d1: &[u8],
    d2: &[u8],
    d1_exists: bool,
    d2_exists: bool,
    toplevel: bool,
    cfg: &DiffConfig,
    status: &mut u8,
    out: &mut Vec<u8>,
) {
    let mut read_filtered = |dir: &[u8], exists: bool| {
        if !exists {
            return Some(Vec::new());
        }
        let entries = match sys.read_dir(dir) {
            Ok(entries) => entries,
            Err(errno) => {
                emit_path_errno(sys, prog, dir, errno);
                return None;
            }
        };
        let mut names: Vec<Vec<u8>> = entries
            .into_iter()
            .map(|(n, _)| n)
            .filter(|n| {
                if n.as_slice() == b"." || n.as_slice() == b".." {
                    return false;
                }
                if toplevel {
                    if let Some(ref sf) = cfg.starting_file {
                        if compare_entry_names(n, sf, cfg.ignore_file_name_case) == Ordering::Less {
                            return false;
                        }
                    }
                }
                !is_excluded_name(n, &cfg.excludes)
            })
            .collect();
        rustbox_core::sort_records_by(&mut names, |a, b| {
            compare_entry_names(a, b, cfg.ignore_file_name_case).then_with(|| a.cmp(b))
        });
        Some(names)
    };

    let (Some(mut n1), Some(mut n2)) = (read_filtered(d1, d1_exists), read_filtered(d2, d2_exists)) else {
        *status = 2;
        return;
    };

    let mut i = 0usize;
    let mut j = 0usize;
    while i < n1.len() || j < n2.len() {
        let mut ord = match (n1.get(i), n2.get(j)) {
            (Some(a), Some(b)) => compare_entry_names(a, b, cfg.ignore_file_name_case),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => break,
        };
        if ord == Ordering::Equal && cfg.ignore_file_name_case {
            let raw_ord = n1[i].cmp(&n2[j]);
            if raw_ord != Ordering::Equal {
                let (lesser, lesser_idx, greater_name) = if raw_ord == Ordering::Less {
                    (&mut n1, i, n2[j].clone())
                } else {
                    (&mut n2, j, n1[i].clone())
                };
                for k in (lesser_idx + 1)..lesser.len() {
                    if compare_entry_names(&lesser[k], &greater_name, true) != Ordering::Equal {
                        break;
                    }
                    let c = lesser[k].cmp(&greater_name);
                    if c == Ordering::Equal {
                        let matched = lesser.remove(k);
                        lesser.insert(lesser_idx, matched);
                        break;
                    }
                    if c == Ordering::Greater {
                        break;
                    }
                }
            }
            ord = Ordering::Equal;
        }

        match ord {
            Ordering::Less => {
                let name = n1[i].clone();
                let p1 = join_dir_entry(d1, &name);
                let p2 = join_dir_entry(d2, &name);
                if cfg.new_file {
                    if let Ok(s1) = sys.stat(&p1, !cfg.no_dereference) {
                        if (s1.mode & 0o170000) == 0o040000 {
                            if cfg.recursive {
                                compare_dirs(sys, prog, &p1, &p2, true, false, false, cfg, status, out);
                            } else {
                                push_bytes!(out,
                                    b"Only in ", &squote_diff(d1, cfg.locale), b": ",
                                    &squote_diff(&name, cfg.locale)
                                );
                                out.push(b'\n');
                                *status = diff_merge_status(*status, 1);
                            }
                        } else if let Ok(data) = sys.read_file(&p1) {
                            let mt = (s1.mtime_sec, s1.mtime_nsec);
                            let (st, diff_out) = diff_file_pair(
                                &data,
                                b"",
                                &p1,
                                &p2,
                                Some(mt),
                                Some((0, 0)),
                                cfg,
                                Some((p1.as_slice(), p2.as_slice())),
                            );
                            *status = diff_merge_status(*status, st);
                            out.extend_from_slice(&diff_out);
                        }
                    }
                } else {
                    push_bytes!(out,
                        b"Only in ", &squote_diff(d1, cfg.locale), b": ",
                        &squote_diff(&name, cfg.locale)
                    );
                    out.push(b'\n');
                    *status = diff_merge_status(*status, 1);
                }
                i += 1;
            }
            Ordering::Greater => {
                let name = n2[j].clone();
                let p1 = join_dir_entry(d1, &name);
                let p2 = join_dir_entry(d2, &name);
                if cfg.new_file || cfg.unidirectional_new_file {
                    if let Ok(s2) = sys.stat(&p2, !cfg.no_dereference) {
                        if (s2.mode & 0o170000) == 0o040000 {
                            if cfg.recursive {
                                compare_dirs(sys, prog, &p1, &p2, false, true, false, cfg, status, out);
                            } else {
                                push_bytes!(out,
                                    b"Only in ", &squote_diff(d2, cfg.locale), b": ",
                                    &squote_diff(&name, cfg.locale)
                                );
                                out.push(b'\n');
                                *status = diff_merge_status(*status, 1);
                            }
                        } else if let Ok(data) = sys.read_file(&p2) {
                            let mt = (s2.mtime_sec, s2.mtime_nsec);
                            let (st, diff_out) = diff_file_pair(
                                b"",
                                &data,
                                &p1,
                                &p2,
                                Some((0, 0)),
                                Some(mt),
                                cfg,
                                Some((p1.as_slice(), p2.as_slice())),
                            );
                            *status = diff_merge_status(*status, st);
                            out.extend_from_slice(&diff_out);
                        }
                    }
                } else {
                    push_bytes!(out,
                        b"Only in ", &squote_diff(d2, cfg.locale), b": ",
                        &squote_diff(&name, cfg.locale)
                    );
                    out.push(b'\n');
                    *status = diff_merge_status(*status, 1);
                }
                j += 1;
            }
            Ordering::Equal => {
                let p1 = join_dir_entry(d1, &n1[i]);
                let p2 = join_dir_entry(d2, &n2[j]);
                if let (Ok(s1), Ok(s2)) = (
                    sys.stat(&p1, !cfg.no_dereference),
                    sys.stat(&p2, !cfg.no_dereference),
                ) {
                    let is_d1 = (s1.mode & 0o170000) == 0o040000;
                    let is_d2 = (s2.mode & 0o170000) == 0o040000;
                    let is_r1 = (s1.mode & 0o170000) == 0o100000;
                    let is_r2 = (s2.mode & 0o170000) == 0o100000;
                    let is_l1 = (s1.mode & 0o170000) == 0o120000;
                    let is_l2 = (s2.mode & 0o170000) == 0o120000;
                    if is_d1 && is_d2 {
                        if same_directory(&s1, &s2) {
                            i += 1;
                            j += 1;
                            continue;
                        }
                        if cfg.recursive {
                            compare_dirs(sys, prog, &p1, &p2, true, true, false, cfg, status, out);
                        } else {
                            push_bytes!(out,
                                b"Common subdirectories: ", &squote_diff(&p1, cfg.locale),
                                b" and ", &squote_diff(&p2, cfg.locale)
                            );
                            out.push(b'\n');
                        }
                    } else if is_l1 && is_l2 {
                        if let (Ok(t1), Ok(t2)) = (sys.readlink(&p1), sys.readlink(&p2)) {
                            if t1 != t2 {
                                let loc = cfg.locale;
                                push_bytes!(out,
                                    b"Symbolic links ", &quote_locale(&p1, loc), b" -> ",
                                    &quote_locale(&t1, loc), b" and ", &quote_locale(&p2, loc),
                                    b" -> ", &quote_locale(&t2, loc), b" differ\n"
                                );
                                *status = diff_merge_status(*status, 1);
                            } else if cfg.report_identical {
                                push_bytes!(out,
                                    b"Files ", &squote_diff(&p1, cfg.locale), b" and ",
                                    &squote_diff(&p2, cfg.locale), b" are identical\n"
                                );
                            }
                        }
                    } else if is_r1 && is_r2 {
                        if let (Ok(data1), Ok(data2)) = (sys.read_file(&p1), sys.read_file(&p2)) {
                            let (st, diff_out) = diff_file_pair(
                                &data1,
                                &data2,
                                &p1,
                                &p2,
                                Some((s1.mtime_sec, s1.mtime_nsec)),
                                Some((s2.mtime_sec, s2.mtime_nsec)),
                                cfg,
                                Some((p1.as_slice(), p2.as_slice())),
                            );
                            *status = diff_merge_status(*status, st);
                            out.extend_from_slice(&diff_out);
                            if st == 0 && cfg.report_identical {
                                push_bytes!(out,
                                    b"Files ", &squote_diff(&p1, cfg.locale), b" and ",
                                    &squote_diff(&p2, cfg.locale), b" are identical\n"
                                );
                            }
                        }
                    } else {
                        push_bytes!(out,
                            b"File ", &squote_diff(&p1, cfg.locale), b" is a ",
                            file_type_label(s1.mode), b" while file ",
                            &squote_diff(&p2, cfg.locale), b" is a ", file_type_label(s2.mode)
                        );
                        out.push(b'\n');
                        *status = diff_merge_status(*status, 1);
                    }
                }
                i += 1;
                j += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    fn run_diff_mock(sys: &mut MockSys, args: &[&[u8]]) -> i32 {
        run_diff(b"diff", args, sys)
    }

    fn set_file(sys: &mut MockSys, path: &[u8], data: &[u8]) {
        sys.files.insert(path.to_vec(), data.to_vec());
    }

    #[test]
    fn test_invalid_re_message() {
        let mut sys = MockSys::default();
        set_file(&mut sys, b"a", b"\n");
        set_file(&mut sys, b"b", b"b\n");
        let rc = run_diff_mock(&mut sys, &[b"-Ix", b"-I\\", b"a", b"b"]);
        assert_eq!(rc, 2);
        assert!(sys.stdout.is_empty());
        assert_eq!(sys.stderr, b"diff: '\\': Trailing backslash\n");
    }

    #[test]
    fn test_ignore_case_utf8() {
        let mut sys = MockSys::default();
        sys.env.push((b"LC_ALL".to_vec(), b"C.UTF-8".to_vec()));
        set_file(&mut sys, b"a", "AĀȀΆΑАӐḀἈＡ𐐀-Δ\n".as_bytes());
        set_file(&mut sys, b"b", "aāȁάαаӑḁἀａ𐐨-δ\n".as_bytes());
        let rc = run_diff_mock(&mut sys, &[b"-i", b"a", b"b"]);
        assert_eq!(rc, 0);
        assert!(sys.stdout.is_empty());
    }

    #[test]
    fn test_ignore_tab_expansion_controls_and_utf8() {
        let mut sys = MockSys::default();
        sys.env.push((b"LC_ALL".to_vec(), b"C.UTF-8".to_vec()));
        set_file(&mut sys, b"a", b"\r\x08\tx\n");
        set_file(&mut sys, b"b", b"\r\x08        x\n");
        assert_eq!(run_diff_mock(&mut sys, &[b"-E", b"a", b"b"]), 0);
        assert!(sys.stdout.is_empty());

        set_file(&mut sys, b"a2", "\t字字字xx\tx \t字 \txxx x\t\tx\n".as_bytes());
        set_file(&mut sys, b"b2", " \t字字字xx        x \t字 \txxx x\t\tx\n".as_bytes());
        assert_eq!(run_diff_mock(&mut sys, &[b"-E", b"a2", b"b2"]), 0);
        assert!(sys.stdout.is_empty());
    }

    #[test]
    fn test_ignore_matching_lines_keeps_intervening_context_hunk() {
        let mut sys = MockSys::default();
        set_file(&mut sys, b"a", b"1a\n2\n3a\n4\n5\n6\n");
        set_file(&mut sys, b"b", b"1b\n2\n3b\n4\n5\n6\n7\n");
        let rc = run_diff_mock(&mut sys, &[b"-u", b"--ignore-matching-lines", b"3", b"a", b"b"]);
        assert_eq!(rc, 1);
        let out = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out.contains("-3a\n+3b\n"));
        assert!(out.contains("@@ -1,6 +1,7 @@\n"));
    }

    #[test]
    fn test_no_newline_at_eof_context_and_mismatch() {
        let mut sys = MockSys::default();
        set_file(&mut sys, b"a", b"\n1");
        set_file(&mut sys, b"b", b"\n0\n\n1");
        let rc = run_diff_mock(&mut sys, &[b"--suppress-blank-empty", b"-U1", b"a", b"b"]);
        assert_eq!(rc, 1);
        let out = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out.ends_with(" 1\n\\ No newline at end of file\n"));

        let mut sys2 = MockSys::default();
        set_file(&mut sys2, b"a", b"\n1\n");
        set_file(&mut sys2, b"b", b"\n0\n\n1");
        let rc2 = run_diff_mock(&mut sys2, &[b"--suppress-blank-empty", b"-U1", b"a", b"b"]);
        assert_eq!(rc2, 1);
        let out2 = core::str::from_utf8(&sys2.stdout).unwrap();
        assert!(out2.contains("-1\n+0\n+\n+1\n\\ No newline at end of file\n"));
    }

    #[test]
    fn test_filename_quoting_and_timezone() {
        let mut sys = MockSys::default();
        sys.env.push((b"TZ".to_vec(), b"EST5".to_vec()));
        set_file(&mut sys, b"a/\t", b"tab\n");
        set_file(&mut sys, b"b/\x01", b"one\n");
        let rc = run_diff_mock(&mut sys, &[b"-u", b"a/\t", b"b/\x01"]);
        assert_eq!(rc, 1);
        let out = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out.contains("--- \"a/\\t\"\t"));
        assert!(out.contains("+++ \"b/\\001\"\t"));
        assert!(out.contains(" -0500\n"));
    }
}
