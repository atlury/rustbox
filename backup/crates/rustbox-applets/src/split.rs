// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::{
    Author, append_try_help, format_error, format_extra_operand, format_version_authors,
};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::limits::ResourceBudget;
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::{quote_locale, quote_shell_escape_always};
use rustbox_core::size::parse_unsigned_with_suffix_gnu;
use rustbox_sys::{AT_FDCWD, FileStat, Sys};

use crate::common::{
    current_locale, emit_stderr, finish_stdout, gnu_help, is_posixly_correct, write_stdout_checked,
};
use crate::safe_fs::split_parent_and_leaf;

const OPT_ADDITIONAL_SUFFIX: i32 = 256;
const OPT_NUMERIC_SUFFIXES: i32 = 258;
const OPT_HEX_SUFFIXES: i32 = 259;
const OPT_VERBOSE: i32 = 260;

const SPLIT_SPECS: [OptSpec<'static>; 24] = [
    OptSpec::req("suffix-length", b'a'),
    OptSpec::long_req("additional-suffix", OPT_ADDITIONAL_SUFFIX),
    OptSpec::req("bytes", b'b'),
    OptSpec::req("line-bytes", b'C'),
    OptSpec::short_flag(b'd'),
    OptSpec::long_opt("numeric-suffixes", OPT_NUMERIC_SUFFIXES),
    OptSpec::short_flag(b'x'),
    OptSpec::long_opt("hex-suffixes", OPT_HEX_SUFFIXES),
    OptSpec::flag("elide-empty-files", b'e'),
    OptSpec::req("lines", b'l'),
    OptSpec::req("number", b'n'),
    OptSpec::req("separator", b't'),
    OptSpec::flag("unbuffered", b'u'),
    OptSpec::long_flag("verbose", OPT_VERBOSE),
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

#[derive(Clone, Copy)]
enum SplitMode {
    Lines(u64),
    Bytes(u64),
    LineBytes(u64),
    ChunkBytes(usize, Option<usize>),
    ChunkLines(usize, Option<usize>),
    ChunkRound(usize, Option<usize>),
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    gnu_help(
        program_name,
        b" [OPTION]... [FILE [PREFIX]]\n\
Output pieces of FILE to PREFIXaa, PREFIXab, ...;\n\
default size is 1000 lines, and default PREFIX is 'x'.\n\n\
  -a, --suffix-length=N      generate suffixes of length N (default 2)\n\
      --additional-suffix=S  append an additional SUFFIX to file names\n\
  -b, --bytes=SIZE           put SIZE bytes per output file\n\
  -C, --line-bytes=SIZE      put at most SIZE bytes of records per output file\n\
  -d, --numeric-suffixes[=F] use numeric suffixes starting at 0 (or F)\n\
  -x, --hex-suffixes[=F]     use hex suffixes starting at 0 (or F)\n\
  -e, --elide-empty-files    do not generate empty output files with '-n'\n\
  -l, --lines=NUMBER         put NUMBER lines/records per output file\n\
  -n, --number=CHUNKS        generate CHUNKS output files (N, K/N, l/N, l/K/N, r/N, r/K/N)\n\
  -t, --separator=SEP        use SEP instead of newline as record separator\n\
  -u, --unbuffered           immediately copy input to output with '-n r/...'\n\
      --verbose              print a diagnostic before each output file is opened\n",
        b"",
        "split",
    )
}

fn parse_u64_strict(s: &[u8]) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let mut v = 0u64;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(v)
}

fn parse_chunks_spec(raw: &[u8]) -> Option<SplitMode> {
    let parse_nz = |s: &[u8]| -> Option<usize> {
        let v = usize::try_from(parse_u64_strict(s)?).ok()?;
        (v > 0).then_some(v)
    };
    let parts: Vec<&[u8]> = raw.split(|&b| b == b'/').collect();
    match parts.as_slice() {
        [n_s] => Some(SplitMode::ChunkBytes(parse_nz(n_s)?, None)),
        [b"l", n_s] => Some(SplitMode::ChunkLines(parse_nz(n_s)?, None)),
        [b"r", n_s] => Some(SplitMode::ChunkRound(parse_nz(n_s)?, None)),
        [k_s, n_s] => {
            let k = parse_nz(k_s)?;
            let n = parse_nz(n_s)?;
            (k <= n).then_some(SplitMode::ChunkBytes(n, Some(k)))
        }
        [b"l", k_s, n_s] => {
            let k = parse_nz(k_s)?;
            let n = parse_nz(n_s)?;
            (k <= n).then_some(SplitMode::ChunkLines(n, Some(k)))
        }
        [b"r", k_s, n_s] => {
            let k = parse_nz(k_s)?;
            let n = parse_nz(n_s)?;
            (k <= n).then_some(SplitMode::ChunkRound(n, Some(k)))
        }
        _ => None,
    }
}

struct SuffixGen<'a> {
    alphabet: &'a [u8],
    prefix: &'a [u8],
    add_suffix: &'a [u8],
    auto_widen: bool,
    digits: Vec<usize>,
    started: bool,
}

impl<'a> SuffixGen<'a> {
    fn new(
        alphabet: &'a [u8],
        prefix: &'a [u8],
        add_suffix: &'a [u8],
        suffix_len: Option<usize>,
        start_from: Option<&[u8]>,
    ) -> Result<Self, &'static [u8]> {
        let mut len = suffix_len.unwrap_or(2);
        if len > 256 {
            return Err(b"invalid suffix length");
        }
        let auto_widen = suffix_len.is_none() && start_from.is_none();
        let mut digits = vec![0usize; len];

        if let Some(st) = start_from {
            if st.is_empty() {
                return Err(b"invalid suffix start value");
            }
            let trimmed = {
                let nz = st.iter().position(|&b| b != alphabet[0]).unwrap_or(st.len().saturating_sub(1));
                &st[nz..]
            };
            if suffix_len.is_some() && trimmed.len() > len {
                return Err(b"numerical suffix start value is too large for the suffix length");
            }
            if suffix_len.is_none() && st.len() > len {
                len = st.len();
            }
            digits = vec![0usize; len];
            let src = if st.len() <= len { st } else { trimmed };
            let offset = len - src.len();
            for (i, &ch) in src.iter().enumerate() {
                let lc = ch.to_ascii_lowercase();
                let Some(pos) = alphabet.iter().position(|&a| a == lc) else {
                    return Err(b"invalid suffix start value");
                };
                digits[offset + i] = pos;
            }
        }
        Ok(Self {
            alphabet,
            prefix,
            add_suffix,
            auto_widen,
            digits,
            started: false,
        })
    }

    fn next_name(&mut self) -> Result<Vec<u8>, &'static [u8]> {
        let base = self.alphabet.len();
        if self.started {
            if self.auto_widen
                && self.digits.len() >= 2
                && self.digits[0] == base - 1
                && self.digits[1..].iter().all(|&d| d == 0)
            {
                // GNU dynamic suffix widening: e.g. yz -> zaaa (or 89 -> 9000)
                // Actually widening happens right when leading digit reaches base-1 and all trailing are base-1!
            }
            if self.auto_widen
                && !self.digits.is_empty()
                && self.digits[0] + 1 == base
                && self.digits[1..].iter().all(|&d| d + 1 == base)
            {
                // Switching e.g. yz -> zaaa: set leading to base-1, add 1 extra digit, zero rest
                let new_len = self.digits.len() + 1;
                self.digits = vec![0usize; new_len];
                self.digits[0] = base - 1;
                return Ok(self.render());
            }
            let mut carry = true;
            for d in self.digits.iter_mut().rev() {
                if *d + 1 < base {
                    *d += 1;
                    carry = false;
                    break;
                }
                *d = 0;
            }
            if carry {
                return Err(b"output file suffixes exhausted");
            }
        } else {
            self.started = true;
            if self.auto_widen && !self.digits.is_empty() && self.digits.len() >= 2 && self.digits[0] == base - 1 {
                self.digits.push(0);
            }
        }
        Ok(self.render())
    }

    fn render(&self) -> Vec<u8> {
        let mut name = Vec::with_capacity(self.prefix.len() + self.digits.len() + self.add_suffix.len());
        name.extend_from_slice(self.prefix);
        for &d in &self.digits {
            name.push(self.alphabet[d]);
        }
        name.extend_from_slice(self.add_suffix);
        name
    }
}

fn open_split_output(
    sys: &mut dyn Sys,
    program_name: &[u8],
    path: &[u8],
    in_stat: Option<&FileStat>,
    verbose: bool,
    locale: LocaleKind,
    budget: &mut ResourceBudget,
) -> Result<i32, i32> {
    if budget.record_entry().is_err() {
        emit_stderr(sys, &format_error(program_name, None, b"output file count exceeds resource budget"));
        return Err(1);
    }
    if verbose {
        let mut msg = b"creating file ".to_vec();
        push_bytes!(msg, &quote_shell_escape_always(path, locale), b'\n');
        if write_stdout_checked(sys, program_name, &msg, 1).is_err() {
            return Err(1);
        }
    }
    if let Some(ist) = in_stat {
        if let Ok(ost) = sys.stat(path, false) {
            if (ist.dev != 0 || ist.ino != 0) && ist.dev == ost.dev && ist.ino == ost.ino {
                let mut msg = quote_shell_escape_always(path, locale);
                msg.extend_from_slice(b" would overwrite input; aborting");
                emit_stderr(sys, &format_error(program_name, None, &msg));
                return Err(1);
            }
        }
    }
    let (parent, leaf) = match split_parent_and_leaf(path) {
        Ok(pair) => pair,
        Err(e) => {
            emit_stderr(sys, &format_error(program_name, Some(e), &quote_locale(path, locale)));
            return Err(1);
        }
    };
    let dirfd = if parent == b"." {
        AT_FDCWD
    } else {
        match sys.open_dir_at(AT_FDCWD, parent, true) {
            Ok(fd) => fd,
            Err(e) => {
                emit_stderr(sys, &format_error(program_name, Some(e), &quote_locale(path, locale)));
                return Err(1);
            }
        }
    };
    let fd_res = sys.open_create_at_nofollow(dirfd, leaf, 0o666, true, false);
    if dirfd != AT_FDCWD {
        let _ = sys.close_fd(dirfd);
    }
    match fd_res {
        Ok(fd) => Ok(fd),
        Err(e) => {
            emit_stderr(sys, &format_error(program_name, Some(e), &quote_locale(path, locale)));
            Err(1)
        }
    }
}

fn write_piece(
    sys: &mut dyn Sys,
    program_name: &[u8],
    sgen: &mut SuffixGen<'_>,
    data: &[u8],
    elide_empty: bool,
    in_stat: Option<&FileStat>,
    verbose: bool,
    locale: LocaleKind,
    budget: &mut ResourceBudget,
) -> Result<(), i32> {
    if data.is_empty() && elide_empty {
        return Ok(());
    }
    let name = match sgen.next_name() {
        Ok(n) => n,
        Err(msg) => {
            emit_stderr(sys, &format_error(program_name, None, msg));
            return Err(1);
        }
    };
    let fd = open_split_output(sys, program_name, &name, in_stat, verbose, locale, budget)?;
    let wres = sys.write_fd(fd, data);
    let cres = sys.close_fd(fd);
    if let Err(e) = wres.and(cres) {
        emit_stderr(sys, &format_error(program_name, Some(e), &quote_locale(&name, locale)));
        return Err(1);
    }
    Ok(())
}

fn read_all_bounded(
    sys: &mut dyn Sys,
    fd: i32,
    in_name: &[u8],
    program_name: &[u8],
    locale: LocaleKind,
    max_bytes: u64,
) -> Result<Vec<u8>, i32> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 32768];
    loop {
        let r = if fd == 0 {
            sys.read_stdin(&mut chunk)
        } else {
            sys.read_fd(fd, &mut chunk)
        };
        match r {
            Ok(0) => return Ok(out),
            Ok(n) => {
                if (out.len().saturating_add(n) as u64) > max_bytes {
                    emit_stderr(sys, &format_error(program_name, None, b"input exceeds resource budget"));
                    return Err(1);
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(4) => continue,
            Err(e) => {
                emit_stderr(sys, &format_error(program_name, Some(e), &quote_locale(in_name, locale)));
                return Err(1);
            }
        }
    }
}

fn split_records<'a>(data: &'a [u8], sep: u8) -> Vec<&'a [u8]> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut start = 0usize;
    for (i, &b) in data.iter().enumerate() {
        if b == sep {
            out.push(&data[start..=i]);
            start = i + 1;
        }
    }
    if start < data.len() {
        out.push(&data[start..]);
    }
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let mut suffix_len: Option<usize> = None;
    let mut add_suffix: Vec<u8> = Vec::new();
    let mut alphabet: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
    let mut start_from: Option<Vec<u8>> = None;
    let mut elide_empty = false;
    let mut verbose = false;
    let mut sep: Option<u8> = None;
    let mut mode_opt: Option<SplitMode> = None;
    let mut digit_acc: Option<u64> = None;
    let mut in_digits = false;

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPLIT_SPECS,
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

    for ev in parsed.events {
        let is_dig = matches!(ev, OptEvent::Option { val, .. } if (b'0' as i32..=b'9' as i32).contains(&val));
        if !is_dig && in_digits {
            in_digits = false;
        }
        match ev {
            OptEvent::Option { val, .. } if (b'0' as i32..=b'9' as i32).contains(&val) => {
                if mode_opt.is_some() && !in_digits {
                    let mut err = format_error(program_name, None, b"cannot split in more than one way");
                    append_try_help(&mut err, program_name);
                    emit_stderr(sys, &err);
                    return 1;
                }
                let d = u64::from((val - b'0' as i32) as u8);
                let prev = if in_digits { digit_acc.unwrap_or(0) } else { 0 };
                let Some(next) = prev.checked_mul(10).and_then(|v| v.checked_add(d)) else {
                    emit_stderr(sys, &format_error(program_name, None, b"invalid number of lines"));
                    return 1;
                };
                digit_acc = Some(next);
                mode_opt = Some(SplitMode::Lines(next));
                in_digits = true;
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'a' as i32 => {
                let Some(n) = parse_u64_strict(a).and_then(|v| usize::try_from(v).ok()) else {
                    emit_stderr(sys, &format_error(program_name, None, b"invalid suffix length"));
                    return 1;
                };
                suffix_len = Some(n);
            }
            OptEvent::Option { val: OPT_ADDITIONAL_SUFFIX, arg: Some(a) } => {
                if a.contains(&b'/') {
                    let mut msg = b"invalid suffix ".to_vec();
                    push_bytes!(msg, &quote_locale(a, locale), b", contains directory separator");
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    return 1;
                }
                add_suffix = a.to_vec();
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'b' as i32 || val == b'C' as i32 => {
                if mode_opt.is_some() {
                    let mut err = format_error(program_name, None, b"cannot split in more than one way");
                    append_try_help(&mut err, program_name);
                    emit_stderr(sys, &err);
                    return 1;
                }
                let Ok(sz_u128) = parse_unsigned_with_suffix_gnu(a, b"bEGKkMmPQRTYZ", true, true) else {
                    emit_stderr(sys, &format_error(program_name, None, b"invalid number of bytes"));
                    return 1;
                };
                let Ok(sz) = u64::try_from(sz_u128) else {
                    emit_stderr(sys, &format_error(program_name, None, b"invalid number of bytes"));
                    return 1;
                };
                if sz == 0 {
                    emit_stderr(sys, &format_error(program_name, None, b"invalid number of bytes"));
                    return 1;
                }
                mode_opt = Some(if val == b'b' as i32 {
                    SplitMode::Bytes(sz)
                } else {
                    SplitMode::LineBytes(sz)
                });
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'l' as i32 => {
                if mode_opt.is_some() {
                    let mut err = format_error(program_name, None, b"cannot split in more than one way");
                    append_try_help(&mut err, program_name);
                    emit_stderr(sys, &err);
                    return 1;
                }
                let Some(n) = parse_u64_strict(a).filter(|&v| v > 0) else {
                    emit_stderr(sys, &format_error(program_name, None, b"invalid number of lines"));
                    return 1;
                };
                mode_opt = Some(SplitMode::Lines(n));
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'n' as i32 => {
                if mode_opt.is_some() {
                    let mut err = format_error(program_name, None, b"cannot split in more than one way");
                    append_try_help(&mut err, program_name);
                    emit_stderr(sys, &err);
                    return 1;
                }
                let Some(cm) = parse_chunks_spec(a) else {
                    emit_stderr(sys, &format_error(program_name, None, b"invalid number of chunks"));
                    return 1;
                };
                mode_opt = Some(cm);
            }
            OptEvent::Option { val, .. } if val == b'd' as i32 => {
                alphabet = b"0123456789";
                start_from = None;
            }
            OptEvent::Option { val: OPT_NUMERIC_SUFFIXES, arg } => {
                alphabet = b"0123456789";
                start_from = arg.map(|a| a.to_vec());
            }
            OptEvent::Option { val, .. } if val == b'x' as i32 => {
                alphabet = b"0123456789abcdef";
                start_from = None;
            }
            OptEvent::Option { val: OPT_HEX_SUFFIXES, arg } => {
                alphabet = b"0123456789abcdef";
                start_from = arg.map(|a| a.to_vec());
            }
            OptEvent::Option { val, .. } if val == b'e' as i32 => elide_empty = true,
            OptEvent::Option { val, arg: Some(a) } if val == b't' as i32 => {
                let c = if a == b"\\0" {
                    0u8
                } else if a.len() == 1 {
                    a[0]
                } else if a.is_empty() {
                    emit_stderr(sys, &format_error(program_name, None, b"empty record separator"));
                    return 1;
                } else {
                    emit_stderr(sys, &format_error(program_name, None, b"multi-character tab"));
                    return 1;
                };
                if let Some(prev) = sep {
                    if prev != c {
                        emit_stderr(sys, &format_error(program_name, None, b"multiple separator characters specified"));
                        return 1;
                    }
                }
                sep = Some(c);
            }
            OptEvent::Option { val, .. } if val == b'u' as i32 => {}
            OptEvent::Option { val: OPT_VERBOSE, .. } => verbose = true,
            OptEvent::Help => {
                return match write_stdout_checked(sys, program_name, &help_text(program_name), 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Version => {
                let ver = format_version_authors(
                    "split",
                    &[
                        Author { ascii: "Torbjorn Granlund", utf8: "Torbjörn Granlund" },
                        Author { ascii: "Richard M. Stallman", utf8: "Richard M. Stallman" },
                    ],
                    locale,
                );
                return match write_stdout_checked(sys, program_name, &ver, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            _ => {}
        }
    }

    let mode = mode_opt.unwrap_or(SplitMode::Lines(1000));
    if matches!(mode, SplitMode::Lines(0)) {
        emit_stderr(sys, &format_error(program_name, None, b"invalid number of lines: '0'"));
        return 1;
    }
    let sep_byte = sep.unwrap_or(b'\n');

    if parsed.operands.len() > 2 {
        emit_stderr(sys, &format_extra_operand(program_name, parsed.operands[2], locale));
        return 1;
    }
    let in_file = parsed.operands.first().copied().unwrap_or(b"-");
    let prefix = parsed.operands.get(1).copied().unwrap_or(b"x");

    // Auto-ensure suffix length is wide enough for fixed N chunks
    if suffix_len.is_none() && start_from.is_none() {
        let min_chunks = match mode {
            SplitMode::ChunkBytes(n, None)
            | SplitMode::ChunkLines(n, None)
            | SplitMode::ChunkRound(n, None) => Some(n),
            _ => None,
        };
        if let Some(n) = min_chunks {
            let base = alphabet.len();
            let mut len = 2usize;
            let mut cap = base.saturating_mul(base);
            while cap < n {
                len += 1;
                cap = cap.saturating_mul(base);
            }
            suffix_len = Some(len);
        }
    }

    let mut sgen = match SuffixGen::new(
        alphabet,
        prefix,
        &add_suffix,
        suffix_len,
        start_from.as_deref(),
    ) {
        Ok(g) => g,
        Err(msg) => {
            emit_stderr(sys, &format_error(program_name, None, msg));
            return 1;
        }
    };

    let (in_fd, close_in) = if in_file == b"-" {
        (0, false)
    } else {
        match sys.open_file_read(in_file) {
            Ok(fd) => (fd, true),
            Err(e) => {
                let mut msg = b"cannot open ".to_vec();
                push_bytes!(msg, &quote_shell_escape_always(in_file, locale), b" for reading");
                emit_stderr(sys, &format_error(program_name, Some(e), &msg));
                return 1;
            }
        }
    };
    let in_stat = sys.fstat_fd(in_fd).ok();
    let mut budget = crate::security_gate::resource_budget_for_env(b"split", sys);

    let data = match read_all_bounded(sys, in_fd, in_file, program_name, locale, budget.max_item_bytes) {
        Ok(d) => d,
        Err(code) => {
            if close_in {
                let _ = sys.close_fd(in_fd);
            }
            return code;
        }
    };
    if close_in {
        let _ = sys.close_fd(in_fd);
    }

    let res: Result<(), i32> = (|| {
        match mode {
            SplitMode::Bytes(sz) => {
                let chunk_sz = usize::try_from(sz).unwrap_or(usize::MAX);
                for piece in data.chunks(chunk_sz) {
                    write_piece(
                        sys,
                        program_name,
                        &mut sgen,
                        piece,
                        elide_empty,
                        in_stat.as_ref(),
                        verbose,
                        locale,
                        &mut budget,
                    )?;
                }
            }
            SplitMode::Lines(nlines) => {
                let recs = split_records(&data, sep_byte);
                let group = usize::try_from(nlines).unwrap_or(usize::MAX);
                for grp in recs.chunks(group) {
                    let mut buf = Vec::new();
                    for r in grp {
                        buf.extend_from_slice(r);
                    }
                    write_piece(
                        sys,
                        program_name,
                        &mut sgen,
                        &buf,
                        elide_empty,
                        in_stat.as_ref(),
                        verbose,
                        locale,
                        &mut budget,
                    )?;
                }
            }
            SplitMode::LineBytes(max_b) => {
                let cap = usize::try_from(max_b).unwrap_or(usize::MAX);
                let recs = split_records(&data, sep_byte);
                let mut cur = Vec::new();
                for mut r in recs {
                    if !cur.is_empty() && cur.len() + r.len() > cap {
                        write_piece(
                            sys,
                            program_name,
                            &mut sgen,
                            &cur,
                            elide_empty,
                            in_stat.as_ref(),
                            verbose,
                            locale,
                            &mut budget,
                        )?;
                        cur.clear();
                    }
                    while r.len() > cap {
                        let (head, tail) = r.split_at(cap);
                        write_piece(
                            sys,
                            program_name,
                            &mut sgen,
                            head,
                            elide_empty,
                            in_stat.as_ref(),
                            verbose,
                            locale,
                            &mut budget,
                        )?;
                        r = tail;
                    }
                    cur.extend_from_slice(r);
                    if cur.len() == cap {
                        write_piece(
                            sys,
                            program_name,
                            &mut sgen,
                            &cur,
                            elide_empty,
                            in_stat.as_ref(),
                            verbose,
                            locale,
                            &mut budget,
                        )?;
                        cur.clear();
                    }
                }
                if !cur.is_empty() {
                    write_piece(
                        sys,
                        program_name,
                        &mut sgen,
                        &cur,
                        elide_empty,
                        in_stat.as_ref(),
                        verbose,
                        locale,
                        &mut budget,
                    )?;
                }
            }
            SplitMode::ChunkBytes(n, k_opt) => {
                if (n as u64) > budget.max_entries {
                    emit_stderr(
                        sys,
                        &format_error(program_name, None, b"input exceeds maximum entry count limit"),
                    );
                    return Err(1);
                }
                let total = data.len();
                let q = total / n;
                let rem = total % n;
                let mut pos = 0usize;
                for idx in 1..=n {
                    let len = q + usize::from(idx <= rem);
                    let slice = &data[pos..pos + len];
                    pos += len;
                    if let Some(k) = k_opt {
                        if idx == k && !slice.is_empty() {
                            write_stdout_checked(sys, program_name, slice, 1)?;
                        }
                    } else {
                        write_piece(
                            sys,
                            program_name,
                            &mut sgen,
                            slice,
                            elide_empty,
                            in_stat.as_ref(),
                            verbose,
                            locale,
                            &mut budget,
                        )?;
                    }
                }
            }
            SplitMode::ChunkLines(n, k_opt) => {
                if (n as u64) > budget.max_entries {
                    emit_stderr(
                        sys,
                        &format_error(program_name, None, b"input exceeds maximum entry count limit"),
                    );
                    return Err(1);
                }
                let recs = split_records(&data, sep_byte);
                let total = data.len();
                let mut rec_idx = 0usize;
                let mut bytes_emitted = 0usize;
                for idx in 1..=n {
                    let target_end =
                        usize::try_from((idx as u128).saturating_mul(total as u128) / (n as u128))
                            .unwrap_or(total);
                    let mut buf = Vec::new();
                    while rec_idx < recs.len() && (idx == n || bytes_emitted < target_end) {
                        buf.extend_from_slice(recs[rec_idx]);
                        bytes_emitted += recs[rec_idx].len();
                        rec_idx += 1;
                    }
                    if let Some(k) = k_opt {
                        if idx == k && !buf.is_empty() {
                            write_stdout_checked(sys, program_name, &buf, 1)?;
                        }
                    } else {
                        write_piece(
                            sys,
                            program_name,
                            &mut sgen,
                            &buf,
                            elide_empty,
                            in_stat.as_ref(),
                            verbose,
                            locale,
                            &mut budget,
                        )?;
                    }
                }
            }
            SplitMode::ChunkRound(n, k_opt) => {
                let recs = split_records(&data, sep_byte);
                if let Some(k) = k_opt {
                    let mut out = Vec::new();
                    for (ri, r) in recs.iter().enumerate() {
                        if (ri % n) + 1 == k {
                            out.extend_from_slice(r);
                        }
                    }
                    if !out.is_empty() {
                        write_stdout_checked(sys, program_name, &out, 1)?;
                    }
                } else {
                    let mut buckets: Vec<Vec<u8>> = vec![Vec::new(); n];
                    for (ri, r) in recs.iter().enumerate() {
                        buckets[ri % n].extend_from_slice(r);
                    }
                    for b in &buckets {
                        write_piece(
                            sys,
                            program_name,
                            &mut sgen,
                            b,
                            elide_empty,
                            in_stat.as_ref(),
                            verbose,
                            locale,
                            &mut budget,
                        )?;
                    }
                }
            }
        }
        Ok(())
    })();

    if let Err(code) = res {
        return code;
    }
    finish_stdout(sys, program_name, 0, 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn test_split_lines_numeric_suffix_and_additional_suffix() {
        let mut sys = MockSys::default();
        sys.stdin = b"a\nb\nc\nd\ne\n".to_vec();
        let rc = run(
            b"split",
            &[b"-l", b"2", b"-d", b"--additional-suffix=.part", b"-", b"out_"],
            &mut sys,
        );
        assert_eq!(rc, 0);
        assert_eq!(sys.files.get(b"out_00.part".as_slice()).unwrap(), b"a\nb\n");
        assert_eq!(sys.files.get(b"out_01.part".as_slice()).unwrap(), b"c\nd\n");
        assert_eq!(sys.files.get(b"out_02.part".as_slice()).unwrap(), b"e\n");
    }

    #[test]
    fn test_split_chunks_extract_and_round_robin() {
        let mut sys = MockSys::default();
        sys.stdin = b"1\n2\n3\n4\n".to_vec();
        assert_eq!(run(b"split", &[b"-n", b"r/2/2"], &mut sys), 0);
        assert_eq!(sys.stdout, b"2\n4\n");

        // Negative attacker test: symlink trap on output file rejected via O_NOFOLLOW!
        let mut s_sym = MockSys::default();
        s_sym.stdin = b"payload\n".to_vec();
        s_sym.files.insert(b"/etc/passwd".to_vec(), b"root:x:0:0\n".to_vec());
        s_sym.symlinks.insert(b"xaa".to_vec(), b"/etc/passwd".to_vec());
        assert_eq!(run(b"split", &[b"-l", b"1"], &mut s_sym), 1);
        assert_eq!(s_sym.files.get(b"/etc/passwd".as_slice()).unwrap(), b"root:x:0:0\n");
    }
}
