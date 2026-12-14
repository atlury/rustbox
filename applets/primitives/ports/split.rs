// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;
use alloc::{string::String, vec};
use rustbox_core::diag::{
    Author, append_try_help, format_error, format_extra_operand, format_version_authors,
};
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::limits::ResourceBudget;
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::{quote_locale, quote_shell_escape_always};
use rustbox_core::size::parse_unsigned_with_suffix_gnu;
use rustbox_sys::primitives::{Piece, Pieces, Sys};

use crate::common::{
    current_locale, emit_stderr, gnu_help, is_posixly_correct, write_stdout_checked,
};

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
    fixed_digits: usize,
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
                let nz = st
                    .iter()
                    .position(|&b| b != alphabet[0])
                    .unwrap_or(st.len().saturating_sub(1));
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
            fixed_digits: 0,
        })
    }

    fn next_name(&mut self) -> Result<Vec<u8>, &'static [u8]> {
        let base = self.alphabet.len();
        if self.started {
            let mut carry = true;
            for d in self.digits.iter_mut().rev() {
                if *d + 1 < base {
                    *d += 1;
                    carry = false;
                    break;
                }
                *d = 0;
            }
            if self.auto_widen && self.digits[self.fixed_digits] == base - 1 {
                self.fixed_digits += 1;
                self.digits.extend_from_slice(&[0, 0]);
            }
            if carry {
                return Err(b"output file suffixes exhausted");
            }
        } else {
            self.started = true;
        }
        Ok(self.render())
    }

    fn render(&self) -> Vec<u8> {
        let mut name =
            Vec::with_capacity(self.prefix.len() + self.digits.len() + self.add_suffix.len());
        name.extend_from_slice(self.prefix);
        for &d in &self.digits {
            name.push(self.alphabet[d]);
        }
        name.extend_from_slice(self.add_suffix);
        name
    }
}

struct Output<'a> {
    generator: SuffixGen<'a>,
    directory: Option<Pieces>,
    verbose: bool,
    locale: LocaleKind,
    program: &'a [u8],
    budget: ResourceBudget,
}
impl Output<'_> {
    fn next(&mut self, sys: &mut Sys) -> Result<Piece, String> {
        let name = self
            .generator
            .next_name()
            .map_err(|m| String::from_utf8_lossy(m).into_owned())?;
        self.budget
            .record_entry()
            .map_err(|_| "output count exceeds limit")?;
        if self.verbose {
            let mut msg = b"creating file ".to_vec();
            push_bytes!(msg, &quote_shell_escape_always(&name, self.locale), b'\n');
            write_stdout_checked(sys, self.program, &msg, 1)
                .map_err(|_| "write split diagnostic")?;
        }
        self.directory
            .as_ref()
            .ok_or("missing output directory")?
            .open(&name)
    }
    fn complete(&mut self, sys: &mut Sys, bytes: &[u8], elide: bool) -> Result<(), String> {
        if bytes.is_empty() && elide {
            return Ok(());
        }
        let file = self.next(sys)?;
        file.write(bytes)?;
        file.finish()
    }
}
fn stream_pieces(
    reader: &rustbox_sys::stream::Reader,
    mut consume: impl FnMut(&[u8]) -> Result<(), String>,
) -> Result<(), String> {
    let mut buf = [0; 32768];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        consume(&buf[..n])?;
    }
}
pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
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
                    let mut err =
                        format_error(program_name, None, b"cannot split in more than one way");
                    append_try_help(&mut err, program_name);
                    emit_stderr(sys, &err);
                    return 1;
                }
                let d = u64::from((val - b'0' as i32) as u8);
                let prev = if in_digits { digit_acc.unwrap_or(0) } else { 0 };
                let Some(next) = prev.checked_mul(10).and_then(|v| v.checked_add(d)) else {
                    emit_stderr(
                        sys,
                        &format_error(program_name, None, b"invalid number of lines"),
                    );
                    return 1;
                };
                digit_acc = Some(next);
                mode_opt = Some(SplitMode::Lines(next));
                in_digits = true;
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'a' as i32 => {
                let Some(n) = parse_u64_strict(a).and_then(|v| usize::try_from(v).ok()) else {
                    emit_stderr(
                        sys,
                        &format_error(program_name, None, b"invalid suffix length"),
                    );
                    return 1;
                };
                suffix_len = Some(n);
            }
            OptEvent::Option {
                val: OPT_ADDITIONAL_SUFFIX,
                arg: Some(a),
            } => {
                if a.contains(&b'/') {
                    let mut msg = b"invalid suffix ".to_vec();
                    push_bytes!(
                        msg,
                        &quote_locale(a, locale),
                        b", contains directory separator"
                    );
                    emit_stderr(sys, &format_error(program_name, None, &msg));
                    return 1;
                }
                add_suffix = a.to_vec();
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'b' as i32 || val == b'C' as i32 => {
                if mode_opt.is_some() {
                    let mut err =
                        format_error(program_name, None, b"cannot split in more than one way");
                    append_try_help(&mut err, program_name);
                    emit_stderr(sys, &err);
                    return 1;
                }
                let Ok(sz_u128) = parse_unsigned_with_suffix_gnu(a, b"bEGKkMmPQRTYZ", true, true)
                else {
                    emit_stderr(
                        sys,
                        &format_error(program_name, None, b"invalid number of bytes"),
                    );
                    return 1;
                };
                let Ok(sz) = u64::try_from(sz_u128) else {
                    emit_stderr(
                        sys,
                        &format_error(program_name, None, b"invalid number of bytes"),
                    );
                    return 1;
                };
                if sz == 0 {
                    emit_stderr(
                        sys,
                        &format_error(program_name, None, b"invalid number of bytes"),
                    );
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
                    let mut err =
                        format_error(program_name, None, b"cannot split in more than one way");
                    append_try_help(&mut err, program_name);
                    emit_stderr(sys, &err);
                    return 1;
                }
                let Some(n) = parse_u64_strict(a).filter(|&v| v > 0) else {
                    emit_stderr(
                        sys,
                        &format_error(program_name, None, b"invalid number of lines"),
                    );
                    return 1;
                };
                mode_opt = Some(SplitMode::Lines(n));
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'n' as i32 => {
                if mode_opt.is_some() {
                    let mut err =
                        format_error(program_name, None, b"cannot split in more than one way");
                    append_try_help(&mut err, program_name);
                    emit_stderr(sys, &err);
                    return 1;
                }
                let Some(cm) = parse_chunks_spec(a) else {
                    emit_stderr(
                        sys,
                        &format_error(program_name, None, b"invalid number of chunks"),
                    );
                    return 1;
                };
                mode_opt = Some(cm);
            }
            OptEvent::Option { val, .. } if val == b'd' as i32 => {
                alphabet = b"0123456789";
                start_from = None;
            }
            OptEvent::Option {
                val: OPT_NUMERIC_SUFFIXES,
                arg,
            } => {
                alphabet = b"0123456789";
                start_from = arg.map(|a| a.to_vec());
            }
            OptEvent::Option { val, .. } if val == b'x' as i32 => {
                alphabet = b"0123456789abcdef";
                start_from = None;
            }
            OptEvent::Option {
                val: OPT_HEX_SUFFIXES,
                arg,
            } => {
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
                    emit_stderr(
                        sys,
                        &format_error(program_name, None, b"empty record separator"),
                    );
                    return 1;
                } else {
                    emit_stderr(
                        sys,
                        &format_error(program_name, None, b"multi-character tab"),
                    );
                    return 1;
                };
                if let Some(prev) = sep {
                    if prev != c {
                        emit_stderr(
                            sys,
                            &format_error(
                                program_name,
                                None,
                                b"multiple separator characters specified",
                            ),
                        );
                        return 1;
                    }
                }
                sep = Some(c);
            }
            OptEvent::Option { val, .. } if val == b'u' as i32 => { /* Round-robin output always writes each available record fragment. */
            }
            OptEvent::Option {
                val: OPT_VERBOSE, ..
            } => verbose = true,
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
                        Author {
                            ascii: "Torbjorn Granlund",
                            utf8: "Torbjörn Granlund",
                        },
                        Author {
                            ascii: "Richard M. Stallman",
                            utf8: "Richard M. Stallman",
                        },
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
        emit_stderr(
            sys,
            &format_error(program_name, None, b"invalid number of lines: '0'"),
        );
        return 1;
    }
    let sep_byte = sep.unwrap_or(b'\n');

    if parsed.operands.len() > 2 {
        emit_stderr(
            sys,
            &format_extra_operand(program_name, parsed.operands[2], locale),
        );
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

    let sgen = match SuffixGen::new(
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

    let selected = matches!(
        mode,
        SplitMode::ChunkBytes(_, Some(_))
            | SplitMode::ChunkLines(_, Some(_))
            | SplitMode::ChunkRound(_, Some(_))
    );
    let (reader, outputs) = match Pieces::inputs(in_file, (!selected).then_some(prefix)) {
        Ok(pair) => pair,
        Err(e) => {
            emit_stderr(sys, &format_error(program_name, None, e.as_bytes()));
            return 1;
        }
    };
    let mut out = Output {
        generator: sgen,
        directory: outputs,
        verbose,
        program: program_name,
        locale,
        budget: ResourceBudget::archive_default(),
    };
    let result: Result<(), String> = (|| {
        if let SplitMode::Bytes(limit) | SplitMode::Lines(limit) = mode {
            let mut file: Option<Piece> = None;
            let mut used = 0u64;
            stream_pieces(&reader, |mut bytes| {
                while !bytes.is_empty() {
                    if file.is_none() {
                        file = Some(out.next(sys)?);
                    }
                    let remaining = limit - used;
                    let len = if matches!(mode, SplitMode::Bytes(_)) {
                        let n = (bytes.len() as u64).min(remaining);
                        used += n;
                        n as usize
                    } else {
                        let mut n = bytes.len();
                        for (i, &b) in bytes.iter().enumerate() {
                            if b == sep_byte {
                                used += 1;
                                if used == limit {
                                    n = i + 1;
                                    break;
                                }
                            }
                        }
                        n
                    };
                    if let Some(f) = &file {
                        f.write(&bytes[..len])?;
                    }
                    bytes = &bytes[len..];
                    if used == limit {
                        if let Some(f) = file.take() {
                            f.finish()?;
                        }
                        used = 0;
                    }
                }
                Ok(())
            })?;
            if let Some(f) = file {
                f.finish()?;
            }
            return Ok(());
        }
        if let SplitMode::ChunkRound(n, selected) = mode {
            if n as u64 > out.budget.max_entries {
                return Err("chunk count exceeds limit".into());
            }
            let mut files = Vec::new();
            let mut index = 0;
            stream_pieces(&reader, |bytes| {
                for part in bytes.split_inclusive(|&b| b == sep_byte) {
                    if let Some(k) = selected {
                        if k == index + 1 {
                            sys.write_stdout(part).map_err(|_| "write selected chunk")?
                        }
                    } else {
                        if files.len() == index {
                            files.push(out.next(sys)?);
                        }
                        files[index].write(part)?;
                    }
                    if part.ends_with(&[sep_byte]) {
                        index = (index + 1) % n;
                    }
                }
                Ok(())
            })?;
            if selected.is_none() && !elide_empty {
                for _ in files.len()..n {
                    out.next(sys)?.finish()?
                }
            }
            for f in files {
                f.finish()?;
            }
            return Ok(());
        }
        if let SplitMode::LineBytes(max) = mode {
            let cap = usize::try_from(max)
                .unwrap_or(usize::MAX)
                .min(out.budget.max_item_bytes.min(usize::MAX as u64) as usize);
            if cap == 0 {
                return Ok(());
            }
            let mut hold: Vec<u8> = Vec::new();
            let mut pos = 0usize;
            stream_pieces(&reader, |chunk| {
                if pos > 0 && (pos >= 65536 || pos * 2 >= hold.len()) {
                    hold.drain(..pos);
                    pos = 0;
                }
                hold.try_reserve(chunk.len())
                    .map_err(|_| "insufficient memory")?;
                hold.extend_from_slice(chunk);
                while hold.len() - pos >= cap {
                    let window = &hold[pos..pos + cap];
                    let len = rustbox_sedes::bytes::memrchr(sep_byte, window)
                        .map_or(cap, |i| i + 1);
                    out.complete(sys, &hold[pos..pos + len], elide_empty)?;
                    pos += len;
                }
                Ok(())
            })?;
            if pos < hold.len() {
                out.complete(sys, &hold[pos..], elide_empty)?;
            }
            return Ok(());
        }
        let mut data = Vec::new();
        stream_pieces(&reader, |chunk| {
            if (data.len() + chunk.len()) as u64 > out.budget.max_item_bytes {
                return Err("input exceeds resource limit".into());
            }
            data.try_reserve(chunk.len())
                .map_err(|_| "insufficient memory")?;
            data.extend_from_slice(chunk);
            Ok(())
        })?;
        if let SplitMode::ChunkBytes(n, selected) | SplitMode::ChunkLines(n, selected) = mode
        {
            if n as u64 > out.budget.max_entries {
                return Err("chunk count exceeds limit".into());
            }
            let total = data.len();
            let mut pos = 0usize;
            for i in 1..=n {
                let start = pos;
                let boundary = i * (total / n) + i.min(total % n);
                if pos < boundary {
                    pos = boundary;
                    if matches!(mode, SplitMode::ChunkLines(..)) && data[pos - 1] != sep_byte {
                        pos += data[pos..]
                            .iter()
                            .position(|&b| b == sep_byte)
                            .map_or(total - pos, |j| j + 1);
                    }
                }
                if let Some(k) = selected {
                    if k == i {
                        sys.write_stdout(&data[start..pos])
                            .map_err(|_| "write selected chunk")?;
                        break;
                    }
                } else {
                    out.complete(sys, &data[start..pos], elide_empty)?
                }
            }
        }
        Ok(())
    })();
    if let Err(e) = result {
        emit_stderr(sys, &format_error(program_name, None, e.as_bytes()));
        return 1;
    }
    0
}
