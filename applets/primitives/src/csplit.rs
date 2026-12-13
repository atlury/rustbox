// SPDX-License-Identifier: GPL-3.0-or-later
//! Context splitting with the local GNU BRE matcher. Keep lookbehind only for a
//! negative offset and retain the last search position across repeated patterns.
use super::{options, records::Records, write_fd};
use alloc::{collections::VecDeque, format, string::String, vec::Vec};
use rustbox_core::regex_bre::{CompiledRegex, RegexSyntax, compile_regex};
use rustbox_sys::{
    primitives::{Piece, Pieces},
    stream::Reader,
};

fn integer<T: core::str::FromStr>(b: &[u8]) -> Result<T, String> {
    core::str::from_utf8(b)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "invalid csplit number".into())
}

struct Suffix {
    left: Vec<u8>,
    right: Vec<u8>,
    flags: Vec<u8>,
    width: usize,
    precision: Option<usize>,
    conv: u8,
}
impl Suffix {
    fn parse(mut s: &[u8]) -> Result<Self, String> {
        let mut literal = Vec::new();
        let mut conversion = None;
        while let Some((&c, rest)) = s.split_first() {
            s = rest;
            if c != b'%' {
                literal.push(c);
                continue;
            }
            if let Some(rest) = s.strip_prefix(b"%") {
                literal.push(b'%');
                s = rest;
                continue;
            }
            if conversion.is_some() {
                return Err("multiple suffix conversions".into());
            }
            let flag = s.iter().take_while(|b| b"-0#'".contains(b)).count();
            let flags = s[..flag].to_vec();
            s = &s[flag..];
            let mut digits = || -> Result<usize, String> {
                let end = s.iter().take_while(|b| b.is_ascii_digit()).count();
                let n = if end == 0 { 0 } else { integer(&s[..end])? };
                s = &s[end..];
                if n > 255 {
                    Err("suffix exceeds Linux filename limit".into())
                } else {
                    Ok(n)
                }
            };
            let width = digits()?;
            let precision = if let Some(rest) = s.strip_prefix(b".") {
                s = rest;
                let end = s.iter().take_while(|b| b.is_ascii_digit()).count();
                let n = if end == 0 { 0 } else { integer(&s[..end])? };
                s = &s[end..];
                if n > 255 {
                    return Err("suffix exceeds Linux filename limit".into());
                }
                Some(n)
            } else {
                None
            };
            let Some((&conv, rest)) = s.split_first() else {
                return Err("missing suffix conversion".into());
            };
            if !b"diuoxX".contains(&conv) || flags.contains(&b'#') && !b"oxX".contains(&conv) {
                return Err("invalid suffix conversion".into());
            }
            s = rest;
            conversion = Some((core::mem::take(&mut literal), flags, width, precision, conv));
        }
        let (left, flags, width, precision, conv) =
            conversion.ok_or("missing suffix conversion")?;
        if left.contains(&b'/') || literal.contains(&b'/') {
            return Err("suffix contains directory separator".into());
        }
        Ok(Self {
            left,
            right: literal,
            flags,
            width,
            precision,
            conv,
        })
    }
    fn name(&self, prefix: &[u8], n: usize) -> Vec<u8> {
        let digits = match self.conv {
            b'x' => format!("{n:x}"),
            b'X' => format!("{n:X}"),
            b'o' => format!("{n:o}"),
            _ => format!("{n}"),
        };
        let digits = if n == 0 && self.precision == Some(0) {
            b""
        } else {
            digits.as_bytes()
        };
        let alt = self.flags.contains(&b'#');
        let mut zeros = self.precision.unwrap_or(0).saturating_sub(digits.len());
        if self.conv == b'o' && alt && digits.first() != Some(&b'0') {
            zeros = zeros.max(1);
        }
        let hdr: &[u8] = match (self.conv, alt && n != 0) {
            (b'x', true) => b"0x",
            (b'X', true) => b"0X",
            _ => b"",
        };
        let mut pad = self.width.saturating_sub(zeros + digits.len() + hdr.len());
        let left = self.flags.contains(&b'-');
        if !left && self.flags.contains(&b'0') && self.precision.is_none() {
            zeros += pad;
            pad = 0;
        }
        let mut out = prefix.to_vec();
        out.extend(&self.left);
        if !left {
            out.resize(out.len() + pad, b' ');
        }
        out.extend(hdr);
        out.resize(out.len() + zeros, b'0');
        out.extend(digits);
        if left {
            out.resize(out.len() + pad, b' ');
        }
        out.extend(&self.right);
        out
    }
}

enum Kind {
    Number(usize),
    Match(CompiledRegex, isize, bool),
}
struct Pattern {
    kind: Kind,
    times: Option<usize>,
}
fn patterns(args: &[&[u8]]) -> Result<Vec<Pattern>, String> {
    let mut iter = args.iter().copied().peekable();
    let mut out = Vec::new();
    let mut prev = 0;
    while let Some(p) = iter.next() {
        let kind = match p.first() {
            Some(&mark @ (b'/' | b'%')) => {
                let end = p
                    .iter()
                    .rposition(|&b| b == mark)
                    .filter(|&i| i > 0)
                    .ok_or("missing regexp delimiter")?;
                let offset = if p.len() == end + 1 {
                    0
                } else {
                    integer(&p[end + 1..])?
                };
                Kind::Match(
                    compile_regex(&p[1..end], RegexSyntax::PosixBasic)
                        .map_err(|_| "invalid csplit regexp")?,
                    offset,
                    mark == b'%',
                )
            }
            _ => {
                let n = integer(p)?;
                if n == 0 || n < prev {
                    return Err("invalid csplit line number".into());
                }
                prev = n;
                Kind::Number(n)
            }
        };
        let times = if let Some(r) = iter.next_if(|r| r.starts_with(b"{")) {
            let count = r
                .strip_prefix(b"{")
                .and_then(|s| s.strip_suffix(b"}"))
                .ok_or("invalid csplit repetition")?;
            if count == b"*" {
                None
            } else {
                Some(
                    integer::<usize>(count)?
                        .checked_add(1)
                        .ok_or("repetition overflow")?,
                )
            }
        } else {
            Some(1)
        };
        out.push(Pattern { kind, times });
    }
    Ok(out)
}

struct Lines {
    input: Records,
    pending: VecDeque<Vec<u8>>,
    first: usize,
    searched: usize,
}
impl Lines {
    fn at(&mut self, n: usize) -> Result<Option<&[u8]>, String> {
        let offset = n
            .checked_sub(self.first)
            .ok_or("line number out of range")?;
        while self.pending.len() <= offset {
            let mut row = Vec::new();
            if !self.input.next(b'\n', &mut row)? {
                return Ok(None);
            }
            if self.input.terminated() {
                row.push(b'\n');
            }
            self.pending.push_back(row);
        }
        Ok(self.pending.get(offset).map(Vec::as_slice))
    }
    fn pop(&mut self) -> Result<Option<Vec<u8>>, String> {
        if self.at(self.first)?.is_none() {
            return Ok(None);
        }
        self.searched = self.searched.max(self.first);
        self.first += 1;
        Ok(self.pending.pop_front())
    }
}

struct Outputs<'a> {
    pieces: Pieces,
    prefix: &'a [u8],
    suffix: Suffix,
    seq: usize,
    cleanup: bool,
    created: Vec<(Vec<u8>, (u64, u64))>,
    elide: bool,
    quiet: bool,
    skip: bool,
    current: Option<Piece>,
    buf: Vec<u8>,
    size: u64,
}
impl Outputs<'_> {
    fn open(&mut self) -> Result<(), String> {
        let name = self.suffix.name(self.prefix, self.seq);
        let f = self.pieces.open(&name)?;
        if self.cleanup {
            self.created.push((name, f.identity()?));
        }
        self.seq += 1;
        self.current = Some(f);
        Ok(())
    }
    fn write(&mut self, bytes: &[u8]) -> Result<(), String> {
        if self.skip {
            return Ok(());
        }
        if self.current.is_none() {
            self.open()?;
        }
        let f = self.current.as_ref().ok_or("missing split output")?;
        if self.buf.len() + bytes.len() > 8192 {
            f.write(&self.buf)?;
            self.buf.clear();
        }
        if bytes.len() >= 8192 {
            f.write(bytes)?;
        } else {
            self.buf.extend_from_slice(bytes);
        }
        self.size += bytes.len() as u64;
        Ok(())
    }
    fn finish(&mut self) -> Result<(), String> {
        if !self.skip && !(self.elide && self.size == 0) {
            if self.current.is_none() {
                self.open()?;
            }
            let f = self.current.take().ok_or("missing split output")?;
            f.write(&self.buf)?;
            f.finish()?;
            if !self.quiet {
                write_fd(1, format!("{}\n", self.size).as_bytes())?;
            }
        }
        self.buf.clear();
        self.size = 0;
        Ok(())
    }
    fn rest(&mut self, lines: &mut Lines) -> Result<(), String> {
        while let Some(row) = lines.pop()? {
            self.write(&row)?;
        }
        Ok(())
    }
    fn until(&mut self, lines: &mut Lines, end: usize) -> Result<(), String> {
        while lines.first < end {
            self.write(&lines.pop()?.ok_or("line number out of range")?)?;
        }
        Ok(())
    }
}

fn split(
    reader: Reader,
    patterns: &[Pattern],
    out: &mut Outputs,
    suppress: bool,
) -> Result<(), String> {
    let mut lines = Lines {
        input: Records::new(reader),
        pending: VecDeque::new(),
        first: 1,
        searched: 0,
    };
    for p in patterns {
        let mut iteration = 0usize;
        while p.times.is_none_or(|n| iteration < n) {
            iteration = iteration.checked_add(1).ok_or("repetition overflow")?;
            out.skip = matches!(p.kind, Kind::Match(_, _, true));
            match &p.kind {
                Kind::Number(n) => {
                    let end = n.checked_mul(iteration).ok_or("line number overflow")?;
                    if lines.at(lines.first)?.is_none() {
                        out.finish()?;
                        return Err("line number out of range".into());
                    }
                    if let Err(e) = out.until(&mut lines, end) {
                        out.finish()?;
                        return Err(e);
                    }
                    out.finish()?;
                    if !suppress && lines.at(lines.first)?.is_none() {
                        return Err("line number out of range".into());
                    }
                }
                Kind::Match(regex, offset, _) => {
                    let mut search = lines.searched.max(lines.first - 1);
                    loop {
                        search = search.checked_add(1).ok_or("line number overflow")?;
                        let Some(line) = lines.at(search)? else {
                            out.rest(&mut lines)?;
                            out.finish()?;
                            return if p.times.is_none() {
                                Ok(())
                            } else {
                                Err("match not found".into())
                            };
                        };
                        if regex.has_match(line.strip_suffix(b"\n").unwrap_or(line)) {
                            break;
                        }
                        let trim = search.saturating_add(1).saturating_sub(if *offset < 0 {
                            offset.unsigned_abs()
                        } else {
                            0
                        });
                        out.until(&mut lines, trim)?;
                    }
                    let end = search
                        .checked_add_signed(*offset)
                        .filter(|n| *n >= lines.first);
                    let Some(end) = end else {
                        out.finish()?;
                        return Err("line number out of range".into());
                    };
                    if let Err(e) = out.until(&mut lines, end) {
                        out.finish()?;
                        return Err(e);
                    }
                    lines.searched = end.max(search);
                    out.finish()?;
                }
            }
            if suppress {
                lines.pop()?;
            }
        }
    }
    out.skip = false;
    out.rest(&mut lines)?;
    out.finish()
}

pub fn run(args: &[&[u8]]) -> Result<(), String> {
    let opt = options(
        args,
        &[
            (b'b', b"suffix-format"),
            (b'f', b"prefix"),
            (b'n', b"digits"),
            (b'k', b"keep-files"),
            (b's', b"quiet"),
            (b's', b"silent"),
            (b'z', b"elide-empty-files"),
            (1, b"suppress-matched"),
        ],
        false,
        b"bfn",
    )?;
    if opt.info(b"csplit [OPTION]... FILE PATTERN...\nSplit by line number or /BRE/[OFFSET], with optional {REPEAT}.\n")?{return Ok(());}
    let (name, pats) = opt.operands.split_first().ok_or("missing input")?;
    if pats.is_empty() {
        return Err("missing split pattern".into());
    }
    let pats = patterns(pats)?;
    let val = |c| {
        opt.values
            .iter()
            .rev()
            .find(|(k, _)| *k == c)
            .map(|(_, v)| *v)
    };
    let digits = val(b'n').map(integer::<usize>).transpose()?.unwrap_or(2);
    let default = format!("%0{digits}u");
    let suffix = Suffix::parse(val(b'b').unwrap_or(default.as_bytes()))?;
    let prefix = val(b'f').unwrap_or(b"xx");
    let cleanup = !opt.flags.contains(&b'k');
    let (reader, pieces) = Pieces::contexts(name, prefix, cleanup)?;
    let mut out = Outputs {
        pieces,
        prefix,
        suffix,
        seq: 0,
        cleanup,
        created: Vec::new(),
        quiet: opt.flags.contains(&b's'),
        elide: opt.flags.contains(&b'z'),
        skip: false,
        current: None,
        buf: Vec::with_capacity(8192),
        size: 0,
    };
    let result = split(reader, &pats, &mut out, opt.flags.contains(&1));
    if result.is_err() {
        let mut error = None;
        for (name, id) in &out.created {
            if let Err(e) = out.pieces.remove(name, *id) {
                error = Some(e);
            }
        }
        if let Some(e) = error {
            return Err(e);
        }
    }
    result
}
