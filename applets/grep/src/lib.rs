//! Byte-oriented grep for C-locale text build pipelines.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
mod compare;

use alloc::{boxed::Box, format, string::String, vec::Vec};
use rustbox_sedes::{
    parse,
    regex::{Mode, Occ, Regex, Regs},
};
use rustbox_sys::{stream, write_fd};

#[derive(Default)]
struct Options {
    syntax: Option<u8>,
    ignore_case: bool,
    invert: bool,
    whole: bool,
    word: bool,
    only: bool,
    quiet: bool,
    count: bool,
    list_if_matched: Option<bool>,
    number: bool,
    byte_offset: bool,
    text: bool,
    filenames: Option<bool>,
    limit: Option<u64>,
}

enum Pattern {
    Fixed(Vec<u8>),
    Re(Box<Regex>),
}

impl Options {
    fn compile(&self, bytes: &[u8]) -> Result<Pattern, String> {
        // Plain bytes have the same meaning in BRE and ERE. Keep long
        // literal probes off the regex compiler's syntax-tree budget.
        if self.syntax == Some(b'F') || !bytes.iter().any(|b| b".^$[]\\*+?(){}|".contains(b)) {
            return Ok(Pattern::Fixed(bytes.to_vec()));
        }
        let ast = parse::parse_with_word_bounds(
            bytes,
            self.syntax == Some(b'E'),
            self.ignore_case,
            false,
            self.word,
        )?;
        Ok(Pattern::Re(Box::new(Regex::new(
            ast,
            false,
            self.ignore_case,
        ))))
    }

    fn find(
        &self,
        pattern: &mut Pattern,
        line: &[u8],
        from: usize,
        occ: &mut Occ,
        regs: &mut Regs,
    ) -> Option<(usize, usize)> {
        match pattern {
            Pattern::Fixed(needle) => {
                let len = needle.len();
                if from + len > line.len() {
                    return None;
                }
                let word_byte = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
                let word_ok = |i: usize, end: usize| {
                    !self.word
                        || ((i == 0 || !word_byte(line[i - 1]))
                            && (end == line.len() || !word_byte(line[end])))
                };
                if !self.ignore_case {
                    if len == 0 {
                        return (from..=line.len()).find_map(|i| word_ok(i, i).then_some((i, i)));
                    }
                    let mut cur = from;
                    while cur + len <= line.len() {
                        let rel = rustbox_sedes::bytes::find(&line[cur..], needle)?;
                        let i = cur + rel;
                        let end = i + len;
                        if word_ok(i, end) {
                            return Some((i, end));
                        }
                        cur = i + 1;
                    }
                    None
                } else {
                    if len == 0 {
                        return (from..=line.len()).find_map(|i| word_ok(i, i).then_some((i, i)));
                    }
                    let b0 = needle[0];
                    let lo = b0.to_ascii_lowercase();
                    let hi = b0.to_ascii_uppercase();
                    let mut cur = from;
                    while cur + len <= line.len() {
                        let rel = if lo == hi {
                            rustbox_sedes::bytes::memchr(lo, &line[cur..line.len() - len + 1])?
                        } else {
                            rustbox_sedes::bytes::memchr2(lo, hi, &line[cur..line.len() - len + 1])?
                        };
                        let i = cur + rel;
                        let end = i + len;
                        if line[i + 1..end].eq_ignore_ascii_case(&needle[1..]) && word_ok(i, end) {
                            return Some((i, end));
                        }
                        cur = i + 1;
                    }
                    None
                }
            }
            Pattern::Re(re) => {
                let mode = if self.whole || self.only {
                    Mode::Span
                } else {
                    Mode::Bool
                };
                if !re.exec(line, from, mode, regs, occ) {
                    return None;
                }
                if mode == Mode::Bool {
                    return Some((0, 0));
                }
                Some((regs[0].0 as usize, regs[0].1 as usize))
            }
        }
    }
}

// Stop at a selected record without consuming the rest of a seekable stdin.
fn records(
    reader: &stream::Reader,
    detect_binary: bool,
    mut visit: impl FnMut(&[u8], bool) -> Result<bool, String>,
) -> Result<(), String> {
    let mut buf = alloc::vec![0u8; 65536];
    let mut partial = Vec::new();
    let mut binary = false;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            if !partial.is_empty() {
                visit(&partial, binary)?;
            }
            return Ok(());
        }
        binary |= detect_binary && rustbox_sedes::bytes::memchr(0, &buf[..n]).is_some();
        let mut start = 0;
        while start < n {
            let nl_rel = if binary {
                rustbox_sedes::bytes::memchr2(b'\n', 0, &buf[start..n])
            } else {
                rustbox_sedes::bytes::memchr(b'\n', &buf[start..n])
            };
            let Some(rel) = nl_rel else { break };
            let i = start + rel;
            let part = &buf[start..i];
            let stop = if partial.is_empty() {
                visit(part, binary)?
            } else {
                partial.extend_from_slice(part);
                let stop = visit(&partial, binary)?;
                partial.clear();
                stop
            };
            if stop {
                reader.rewind_stdin(n - i - 1);
                return Ok(());
            }
            start = i + 1;
        }
        partial.extend_from_slice(&buf[start..n]);
    }
}

struct OutBuf {
    buf: Vec<u8>,
}

impl OutBuf {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(65536),
        }
    }
    #[inline]
    fn push_dec(&mut self, mut n: u64) {
        let mut tmp = [0u8; 24];
        let mut p = 24usize;
        if n == 0 {
            p -= 1;
            tmp[p] = b'0';
        } else {
            while n > 0 {
                p -= 1;
                tmp[p] = b'0' + (n % 10) as u8;
                n /= 10;
            }
        }
        self.buf.extend_from_slice(&tmp[p..]);
    }
    #[inline]
    fn put(&mut self, bytes: &[u8]) -> Result<(), String> {
        if self.buf.len() + bytes.len() > 65536 {
            self.flush()?;
        }
        if bytes.len() >= 65536 {
            return write_fd(1, bytes);
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), String> {
        if !self.buf.is_empty() {
            write_fd(1, &self.buf)?;
            self.buf.clear();
        }
        Ok(())
    }
}

fn print_line(
    out: &mut OutBuf,
    prefix: Option<&[u8]>,
    number: Option<u64>,
    offset: Option<u64>,
    line: &[u8],
) -> Result<(), String> {
    if out.buf.len() + 64 > 65536 {
        out.flush()?;
    }
    if let Some(name) = prefix {
        out.put(name)?;
        out.buf.push(b':');
    }
    for n in number.into_iter().chain(offset) {
        out.push_dec(n);
        out.buf.push(b':');
    }
    out.put(line)?;
    out.put(b"\n")
}

fn search(
    o: &Options,
    patterns: &mut [Pattern],
    reader: &stream::Reader,
    occ: &mut Occ,
    out: &mut OutBuf,
    name: &[u8],
    prefix: Option<&[u8]>,
) -> Result<u64, String> {
    let mut regs = Regs::new();
    let mut number = 0;
    let mut next = 0u64;
    let mut count = 0;
    if o.limit != Some(0) {
        records(reader, !o.text, |line, binary| {
            number += 1;
            let start = next;
            next = start.checked_add(line.len() as u64 + 1).ok_or("input too large")?;
            occ.changed();
            let mut from = 0;
            let mut selected = false;
            while from <= line.len() {
                let mut best = None;
                for pattern in &mut *patterns {
                    if let Some((lo, hi)) = o.find(pattern, line, from, occ, &mut regs) {
                        if o.whole && (lo != 0 || hi != line.len()) {
                            continue;
                        }
                        if best.is_none_or(|(a, b)| lo < a || (lo == a && hi > b)) {
                            best = Some((lo, hi));
                        }
                        if !o.only {
                            break;
                        }
                    }
                }
                let Some((lo, hi)) = best else { break };
                selected = true;
                if !o.only
                    || o.invert
                    || o.quiet
                    || o.count
                    || o.list_if_matched.is_some()
                    || binary
                {
                    break;
                }
                if hi > lo {
                    print_line(
                        out,
                        prefix,
                        o.number.then_some(number),
                        o.byte_offset.then_some(start + lo as u64),
                        &line[lo..hi],
                    )?;
                }
                from = if hi > lo { hi } else { lo + 1 };
            }
            if selected != o.invert {
                count += 1;
                if o.quiet || o.list_if_matched.is_some() {
                    return Ok(true);
                }
                if binary && !o.count {
                    out.flush()?;
                    write_fd(2, b"grep: ")?;
                    write_fd(2, name)?;
                    write_fd(2, b": binary file matches\n")?;
                    return Ok(true);
                }
                if !o.only && !o.count {
                    print_line(
                        out,
                        prefix,
                        o.number.then_some(number),
                        o.byte_offset.then_some(start),
                        line,
                    )?;
                }
                if o.limit == Some(count) {
                    return Ok(true);
                }
            }
            Ok(false)
        })?;
    }
    if !o.quiet {
        if let Some(want_match) = o.list_if_matched {
            if (count != 0) == want_match {
                print_line(out, None, None, None, name)?;
            }
        } else if o.count {
            let mut dec = [0u8; 24];
            let mut p = 24usize;
            let mut n = count;
            if n == 0 {
                p -= 1;
                dec[p] = b'0';
            } else {
                while n > 0 {
                    p -= 1;
                    dec[p] = b'0' + (n % 10) as u8;
                    n /= 10;
                }
            }
            print_line(out, prefix, None, None, &dec[p..])?;
        }
    }
    Ok(count)
}

fn execute(args: &[&[u8]], syntax: Option<u8>) -> Result<i32, String> {
    let mut o = Options { syntax, ..Options::default() };
    let mut inline = Vec::new();
    let mut pattern_files = Vec::new();
    let mut recursive = false;
    let mut includes = Vec::new();
    let mut data = Vec::new();
    let mut options = true;
    let mut args = args.iter().copied();
    while let Some(arg) = args.next() {
        if options && arg == b"--" {
            options = false;
            continue;
        }
        if !options || arg.len() < 2 || arg[0] != b'-' {
            data.push(arg);
            continue;
        }
        match arg {
            b"--help" => {
                write_fd(1,b"grep [-EFGabcinovqlLHhrwx] [--include=GLOB] [-m NUM] [-e PATTERN | -f FILE]... [PATTERN] [FILE...]\n")?;
                return Ok(0);
            }
            b"--version" => {
                write_fd(1, b"Rustbox grep 0.1.0\n")?;
                return Ok(0);
            }
            b"--byte-offset" => {
                o.byte_offset = true;
                continue;
            }
            b"--recursive" => {
                recursive = true;
                continue;
            }
            b"--include" => {
                includes.push(args.next().ok_or("missing --include pattern")?);
                continue;
            }
            _ if arg.starts_with(b"--include=") => {
                includes.push(&arg[10..]);
                continue;
            }
            b"--files-with-matches" | b"--files-without-match" => {
                o.list_if_matched = Some(arg == b"--files-with-matches");
                continue;
            }
            _ => {}
        }
        for (i, &flag) in arg[1..].iter().enumerate() {
            match flag {
                b'E' | b'F' | b'G' => {
                    if o.syntax.replace(flag).is_some_and(|prev| prev != flag) {
                        return Err("conflicting matchers".into());
                    }
                }
                b'r' => recursive = true,
                b'a' => o.text = true,
                b'b' => o.byte_offset = true,
                b'i' => o.ignore_case = true,
                b'v' => o.invert = true,
                b'x' => o.whole = true,
                b'w' => o.word = true,
                b'o' => o.only = true,
                b'q' => o.quiet = true,
                b'c' => o.count = true,
                b'l' | b'L' => o.list_if_matched = Some(flag == b'l'),
                b'n' => o.number = true,
                b'h' | b'H' => o.filenames = Some(flag == b'H'),
                b'e' | b'f' | b'm' => {
                    let value = if i + 2 < arg.len() {
                        &arg[i + 2..]
                    } else {
                        args.next().ok_or("missing option argument")?
                    };
                    match flag {
                        b'e' => inline.push(value),
                        b'f' => pattern_files.push(value),
                        _ => {
                            o.limit = Some(
                                core::str::from_utf8(value)
                                    .ok()
                                    .and_then(|s| s.parse().ok())
                                    .ok_or("invalid match count")?,
                            )
                        }
                    }
                    break;
                }
                _ => {
                    return Err(format!(
                        "unsupported option {}",
                        String::from_utf8_lossy(arg)
                    ));
                }
            }
        }
    }
    if inline.is_empty() && pattern_files.is_empty() {
        if data.is_empty() {
            return Err("missing pattern".into());
        }
        inline.push(data.remove(0));
    }
    let implicit_root = recursive && data.is_empty();
    if data.is_empty() {
        data.push(if recursive { b"." } else { b"-" });
    }
    let (inputs, sources, roots) = stream::search_inputs(&pattern_files, &data, recursive)?;
    let mut patterns = Vec::new();
    for expr in inline {
        for pat in expr.split(|&b| b == b'\n') {
            patterns.push(o.compile(pat)?);
        }
    }
    for (input, name) in inputs.iter().zip(&pattern_files) {
        let r = input
            .open()
            .map_err(|e| format!("{}: {e}", String::from_utf8_lossy(name)))?;
        records(&r, false, |pat, _| {
            patterns.push(o.compile(pat)?);
            Ok(false)
        })?;
    }
    // In Mode::Bool (`!o.only && !o.whole`), merge multiple Backref-free `Pattern::Re`s
    // into a single balanced `Regex::union` automaton so lines are scanned once.
    if !o.only && !o.whole {
        let re_count = patterns
            .iter()
            .filter(|p| matches!(p, Pattern::Re(r) if r.nsub == 0))
            .count();
        if re_count >= 2 {
            let mut union_asts = Vec::with_capacity(re_count);
            let mut kept = Vec::with_capacity(patterns.len() - re_count + 1);
            for pat in patterns {
                match pat {
                    Pattern::Re(r) if r.nsub == 0 => union_asts.push(r.loose()),
                    other => kept.push(other),
                }
            }
            kept.push(Pattern::Re(Box::new(Regex::union(union_asts, false))));
            patterns = kept;
        }
    }
    let filenames = o.filenames.unwrap_or(data.len() > 1);
    let mut occ = Occ::new();
    let mut out = OutBuf::new();
    let mut status = 1;
    let include =
        |name: &[u8]| includes.is_empty() || includes.iter().any(|pat| rustbox_primitive_core::fnmatch_glob::fnmatch_grep(pat, name));
    let mut visit = |name: &[u8],
                     reader: Result<stream::Reader, String>,
                     prefix: bool|
     -> Result<bool, String> {
        let reader = match reader {
            Ok(r) => r,
            Err(e) => {
                out.flush()?;
                write_fd(
                    2,
                    format!("grep: {}: {e}\n", String::from_utf8_lossy(name)).as_bytes(),
                )?;
                status = 2;
                return Ok(false);
            }
        };
        if search(
            &o,
            &mut patterns,
            &reader,
            &mut occ,
            &mut out,
            name,
            prefix.then_some(name),
        )? != 0
        {
            if o.quiet {
                return Ok(true);
            }
            if status != 2 {
                status = 0;
            }
        }
        Ok(false)
    };
    for (name, source) in data.into_iter().zip(sources) {
        let stop = match source {
            stream::SearchInput::File(src) => {
                let reader = src.open();
                if reader.is_ok()
                    && name != b"-"
                    && !include(name)
                    && !name
                        .iter()
                        .enumerate()
                        .any(|(i, b)| *b == b'/' && include(&name[i + 1..]))
                {
                    continue;
                }
                visit(
                    if name == b"-" {
                        b"(standard input)"
                    } else {
                        name
                    },
                    reader,
                    filenames,
                )?
            }
            stream::SearchInput::Directory(index) => {
                roots.walk(index, include, |rel, reader| {
                    if implicit_root {
                        return visit(rel, reader, o.filenames.unwrap_or(true));
                    }
                    let mut full = name.to_vec();
                    if !full.ends_with(b"/") {
                        full.push(b'/');
                    }
                    full.extend_from_slice(rel);
                    visit(&full, reader, o.filenames.unwrap_or(true))
                })?
            }
        };
        if stop {
            out.flush()?;
            return Ok(0);
        }
    }
    out.flush()?;
    Ok(status)
}

pub fn run(args: &[&[u8]]) -> Result<(), String> {
    finish("grep", execute(args, None))
}

pub fn alias(args: &[&[u8]], fixed: bool) -> Result<(), String> {
    finish(if fixed { "fgrep" } else { "egrep" }, execute(args, Some(if fixed { b'F' } else { b'E' })))
}

pub fn sdiff(args:&[&[u8]])->Result<(),String>{
     finish("sdiff",compare::sdiff(args))
}

pub fn diff3(args:&[&[u8]])->Result<(),String>{
     finish("diff3",compare::diff3(args))
}

pub fn patch(args:&[&[u8]])->Result<(),String>{
     finish("patch",compare::patch(args))
}

pub fn cmp(args: &[&[u8]]) -> Result<(), String> {
    finish("cmp",compare::cmp(args))
}

pub fn diff(args: &[&[u8]]) -> Result<(), String> {
    finish("diff", compare::execute(args))
}

fn finish(name: &str, result: Result<i32, String>) -> Result<(), String> {
    match result {
        Ok(0) => Ok(()),
        Ok(status) => stream::exit(status),
        Err(e) => {
            let _ = write_fd(2, format!("{name}: {e}\n").as_bytes());
            stream::exit(2)
        }
    }
}
