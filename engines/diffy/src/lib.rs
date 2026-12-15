//! Concrete `&[u8]` / `&[u32]` Histogram + linear-space Myers unified diff and patch engine.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::borrow::Cow;
use alloc::vec;
use alloc::vec::Vec;
use core::{cmp, fmt, ops};

const NO_NEWLINE_AT_EOF: &[u8] = b"\\ No newline at end of file";

pub(crate) fn byte_needs_quoting(b: u8) -> bool {
    b < 0x20 || b == 0x7f || b == b'"' || b == b'\\'
}

pub(crate) fn fmt_escaped_byte(f: &mut impl fmt::Write, b: u8) -> fmt::Result {
    match b {
        b'\x07' => f.write_str("\\a"),
        b'\x08' => f.write_str("\\b"),
        b'\t' => f.write_str("\\t"),
        b'\n' => f.write_str("\\n"),
        b'\x0b' => f.write_str("\\v"),
        b'\x0c' => f.write_str("\\f"),
        b'\r' => f.write_str("\\r"),
        b'"' => f.write_str("\\\""),
        b'\\' => f.write_str("\\\\"),
        b if b < 0x20 || b == 0x7f => write!(f, "\\{b:03o}"),
        _ => f.write_char(b as char),
    }
}

pub fn quote_path(name: &[u8]) -> Cow<'_, [u8]> {
    use alloc::string::String;
    use fmt::Write;
    if !name.iter().any(|&b| !b.is_ascii_graphic() || byte_needs_quoting(b)) {
        return Cow::Borrowed(name);
    }
    let mut out = String::from("\"");
    for &b in name {
        if b.is_ascii() {
            fmt_escaped_byte(&mut out, b).unwrap();
        } else {
            write!(out, "\\{b:03o}").unwrap();
        }
    }
    out.push('"');
    Cow::Owned(out.into_bytes())
}

#[inline]
fn find_byte(haystack: &[u8], byte: u8) -> Option<usize> {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let mask = (byte as u64) * LO;
    let mut i = 0usize;
    while i + 8 <= haystack.len() {
        let w = u64::from_le_bytes(haystack[i..i + 8].try_into().unwrap()) ^ mask;
        let z = w.wrapping_sub(LO) & !w & HI;
        if z != 0 {
            return Some(i + (z.trailing_zeros() >> 3) as usize);
        }
        i += 8;
    }
    haystack[i..].iter().position(|&b| b == byte).map(|p| i + p)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    match needle.len() {
        0 => Some(0),
        1 => find_byte(haystack, needle[0]),
        len if len > haystack.len() => None,
        len => {
            let mut off = 0usize;
            let mut h = haystack;
            while let Some(p) = find_byte(h, needle[0]) {
                off += p;
                if h.get(p..p + len)? == needle {
                    return Some(off);
                }
                h = &h[p + 1..];
                off += 1;
            }
            None
        }
    }
}

fn split_at_exclusive<'a>(s: &'a [u8], needle: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    find_bytes(s, needle).map(|idx| (&s[..idx], &s[idx + needle.len()..]))
}

fn parse_usize(s: &[u8]) -> Option<usize> {
    core::str::from_utf8(s).ok()?.parse().ok()
}

struct LineIter<'a>(&'a [u8]);

impl<'a> Iterator for LineIter<'a> {
    type Item = &'a [u8];
    fn next(&mut self) -> Option<&'a [u8]> {
        if self.0.is_empty() {
            return None;
        }
        let end = find_byte(self.0, b'\n').map_or(self.0.len(), |i| i + 1);
        let (line, rem) = self.0.split_at(end);
        self.0 = rem;
        Some(line)
    }
}

// ─── Public Patch / Hunk / HunkRange / Line types ──────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HunkRange {
    start: usize,
    len: usize,
}

impl HunkRange {
    pub(crate) fn new(start: usize, len: usize) -> Self {
        Self { start, len }
    }
    pub fn range(&self) -> ops::Range<usize> {
        self.start..self.end()
    }
    pub fn start(&self) -> usize {
        self.start
    }
    /// An empty range names the line before the insertion point.
    pub fn offset(&self) -> usize {
        self.start.saturating_sub(usize::from(!self.is_empty()))
    }
    pub fn end(&self) -> usize {
        self.start + self.len
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl fmt::Display for HunkRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.start)?;
        if self.len != 1 {
            write!(f, ",{}", self.len)?;
        }
        Ok(())
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Line<'a> {
    Context(&'a [u8]),
    Delete(&'a [u8]),
    Insert(&'a [u8]),
}

impl Line<'_> {
    pub fn reverse(&self) -> Self {
        match *self {
            Line::Context(s) => Line::Context(s),
            Line::Delete(s) => Line::Insert(s),
            Line::Insert(s) => Line::Delete(s),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hunk<'a> {
    old_range: HunkRange,
    new_range: HunkRange,
    function_context: Option<&'a [u8]>,
    lines: Vec<Line<'a>>,
}

impl<'a> Hunk<'a> {
    pub(crate) fn new(
        old_range: HunkRange,
        new_range: HunkRange,
        function_context: Option<&'a [u8]>,
        lines: Vec<Line<'a>>,
    ) -> Self {
        Self {
            old_range,
            new_range,
            function_context,
            lines,
        }
    }
    pub fn old_range(&self) -> HunkRange {
        self.old_range
    }
    pub fn new_range(&self) -> HunkRange {
        self.new_range
    }
    pub fn function_context(&self) -> Option<&[u8]> {
        self.function_context
    }
    pub fn lines(&self) -> &[Line<'a>] {
        &self.lines
    }
    pub fn reverse(&self) -> Self {
        Self {
            old_range: self.new_range,
            new_range: self.old_range,
            function_context: self.function_context,
            lines: self.lines.iter().map(Line::reverse).collect(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Patch<'a> {
    original: Option<Cow<'a, [u8]>>,
    modified: Option<Cow<'a, [u8]>>,
    hunks: Vec<Hunk<'a>>,
}

impl<'a> Patch<'a> {
    pub fn original(&self) -> Option<&[u8]> {
        self.original.as_deref()
    }
    pub fn modified(&self) -> Option<&[u8]> {
        self.modified.as_deref()
    }
    pub fn hunks(&self) -> &[Hunk<'a>] {
        &self.hunks
    }
    pub fn reverse(&self) -> Patch<'a> {
        Patch {
            original: self.modified.clone(),
            modified: self.original.clone(),
            hunks: self.hunks.iter().map(Hunk::reverse).collect(),
        }
    }
    pub fn from_bytes(s: &'a [u8]) -> Result<Patch<'a>, ParsePatchError> {
        parse_one(s, true).0
    }
    pub fn prefix_bytes(s: &'a [u8]) -> Option<(Self, &'a [u8])> {
        let (res, used) = parse_one(s, false);
        let change = res.ok().filter(|p| used > 0 && !p.hunks.is_empty())?;
        Some((change, &s[used..]))
    }
    pub fn single_bytes(s: &'a [u8]) -> Option<Self> {
        let (change, tail) = Self::prefix_bytes(s)?;
        tail.is_empty().then_some(change)
    }
}

// ─── Unified Patch Parser ──────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsePatchError(&'static str);

impl fmt::Display for ParsePatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl core::error::Error for ParsePatchError {}

fn decode_escaped(bytes: &[u8]) -> Result<Option<Vec<u8>>, ParsePatchError> {
    let mut res = Vec::new();
    let mut i = 0;
    let mut last = 0;
    let mut alloced = false;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            alloced = true;
            res.extend_from_slice(&bytes[last..i]);
            i += 1;
            if i >= bytes.len() {
                return Err(ParsePatchError("expected escaped char"));
            }
            let dec = match bytes[i] {
                b'a' => b'\x07',
                b'b' => b'\x08',
                b'n' => b'\n',
                b't' => b'\t',
                b'v' => b'\x0b',
                b'f' => b'\x0c',
                b'r' => b'\r',
                b'"' => b'"',
                b'\\' => b'\\',
                c @ b'0'..=b'3' => {
                    if i + 2 >= bytes.len() {
                        return Err(ParsePatchError("invalid octal escape"));
                    }
                    let (d1, d2) = (bytes[i + 1], bytes[i + 2]);
                    if !matches!(d1, b'0'..=b'7') || !matches!(d2, b'0'..=b'7') {
                        return Err(ParsePatchError("invalid octal escape"));
                    }
                    i += 2;
                    ((c - b'0') << 6) | ((d1 - b'0') << 3) | (d2 - b'0')
                }
                _ => return Err(ParsePatchError("invalid escaped char")),
            };
            res.push(dec);
            i += 1;
            last = i;
        } else if byte_needs_quoting(bytes[i]) {
            return Err(ParsePatchError("unescaped control char"));
        } else {
            i += 1;
        }
    }
    if alloced {
        res.extend_from_slice(&bytes[last..]);
        Ok(Some(res))
    } else {
        Ok(None)
    }
}

fn escaped_filename(name: &[u8]) -> Result<Cow<'_, [u8]>, ParsePatchError> {
    if let Some(inner) = name.strip_prefix(b"\"").and_then(|s| s.strip_suffix(b"\"")) {
        match decode_escaped(inner)? {
            None => Ok(Cow::Borrowed(inner)),
            Some(v) => Ok(Cow::Owned(v)),
        }
    } else if name.iter().any(|&b| byte_needs_quoting(b)) {
        Err(ParsePatchError("invalid char in unquoted filename"))
    } else {
        Ok(Cow::Borrowed(name))
    }
}

fn parse_filename<'a>(prefix: &[u8], line: &'a [u8]) -> Result<Cow<'a, [u8]>, ParsePatchError> {
    let line = line.strip_prefix(prefix).ok_or(ParsePatchError("invalid filename"))?;
    let raw = if let Some((f, _)) = split_at_exclusive(line, b"\t") {
        f
    } else if let Some((f, _)) = split_at_exclusive(line, b"\n") {
        f.strip_suffix(b"\r").unwrap_or(f)
    } else {
        return Err(ParsePatchError("unterminated filename"));
    };
    escaped_filename(raw)
}

fn parse_range(s: &[u8]) -> Result<HunkRange, ParsePatchError> {
    let (start, len) = if let Some((a, b)) = split_at_exclusive(s, b",") {
        (
            parse_usize(a).ok_or(ParsePatchError("invalid range"))?,
            parse_usize(b).ok_or(ParsePatchError("invalid range"))?,
        )
    } else {
        (parse_usize(s).ok_or(ParsePatchError("invalid range"))?, 1)
    };
    start.checked_add(len).ok_or(ParsePatchError("range overflow"))?;
    Ok(HunkRange::new(start, len))
}

fn parse_hunk_header(line: &[u8]) -> Result<(HunkRange, HunkRange, Option<&[u8]>), ParsePatchError> {
    let s = line.strip_prefix(b"@@ ").ok_or(ParsePatchError("invalid hunk header"))?;
    let (ranges, ctx) = split_at_exclusive(s, b" @@").ok_or(ParsePatchError("unterminated hunk header"))?;
    let (r1, r2) = split_at_exclusive(ranges, b" ").ok_or(ParsePatchError("invalid hunk header"))?;
    let r1 = parse_range(r1.strip_prefix(b"-").ok_or(ParsePatchError("invalid hunk header"))?)?;
    let r2 = parse_range(r2.strip_prefix(b"+").ok_or(ParsePatchError("invalid hunk header"))?)?;
    Ok((r1, r2, ctx.strip_prefix(b" ")))
}

fn parse_one<'a>(input: &'a [u8], reject_orphans: bool) -> (Result<Patch<'a>, ParsePatchError>, usize) {
    let mut lines = LineIter(input).peekable();
    let mut offset = 0usize;
    let mut take = |it: &mut core::iter::Peekable<LineIter<'a>>| -> Result<&'a [u8], ParsePatchError> {
        let l = it.next().ok_or(ParsePatchError("unexpected EOF"))?;
        offset += l.len();
        Ok(l)
    };

    while let Some(&l) = lines.peek() {
        if l.starts_with(b"--- ") || l.starts_with(b"+++ ") || l.starts_with(b"@@ ") {
            break;
        }
        let _ = take(&mut lines);
    }

    let (mut f1, mut f2) = (None, None);
    while let Some(&l) = lines.peek() {
        if l.starts_with(b"--- ") {
            if f1.is_some() {
                return (Err(ParsePatchError("multiple --- headers")), offset);
            }
            let line = match take(&mut lines) {
                Ok(v) => v,
                Err(e) => return (Err(e), offset),
            };
            match parse_filename(b"--- ", line) {
                Ok(v) => f1 = Some(v),
                Err(e) => return (Err(e), offset),
            }
        } else if l.starts_with(b"+++ ") {
            if f2.is_some() {
                return (Err(ParsePatchError("multiple +++ headers")), offset);
            }
            let line = match take(&mut lines) {
                Ok(v) => v,
                Err(e) => return (Err(e), offset),
            };
            match parse_filename(b"+++ ", line) {
                Ok(v) => f2 = Some(v),
                Err(e) => return (Err(e), offset),
            }
        } else {
            break;
        }
    }

    let mut hunks: Vec<Hunk<'_>> = Vec::new();
    while lines.peek().is_some_and(|l| l.starts_with(b"@@ ")) {
        let hdr = match take(&mut lines).and_then(parse_hunk_header) {
            Ok(v) => v,
            Err(e) => return (Err(e), offset),
        };
        let (mut r1, mut r2, fn_ctx) = hdr;
        // Apple diff can number the empty side of the first change 1 instead of 0.
        if hunks.is_empty() && r1.start == 1 && r2.start == 1 {
            r1.start = usize::from(!r1.is_empty());
            r2.start = usize::from(!r2.is_empty());
        }
        let mut hlines: Vec<Line<'_>> = Vec::new();
        let (mut nn_ctx, mut nn_del, mut nn_ins) = (false, false, false);
        let (mut old_c, mut new_c) = (0usize, 0usize);

        while let Some(&raw) = lines.peek() {
            let done = old_c >= r1.len && new_c >= r2.len;
            let parsed = if raw.starts_with(b"@") || (done && raw.starts_with(b"--- ")) {
                break;
            } else if nn_ctx {
                if done {
                    break;
                }
                return (Err(ParsePatchError("expected end of hunk")), offset);
            } else if let Some(rest) = raw.strip_prefix(b" ") {
                if done {
                    break;
                }
                Line::Context(rest)
            } else if raw.starts_with(b"\n") {
                if done {
                    break;
                }
                Line::Context(raw)
            } else if let Some(rest) = raw.strip_prefix(b"-") {
                if nn_del {
                    return (Err(ParsePatchError("too many deleted lines")), offset);
                }
                if done {
                    break;
                }
                Line::Delete(rest)
            } else if let Some(rest) = raw.strip_prefix(b"+") {
                if nn_ins {
                    return (Err(ParsePatchError("too many inserted lines")), offset);
                }
                if done {
                    break;
                }
                Line::Insert(rest)
            } else if raw.starts_with(NO_NEWLINE_AT_EOF) {
                let Some(prev) = hlines.pop() else {
                    return (Err(ParsePatchError("unexpected no-newline marker")), offset);
                };
                let strip = |b: &'a [u8]| b.strip_suffix(b"\n").ok_or(ParsePatchError("missing newline"));
                let updated = match prev {
                    Line::Context(b) => {
                        nn_ctx = true;
                        strip(b).map(Line::Context)
                    }
                    Line::Delete(b) => {
                        nn_del = true;
                        strip(b).map(Line::Delete)
                    }
                    Line::Insert(b) => {
                        nn_ins = true;
                        strip(b).map(Line::Insert)
                    }
                };
                match updated {
                    Ok(u) => hlines.push(u),
                    Err(e) => return (Err(e), offset),
                }
                let _ = take(&mut lines);
                continue;
            } else if done {
                break;
            } else {
                return (Err(ParsePatchError("unexpected hunk line")), offset);
            };

            match parsed {
                Line::Context(_) => {
                    old_c += 1;
                    new_c += 1;
                }
                Line::Delete(_) => old_c += 1,
                Line::Insert(_) => new_c += 1,
            }
            hlines.push(parsed);
            let _ = take(&mut lines);
        }

        if old_c != r1.len || new_c != r2.len {
            return (Err(ParsePatchError("hunk count mismatch")), offset);
        }
        hunks.push(Hunk::new(r1, r2, fn_ctx, hlines));
    }

    for pair in hunks.windows(2) {
        if pair[0].old_range.offset() + pair[0].old_range.len() > pair[1].old_range.offset()
            || pair[0].new_range.offset() + pair[0].new_range.len() > pair[1].new_range.offset()
        {
            return (Err(ParsePatchError("hunks out of order")), offset);
        }
    }

    if reject_orphans {
        while let Some(&l) = lines.peek() {
            if l.starts_with(b"@@ ") {
                return (Err(ParsePatchError("orphaned hunk header")), offset);
            }
            let _ = take(&mut lines);
        }
    }

    (
        Ok(Patch {
            original: f1,
            modified: f2,
            hunks,
        }),
        offset,
    )
}

// ─── Concrete `&[u32]` Myers Middle-Snake + Shift Compaction ──────────────

#[derive(Copy, Clone, Debug)]
struct Span<'a> {
    s: &'a [u32],
    pos: usize,
    len: usize,
}

impl<'a> Span<'a> {
    fn new(s: &'a [u32], pos: usize, len: usize) -> Self {
        Self { s, pos, len }
    }
    fn as_slice(self) -> &'a [u32] {
        &self.s[self.pos..self.pos + self.len]
    }
    fn sub(self, rel_pos: usize, len: usize) -> Self {
        Self {
            s: self.s,
            pos: self.pos + rel_pos,
            len,
        }
    }
    fn split_at(self, mid: usize) -> (Self, Self) {
        (self.sub(0, mid), self.sub(mid, self.len - mid))
    }
    fn common_prefix(self, other: Self) -> usize {
        self.as_slice()
            .iter()
            .zip(other.as_slice())
            .take_while(|(a, b)| a == b)
            .count()
    }
    fn common_suffix(self, other: Self) -> usize {
        self.as_slice()
            .iter()
            .rev()
            .zip(other.as_slice().iter().rev())
            .take_while(|(a, b)| a == b)
            .count()
    }
}

#[derive(Copy, Clone, Debug)]
enum DiffOp<'a> {
    Equal(Span<'a>, Span<'a>),
    Delete(Span<'a>),
    Insert(Span<'a>),
}

impl DiffOp<'_> {
    fn len(self) -> usize {
        match self {
            DiffOp::Equal(r, _) | DiffOp::Delete(r) | DiffOp::Insert(r) => r.len,
        }
    }
    fn is_empty(self) -> bool {
        self.len() == 0
    }
    fn shift_up(&mut self, n: usize) {
        match self {
            DiffOp::Equal(a, b) => {
                a.pos -= n;
                b.pos -= n;
            }
            DiffOp::Delete(r) | DiffOp::Insert(r) => r.pos -= n,
        }
    }
    fn shift_down(&mut self, n: usize) {
        match self {
            DiffOp::Equal(a, b) => {
                a.pos += n;
                b.pos += n;
            }
            DiffOp::Delete(r) | DiffOp::Insert(r) => r.pos += n,
        }
    }
    fn grow_up(&mut self, n: usize) {
        match self {
            DiffOp::Equal(a, b) => {
                a.pos -= n;
                a.len += n;
                b.pos -= n;
                b.len += n;
            }
            DiffOp::Delete(r) | DiffOp::Insert(r) => {
                r.pos -= n;
                r.len += n;
            }
        }
    }
    fn grow_down(&mut self, n: usize) {
        match self {
            DiffOp::Equal(a, b) => {
                a.len += n;
                b.len += n;
            }
            DiffOp::Delete(r) | DiffOp::Insert(r) => r.len += n,
        }
    }
    fn shrink_front(&mut self, n: usize) {
        match self {
            DiffOp::Equal(a, b) => {
                a.pos += n;
                a.len -= n;
                b.pos += n;
                b.len -= n;
            }
            DiffOp::Delete(r) | DiffOp::Insert(r) => {
                r.pos += n;
                r.len -= n;
            }
        }
    }
    fn shrink_back(&mut self, n: usize) {
        match self {
            DiffOp::Equal(a, b) => {
                a.len -= n;
                b.len -= n;
            }
            DiffOp::Delete(r) | DiffOp::Insert(r) => r.len -= n,
        }
    }
}

struct V {
    off: isize,
    v: Vec<usize>,
}

impl V {
    fn new(max_d: usize) -> Self {
        Self {
            off: max_d as isize,
            v: vec![0; 2 * max_d],
        }
    }
}

impl ops::Index<isize> for V {
    type Output = usize;
    fn index(&self, k: isize) -> &usize {
        &self.v[(k + self.off) as usize]
    }
}
impl ops::IndexMut<isize> for V {
    fn index_mut(&mut self, k: isize) -> &mut usize {
        &mut self.v[(k + self.off) as usize]
    }
}

fn find_middle_snake(old: Span<'_>, new: Span<'_>, vf: &mut V, vb: &mut V) -> (usize, usize) {
    let (n, m) = (old.len, new.len);
    let (os, ns) = (old.as_slice(), new.as_slice());
    let delta = n as isize - m as isize;
    let odd = delta & 1 != 0;
    vf[1] = 0;
    vb[1] = 0;
    const MAX_SNAKE_D: isize = 4096;
    let d_max = ((n + m).div_ceil(2) + 1).min((MAX_SNAKE_D + 1) as usize) as isize;

    for d in 0..d_max {
        for k in (-d..=d).rev().step_by(2) {
            let mut x = if k == -d || (k != d && vf[k - 1] < vf[k + 1]) {
                vf[k + 1]
            } else {
                vf[k - 1] + 1
            };
            let mut y = (x as isize - k) as usize;
            let (x0, y0) = (x, y);
            while x < n && y < m && os[x] == ns[y] {
                x += 1;
                y += 1;
            }
            vf[k] = x;
            if odd && (k - delta).abs() <= d - 1 && vf[k] + vb[-(k - delta)] >= n {
                return (x0, y0);
            }
        }

        for k in (-d..=d).rev().step_by(2) {
            let mut x = if k == -d || (k != d && vb[k - 1] < vb[k + 1]) {
                vb[k + 1]
            } else {
                vb[k - 1] + 1
            };
            let mut y = (x as isize - k) as usize;
            while x < n && y < m && os[n - 1 - x] == ns[m - 1 - y] {
                x += 1;
                y += 1;
            }
            vb[k] = x;
            if !odd && (k - delta).abs() <= d && vb[k] + vf[-(k - delta)] >= n {
                return (n - x, m - y);
            }
        }

        if d >= MAX_SNAKE_D {
            let mut best_k = 0isize;
            let mut best_score = -1isize;
            for k in (-d..=d).step_by(2) {
                let x = vf[k].min(n);
                let y = ((x as isize - k).max(0) as usize).min(m);
                let score = (x + y) as isize;
                if score > best_score {
                    best_score = score;
                    best_k = k;
                }
            }
            let x = vf[best_k].min(n).max(usize::from(n > 0 && vf[best_k] == 0));
            let y = ((x as isize - best_k).clamp(0, m as isize)) as usize;
            return if (x == 0 && y == 0) || (x == n && y == m) {
                (n / 2, m / 2)
            } else {
                (x, y)
            };
        }
    }
    (n / 2, m / 2)
}

fn conquer<'a>(mut old: Span<'a>, mut new: Span<'a>, vf: &mut V, vb: &mut V, out: &mut Vec<DiffOp<'a>>) {
    let pre = old.common_prefix(new);
    if pre > 0 {
        out.push(DiffOp::Equal(old.sub(0, pre), new.sub(0, pre)));
        old = old.sub(pre, old.len - pre);
        new = new.sub(pre, new.len - pre);
    }
    let suf = old.common_suffix(new);
    let suf_op = (suf > 0).then(|| DiffOp::Equal(old.sub(old.len - suf, suf), new.sub(new.len - suf, suf)));
    old = old.sub(0, old.len - suf);
    new = new.sub(0, new.len - suf);

    if !old.as_slice().is_empty() || !new.as_slice().is_empty() {
        if old.len == 0 {
            out.push(DiffOp::Insert(new));
        } else if new.len == 0 {
            out.push(DiffOp::Delete(old));
        } else {
            let (xs, ys) = find_middle_snake(old, new, vf, vb);
            let (oa, ob) = old.split_at(xs);
            let (na, nb) = new.split_at(ys);
            conquer(oa, na, vf, vb, out);
            conquer(ob, nb, vf, vb, out);
        }
    }
    if let Some(op) = suf_op {
        out.push(op);
    }
}

fn shift_up(diffs: &mut Vec<DiffOp<'_>>, mut p: usize) -> usize {
    while p > 0 {
        match (diffs[p], diffs[p - 1]) {
            (DiffOp::Insert(cur), DiffOp::Equal(prev1, _)) => {
                let s = cur.common_suffix(prev1);
                if s != 0 {
                    if matches!(diffs.get(p + 1), Some(DiffOp::Equal(..))) {
                        diffs[p + 1].grow_up(s);
                    } else {
                        diffs.insert(p + 1, DiffOp::Equal(prev1.sub(prev1.len - s, s), cur.sub(cur.len - s, s)));
                    }
                    diffs[p].shift_up(s);
                    diffs[p - 1].shrink_back(s);
                    if diffs[p - 1].is_empty() {
                        diffs.remove(p - 1);
                        p -= 1;
                    }
                } else if diffs[p - 1].is_empty() {
                    diffs.remove(p - 1);
                    p -= 1;
                } else {
                    break;
                }
            }
            (DiffOp::Delete(cur), DiffOp::Equal(_, prev2)) => {
                let s = cur.common_suffix(prev2);
                if s != 0 {
                    if matches!(diffs.get(p + 1), Some(DiffOp::Equal(..))) {
                        diffs[p + 1].grow_up(s);
                    } else {
                        diffs.insert(p + 1, DiffOp::Equal(cur.sub(cur.len - s, s), prev2.sub(prev2.len - s, s)));
                    }
                    diffs[p].shift_up(s);
                    diffs[p - 1].shrink_back(s);
                    if diffs[p - 1].is_empty() {
                        diffs.remove(p - 1);
                        p -= 1;
                    }
                } else if diffs[p - 1].is_empty() {
                    diffs.remove(p - 1);
                    p -= 1;
                } else {
                    break;
                }
            }
            (DiffOp::Insert(_), DiffOp::Delete(_)) | (DiffOp::Delete(_), DiffOp::Insert(_)) => {
                diffs.swap(p - 1, p);
                p -= 1;
            }
            (cur @ DiffOp::Insert(_), DiffOp::Insert(_)) | (cur @ DiffOp::Delete(_), DiffOp::Delete(_)) => {
                diffs[p - 1].grow_down(cur.len());
                diffs.remove(p);
                p -= 1;
            }
            _ => break,
        }
    }
    p
}

fn shift_down(diffs: &mut Vec<DiffOp<'_>>, mut p: usize) -> usize {
    while p + 1 < diffs.len() {
        match (diffs[p], diffs[p + 1]) {
            (DiffOp::Insert(cur), DiffOp::Equal(next1, _)) => {
                let s = cur.common_prefix(next1);
                if s != 0 {
                    if p > 0 && matches!(diffs.get(p - 1), Some(DiffOp::Equal(..))) {
                        diffs[p - 1].grow_down(s);
                    } else {
                        diffs.insert(p, DiffOp::Equal(next1.sub(0, s), cur.sub(0, s)));
                        p += 1;
                    }
                    diffs[p].shift_down(s);
                    diffs[p + 1].shrink_front(s);
                    if diffs[p + 1].is_empty() {
                        diffs.remove(p + 1);
                    }
                } else if diffs[p + 1].is_empty() {
                    diffs.remove(p + 1);
                } else {
                    break;
                }
            }
            (DiffOp::Delete(cur), DiffOp::Equal(_, next2)) => {
                let s = cur.common_prefix(next2);
                if s != 0 {
                    if p > 0 && matches!(diffs.get(p - 1), Some(DiffOp::Equal(..))) {
                        diffs[p - 1].grow_down(s);
                    } else {
                        diffs.insert(p, DiffOp::Equal(cur.sub(0, s), next2.sub(0, s)));
                        p += 1;
                    }
                    diffs[p].shift_down(s);
                    diffs[p + 1].shrink_front(s);
                    if diffs[p + 1].is_empty() {
                        diffs.remove(p + 1);
                    }
                } else if diffs[p + 1].is_empty() {
                    diffs.remove(p + 1);
                } else {
                    break;
                }
            }
            (DiffOp::Insert(_), DiffOp::Delete(_)) | (DiffOp::Delete(_), DiffOp::Insert(_)) => {
                diffs.swap(p, p + 1);
                p += 1;
            }
            (DiffOp::Insert(_), nxt @ DiffOp::Insert(_)) | (DiffOp::Delete(_), nxt @ DiffOp::Delete(_)) => {
                diffs[p].grow_down(nxt.len());
                diffs.remove(p + 1);
            }
            _ => break,
        }
    }
    p
}

fn compact_diffs(diffs: &mut Vec<DiffOp<'_>>) {
    let mut p = 0;
    while p < diffs.len() {
        if matches!(diffs[p], DiffOp::Delete(_)) {
            p = shift_up(diffs, p);
            p = shift_down(diffs, p);
        }
        p += 1;
    }
    let mut p = 0;
    while p < diffs.len() {
        if matches!(diffs[p], DiffOp::Insert(_)) {
            p = shift_up(diffs, p);
            p = shift_down(diffs, p);
        }
        p += 1;
    }
}

struct Classifier<'a> {
    slots: Vec<u32>,
    entries: Vec<(u64, &'a [u8])>,
}

impl<'a> Classifier<'a> {
    fn with_capacity(cap: usize) -> Self {
        let tbl = (cap.saturating_mul(2)).next_power_of_two().max(16);
        Self {
            slots: vec![u32::MAX; tbl],
            entries: Vec::with_capacity(cap),
        }
    }
    fn fx_hash(mut b: &[u8]) -> u64 {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        let mut h = 0u64;
        while b.len() >= 8 {
            let w = u64::from_le_bytes(b[..8].try_into().unwrap());
            h = (h.rotate_left(5) ^ w).wrapping_mul(K);
            b = &b[8..];
        }
        for &x in b {
            h = (h.rotate_left(5) ^ (x as u64)).wrapping_mul(K);
        }
        h
    }
    fn grow(&mut self) {
        let tbl = (self.slots.len() * 2).max(16);
        let mask = tbl - 1;
        self.slots.clear();
        self.slots.resize(tbl, u32::MAX);
        for (idx, &(h, _)) in self.entries.iter().enumerate() {
            let mut slot = (h as usize) & mask;
            while self.slots[slot] != u32::MAX {
                slot = (slot + 1) & mask;
            }
            self.slots[slot] = idx as u32;
        }
    }
    fn classify(&mut self, rec: &'a [u8]) -> u32 {
        if (self.entries.len() + 1) * 10 >= self.slots.len() * 7 {
            self.grow();
        }
        let h = Self::fx_hash(rec);
        let mask = self.slots.len() - 1;
        let mut slot = (h as usize) & mask;
        loop {
            let cur = self.slots[slot];
            if cur == u32::MAX {
                let id = self.entries.len() as u32;
                self.entries.push((h, rec));
                self.slots[slot] = id;
                return id;
            }
            let (eh, er) = self.entries[cur as usize];
            if eh == h && er == rec {
                return cur;
            }
            slot = (slot + 1) & mask;
        }
    }
}

#[derive(Debug)]
pub struct DiffOptions {
    context_len: usize,
    original_filename: Option<Cow<'static, str>>,
    modified_filename: Option<Cow<'static, str>>,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl DiffOptions {
    pub fn new() -> Self {
        Self {
            context_len: 3,
            original_filename: Some("original".into()),
            modified_filename: Some("modified".into()),
        }
    }
    pub fn set_context_len(&mut self, context_len: usize) -> &mut Self {
        self.context_len = context_len;
        self
    }
    pub fn set_original_filename<T: Into<Cow<'static, str>>>(&mut self, name: T) -> &mut Self {
        self.original_filename = Some(name.into());
        self
    }
    pub fn set_modified_filename<T: Into<Cow<'static, str>>>(&mut self, name: T) -> &mut Self {
        self.modified_filename = Some(name.into());
        self
    }
    pub fn create_patch_bytes<'a>(&self, original: &'a [u8], modified: &'a [u8]) -> Patch<'a> {
        let old_lines: Vec<&'a [u8]> = LineIter(original).collect();
        let new_lines: Vec<&'a [u8]> = LineIter(modified).collect();

        let mut prefix = 0usize;
        let min_len = old_lines.len().min(new_lines.len());
        while prefix < min_len && old_lines[prefix] == new_lines[prefix] {
            prefix += 1;
        }
        let mut suffix = 0usize;
        while prefix + suffix < old_lines.len()
            && prefix + suffix < new_lines.len()
            && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
        {
            suffix += 1;
        }

        let old_mid = &old_lines[prefix..old_lines.len() - suffix];
        let new_mid = &new_lines[prefix..new_lines.len() - suffix];

        let hunks = if old_mid.is_empty() && new_mid.is_empty() {
            Vec::new()
        } else {
            let mut clf = Classifier::with_capacity(old_mid.len() + new_mid.len());
            let mut old_ids = vec![0u32; prefix];
            let mut new_ids = vec![0u32; prefix];
            for &line in old_mid {
                old_ids.push(clf.classify(line) + 1);
            }
            for &line in new_mid {
                new_ids.push(clf.classify(line) + 1);
            }
            let (old_suf, new_suf) = (old_ids.len(), new_ids.len());
            old_ids.resize(old_suf + suffix, 0);
            new_ids.resize(new_suf + suffix, 0);

            let mut sol = Vec::new();
            if prefix > 0 {
                sol.push(DiffOp::Equal(
                    Span::new(&old_ids, 0, prefix),
                    Span::new(&new_ids, 0, prefix),
                ));
            }
            let alloc_d = (((old_suf - prefix) + (new_suf - prefix)).div_ceil(2) + 1).min(4098);
            let mut vf = V::new(alloc_d);
            let mut vb = V::new(alloc_d);
            conquer(
                Span::new(&old_ids, prefix, old_suf - prefix),
                Span::new(&new_ids, prefix, new_suf - prefix),
                &mut vf,
                &mut vb,
                &mut sol,
            );
            if suffix > 0 {
                sol.push(DiffOp::Equal(
                    Span::new(&old_ids, old_suf, suffix),
                    Span::new(&new_ids, new_suf, suffix),
                ));
            }
            compact_diffs(&mut sol);
            to_hunks(&old_lines, &new_lines, &sol, self.context_len)
        };

        let cow_bytes = |c: Cow<'static, str>| match c {
            Cow::Borrowed(b) => Cow::Borrowed(b.as_bytes()),
            Cow::Owned(o) => Cow::Owned(o.into_bytes()),
        };
        Patch {
            original: self.original_filename.clone().map(cow_bytes),
            modified: self.modified_filename.clone().map(cow_bytes),
            hunks,
        }
    }
}

pub fn create_patch_bytes<'a>(original: &'a [u8], modified: &'a [u8]) -> Patch<'a> {
    DiffOptions::new().create_patch_bytes(original, modified)
}

fn to_hunks<'a>(
    lines1: &[&'a [u8]],
    lines2: &[&'a [u8]],
    solution: &[DiffOp<'_>],
    context_len: usize,
) -> Vec<Hunk<'a>> {
    let mut edits: Vec<(ops::Range<usize>, ops::Range<usize>)> = Vec::new();
    let (mut ia, mut ib) = (0usize, 0usize);
    let mut cur: Option<(ops::Range<usize>, ops::Range<usize>)> = None;
    for &op in solution {
        match op {
            DiffOp::Equal(a, b) => {
                ia += a.len;
                ib += b.len;
                if let Some(e) = cur.take() {
                    edits.push(e);
                }
            }
            DiffOp::Delete(r) => {
                match &mut cur {
                    Some(e) => e.0.end += r.len,
                    None => cur = Some((ia..ia + r.len, ib..ib)),
                }
                ia += r.len;
            }
            DiffOp::Insert(r) => {
                match &mut cur {
                    Some(e) => e.1.end += r.len,
                    None => cur = Some((ia..ia, ib..ib + r.len)),
                }
                ib += r.len;
            }
        }
    }
    if let Some(e) = cur {
        edits.push(e);
    }

    let calc_end = |e1: usize, e2: usize| {
        let post = cmp::min(
            context_len,
            cmp::min(lines1.len().saturating_sub(e1), lines2.len().saturating_sub(e2)),
        );
        (e1 + post, e2 + post)
    };

    let mut hunks = Vec::new();
    let mut idx = 0;
    while let Some(mut sc) = edits.get(idx) {
        let start1 = sc.0.start.saturating_sub(context_len);
        let start2 = sc.1.start.saturating_sub(context_len);
        let (mut end1, mut end2) = calc_end(sc.0.end, sc.1.end);
        let mut lines = Vec::new();

        for &l in lines2.get(start2..sc.1.start).unwrap_or_default() {
            lines.push(Line::Context(l));
        }
        loop {
            for &l in lines1.get(sc.0.clone()).unwrap_or_default() {
                lines.push(Line::Delete(l));
            }
            for &l in lines2.get(sc.1.clone()).unwrap_or_default() {
                lines.push(Line::Insert(l));
            }
            if let Some(nxt) = edits.get(idx + 1) {
                let next_start1 = cmp::min(nxt.0.start, lines1.len().saturating_sub(1)).saturating_sub(context_len);
                if next_start1 < end1 {
                    for (_, i2) in (sc.0.end..nxt.0.start).zip(sc.1.end..nxt.1.start) {
                        if let Some(&l) = lines2.get(i2) {
                            lines.push(Line::Context(l));
                        }
                    }
                    (end1, end2) = calc_end(nxt.0.end, nxt.1.end);
                    sc = nxt;
                    idx += 1;
                    continue;
                }
            }
            break;
        }
        for &l in lines2.get(sc.1.end..end2).unwrap_or_default() {
            lines.push(Line::Context(l));
        }
        let len1 = end1 - start1;
        let len2 = end2 - start2;
        hunks.push(Hunk::new(
            HunkRange::new(if len1 > 0 { start1 + 1 } else { start1 }, len1),
            HunkRange::new(if len2 > 0 { start2 + 1 } else { start2 }, len2),
            None,
            lines,
        ));
        idx += 1;
    }
    hunks
}

// ─── Unified Patch Application ─────────────────────────────────────────────

#[derive(Debug)]
pub struct ApplyError(usize);

impl fmt::Display for ApplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "error applying hunk #{}", self.0)
    }
}
impl core::error::Error for ApplyError {}

fn pre_image<'a, 'b>(lines: &'b [Line<'a>]) -> impl Iterator<Item = &'a [u8]> + 'b {
    lines.iter().filter_map(|l| match *l {
        Line::Context(b) | Line::Delete(b) => Some(b),
        Line::Insert(_) => None,
    })
}

fn post_image<'a, 'b>(lines: &'b [Line<'a>]) -> impl Iterator<Item = &'a [u8]> + 'b {
    lines.iter().filter_map(|l| match *l {
        Line::Context(b) | Line::Insert(b) => Some(b),
        Line::Delete(_) => None,
    })
}

pub fn apply_bytes(base_image: &[u8], patch: &Patch<'_>) -> Result<Vec<u8>, ApplyError> {
    let base_lines: Vec<&[u8]> = LineIter(base_image).collect();
    let mut cursor = 0usize;
    let mut fast_ok = true;
    let mut positions = Vec::with_capacity(patch.hunks.len());
    for hunk in &patch.hunks {
        let pre_len = pre_image(&hunk.lines).count();
        let pos = hunk.old_range.offset();
        if pos >= cursor
            && pos + pre_len <= base_lines.len()
            && pre_image(&hunk.lines).eq(base_lines[pos..pos + pre_len].iter().copied())
        {
            positions.push((pos, pre_len));
            cursor = pos + pre_len;
        } else {
            fast_ok = false;
            break;
        }
    }
    if fast_ok {
        let mut out = Vec::with_capacity(base_image.len());
        let mut cur = 0usize;
        for (hunk, (pos, pre_len)) in patch.hunks.iter().zip(positions) {
            for &l in &base_lines[cur..pos] {
                out.extend_from_slice(l);
            }
            for l in post_image(&hunk.lines) {
                out.extend_from_slice(l);
            }
            cur = pos + pre_len;
        }
        for &l in &base_lines[cur..] {
            out.extend_from_slice(l);
        }
        return Ok(out);
    }

    let mut image: Vec<(bool, &[u8])> = base_lines.into_iter().map(|l| (false, l)).collect();
    let mut offset: isize = 0;
    for (i, hunk) in patch.hunks.iter().enumerate() {
        let pre_len = pre_image(&hunk.lines).count();
        let raw_start = hunk.new_range.offset() as isize;
        let start = raw_start
            .saturating_add(offset)
            .clamp(0, image.len() as isize) as usize;
        let matches_at = |pos: usize, img: &[(bool, &[u8])]| -> bool {
            let Some(win) = img.get(pos..pos + pre_len) else {
                return false;
            };
            !win.iter().any(|&(patched, _)| patched)
                && pre_image(&hunk.lines).eq(win.iter().map(|&(_, b)| b))
        };
        let mut found = matches_at(start, &image).then_some(start);
        if found.is_none() {
            let max_delta = start.max(image.len().saturating_sub(start));
            for d in 1..=max_delta {
                if let Some(back) = start.checked_sub(d)
                    && matches_at(back, &image)
                {
                    found = Some(back);
                    break;
                }
                let fwd = start + d;
                if fwd <= image.len() && matches_at(fwd, &image) {
                    found = Some(fwd);
                    break;
                }
            }
        }
        let pos = found.ok_or(ApplyError(i + 1))?;
        offset = pos as isize - raw_start;
        image.splice(pos..pos + pre_len, post_image(&hunk.lines).map(|l| (true, l)));
    }
    let total: usize = image.iter().map(|(_, l)| l.len()).sum();
    let mut out = Vec::with_capacity(total);
    for (_, l) in image {
        out.extend_from_slice(l);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{apply_bytes, create_patch_bytes};

    #[test]
    fn zero_context_insertions_keep_the_preceding_line() {
        for (a, b) in [
            (&b"a\n"[..], &b"x\na\n"[..]),
            (b"a\nb\n", b"a\nx\nb\n"),
            (b"a\n", b"a\na"),
            (b"a\nb\nc\n", b"x\na\nb\ny\nc\nz"),
        ] {
            let patch = super::DiffOptions::new().set_context_len(0).create_patch_bytes(a, b);
            assert_eq!(apply_bytes(a, &patch).unwrap(), b);
            assert_eq!(apply_bytes(b, &patch.reverse()).unwrap(), a);
        }
    }

    #[test]
    fn first_line_uses_the_nonempty_side_as_anchor() {
        for data in [
            &b"@@ -0,0 +1 @@\n+x\n"[..],
            b"@@ -1,0 +1 @@\n+x\n",
        ] {
            let p = super::Patch::single_bytes(data).unwrap();
            assert_eq!(apply_bytes(b"a\n", &p).unwrap(), b"x\na\n");
        }
        let p = super::Patch::single_bytes(b"@@ -1 +1,0 @@\n-x\n").unwrap();
        assert_eq!(apply_bytes(b"a\n", &p.reverse()).unwrap(), b"x\na\n");
    }

    #[test]
    fn fuzzy_multi_hunk_apply_tracks_cumulative_offset_across_duplicate_contexts() {
        let orig = b"a\nb\nc\nsep1\nctx\ntarget\nend\nsep2\nctx\ntarget\nend\n";
        let modified = b"a\nB1\nB2\nc\nsep1\nctx\ntarget\nend\nsep2\nctx\nCHANGED\nend\n";
        let patch = create_patch_bytes(orig, modified);
        assert_eq!(patch.hunks().len(), 2);

        // Prepend 6 unrelated lines so hunk 1 shifts by +6; hunk 2 must search from
        // its shifted offset and hit the SECOND `ctx/target/end` block, not the first!
        let mut shifted = b"p1\np2\np3\np4\np5\np6\n".to_vec();
        shifted.extend_from_slice(orig);
        let applied = apply_bytes(&shifted, &patch).unwrap();

        let mut expected = b"p1\np2\np3\np4\np5\np6\n".to_vec();
        expected.extend_from_slice(modified);
        assert_eq!(applied, expected);
    }
}
