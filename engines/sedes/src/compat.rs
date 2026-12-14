// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use core::cell::RefCell;
use rustbox_primitive_core::fnmatch_glob::match_posix_class;
use rustbox_primitive_core::locale::LocaleKind;
use rustbox_primitive_core::mcel::decode_utf8_char;

const RE_DUP_MAX: usize = 32767;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegexSyntax {
    /// GNU default `re_syntax_options = 0` (`RE_SYNTAX_EMACS`-like, used by `tac -r`).
    GnuDefault,
    /// `RE_SYNTAX_POSIX_BASIC & ~RE_CONTEXT_INVALID_DUP & ~RE_NO_EMPTY_RANGES` (used by `nl -bp`, `csplit`, `expr`).
    PosixBasic,
    /// `REG_NEWLINE` variant of POSIX basic regular expressions (`.` does not match `\n`).
    PosixBasicNewline,
    /// `REG_EXTENDED` POSIX extended regular expressions (`.` matches `\n`).
    PosixExtended,
    /// `REG_EXTENDED | REG_NEWLINE` POSIX extended regular expressions (`.` does not match `\n`).
    PosixExtendedNewline,
    /// PCRE-compatible subset (lookarounds, non-capturing groups, `\d`/`\D`, lazy quantifiers).
    Perl,
}

#[derive(Clone, Copy)]
struct ParseConfig {
    is_ere: bool,
    is_gnu_default: bool,
    is_perl: bool,
    dot_newline: bool,
    ignore_case: bool,
    utf8_mode: bool,
    multiline: bool,
    posix_strict_dup: bool,
    sed_mode: bool,
}

#[derive(Clone, Debug)]
enum CharMatcher {
    Literal(u8),
    LiteralIcase(u8),
    Utf8Literal(char),
    Any { dot_newline: bool },
    AnyUtf8 { dot_newline: bool },
    Class { negated: bool, bitmap: [u64; 4] },
    Utf8Class {
        negated: bool,
        bitmap: [u64; 4],
        chars: Vec<char>,
        ranges: Vec<(char, char)>,
    },
}

impl CharMatcher {
    #[inline]
    fn matches_byte(&self, b: u8) -> bool {
        match *self {
            CharMatcher::Literal(c) => b == c,
            CharMatcher::LiteralIcase(c) => b.to_ascii_lowercase() == c,
            CharMatcher::Any { dot_newline } => dot_newline || b != b'\n',
            CharMatcher::Class { negated, bitmap } => {
                let bit = ((bitmap[(b >> 6) as usize] >> (b & 63)) & 1) != 0;
                if negated { !bit } else { bit }
            }
            CharMatcher::Utf8Literal(_)
            | CharMatcher::AnyUtf8 { .. }
            | CharMatcher::Utf8Class { .. } => false,
        }
    }

    fn matches_at(&self, hay: &[u8], pos: usize) -> Option<usize> {
        let b = *hay.get(pos)?;
        match self {
            CharMatcher::Literal(c) => (b == *c).then_some(1),
            CharMatcher::LiteralIcase(c) => (b.to_ascii_lowercase() == *c).then_some(1),
            CharMatcher::Utf8Literal(ch) => {
                let (got, len) = decode_utf8_char(&hay[pos..])?;
                (got == *ch).then_some(len)
            }
            CharMatcher::Any { dot_newline } => (*dot_newline || b != b'\n').then_some(1),
            CharMatcher::AnyUtf8 { dot_newline } => {
                let (got, len) = decode_utf8_char(&hay[pos..])?;
                (*dot_newline || got != '\n').then_some(len)
            }
            CharMatcher::Class { negated, bitmap } => {
                let bit = ((bitmap[(b >> 6) as usize] >> (b & 63)) & 1) != 0;
                (bit ^ *negated).then_some(1)
            }
            CharMatcher::Utf8Class {
                negated,
                bitmap,
                chars,
                ranges,
            } => {
                let (ch, len) = decode_utf8_char(&hay[pos..])?;
                let matched = if (ch as u32) < 128 {
                    let cb = ch as u8;
                    ((bitmap[(cb >> 6) as usize] >> (cb & 63)) & 1) != 0
                } else {
                    chars.contains(&ch) || ranges.iter().any(|&(a, z)| ch >= a && ch <= z)
                };
                (matched ^ *negated).then_some(len)
            }
        }
    }

    #[inline]
    fn is_byte_only(&self) -> bool {
        matches!(
            self,
            CharMatcher::Literal(_)
                | CharMatcher::LiteralIcase(_)
                | CharMatcher::Any { .. }
                | CharMatcher::Class { .. }
        )
    }
}

#[derive(Clone, Debug)]
enum Node {
    AnchorStart,
    AnchorEnd,
    WordBoundary { want_boundary: bool },
    WordStart,
    WordEnd,
    Match(CharMatcher),
    Group {
        id: usize,
        branches: Vec<Vec<Node>>,
    },
    Lookahead {
        positive: bool,
        branches: Vec<Vec<Node>>,
    },
    Lookbehind {
        positive: bool,
        branches: Vec<Vec<Node>>,
    },
    Backref(usize),
    Repeat {
        atom: Box<Node>,
        min: usize,
        max: Option<usize>,
        lazy: bool,
    },
}

#[derive(Clone)]
struct SedesFast(
    alloc::rc::Rc<RefCell<(crate::regex::Regex, crate::regex::Occ, crate::regex::Regs)>>,
);

impl core::fmt::Debug for SedesFast {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SedesFast")
    }
}

#[derive(Clone, Debug)]
pub struct CompiledRegex {
    branches: Vec<Vec<Node>>,
    num_groups: usize,
    ignore_case: bool,
    multiline: bool,
    delim: u8,
    literal_fast: Option<Vec<u8>>,
    sedes_fast: Option<SedesFast>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MatchState {
    pos: usize,
    caps: Vec<Option<(usize, usize)>>,
}

#[inline]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline]
fn set_bitmap(bitmap: &mut [u64; 4], b: u8) {
    bitmap[(b >> 6) as usize] |= 1u64 << (b & 63);
}

fn class_bitmap_digit(negated: bool) -> CharMatcher {
    let mut bitmap = [0u64; 4];
    for b in b'0'..=b'9' {
        set_bitmap(&mut bitmap, b);
    }
    CharMatcher::Class { negated, bitmap }
}

fn class_bitmap_word(negated: bool) -> CharMatcher {
    let mut bitmap = [0u64; 4];
    for b in 0u8..=255 {
        if is_word_byte(b) {
            set_bitmap(&mut bitmap, b);
        }
    }
    CharMatcher::Class { negated, bitmap }
}

fn class_bitmap_space(negated: bool) -> CharMatcher {
    let mut bitmap = [0u64; 4];
    for b in 0u8..=255 {
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
            set_bitmap(&mut bitmap, b);
        }
    }
    CharMatcher::Class { negated, bitmap }
}

fn parse_collating_or_equiv(pat: &[u8], i: usize, kind: u8) -> Result<(u8, usize), &'static [u8]> {
    let mut k = i + 2;
    while k + 1 < pat.len() && !(pat[k] == kind && pat[k + 1] == b']') {
        k += 1;
    }
    if k + 1 >= pat.len() {
        return Err(b"Unmatched [ or [^");
    }
    let inner = &pat[i + 2..k];
    if inner.len() != 1 {
        return Err(b"Invalid collation character");
    }
    Ok((inner[0], k + 2))
}

fn parse_bracket(
    pat: &[u8],
    start: usize,
    cfg: ParseConfig,
) -> Result<(CharMatcher, usize), &'static [u8]> {
    let n = pat.len();
    let mut i = start;
    if i >= n {
        return Err(b"Unmatched [ or [^");
    }
    let mut negated = false;
    if pat[i] == b'^' {
        negated = true;
        i += 1;
    }
    let content_start = i;
    let mut bitmap = [0u64; 4];
    let mut chars: Vec<char> = Vec::new();
    let mut ranges: Vec<(char, char)> = Vec::new();
    while i < n {
        if pat[i] == b']' && i > content_start {
            if cfg.ignore_case {
                for b in b'a'..=b'z' {
                    let lo = ((bitmap[(b >> 6) as usize] >> (b & 63)) & 1) != 0;
                    let up_b = b.to_ascii_uppercase();
                    let up = ((bitmap[(up_b >> 6) as usize] >> (up_b & 63)) & 1) != 0;
                    if lo || up {
                        set_bitmap(&mut bitmap, b);
                        set_bitmap(&mut bitmap, up_b);
                    }
                }
            }
            if cfg.multiline && negated {
                set_bitmap(&mut bitmap, b'\n');
            }
            if cfg.utf8_mode {
                return Ok((
                    CharMatcher::Utf8Class {
                        negated,
                        bitmap,
                        chars,
                        ranges,
                    },
                    i + 1,
                ));
            }
            return Ok((CharMatcher::Class { negated, bitmap }, i + 1));
        }
        if !cfg.is_gnu_default && pat[i] == b'[' && i + 1 < n && pat[i + 1] == b':' {
            let mut k = i + 2;
            while k < n && pat[k].is_ascii_alphabetic() {
                k += 1;
            }
            if k > i + 2 && k + 1 < n && pat[k] == b':' && pat[k + 1] == b']' {
                let cname = &pat[i + 2..k];
                let valid = matches!(
                    cname,
                    b"alnum"
                        | b"alpha"
                        | b"blank"
                        | b"cntrl"
                        | b"digit"
                        | b"graph"
                        | b"lower"
                        | b"print"
                        | b"punct"
                        | b"space"
                        | b"upper"
                        | b"xdigit"
                );
                if !valid {
                    return Err(b"Invalid character class name");
                }
                for b in 0u8..=255 {
                    if match_posix_class(cname, b) {
                        set_bitmap(&mut bitmap, b);
                    }
                }
                i = k + 2;
                continue;
            }
        }
        if cfg.utf8_mode {
            if let Some((first_c, len1)) = decode_utf8_char(&pat[i..]) {
                let next_i = i + len1;
                if next_i + 1 < n && pat[next_i] == b'-' && pat[next_i + 1] != b']' {
                    if let Some((last_c, len2)) = decode_utf8_char(&pat[next_i + 1..]) {
                        if first_c <= last_c {
                            if (last_c as u32) < 128 {
                                for b in (first_c as u8)..=(last_c as u8) {
                                    set_bitmap(&mut bitmap, b);
                                }
                            } else {
                                ranges.push((first_c, last_c));
                            }
                        } else if cfg.sed_mode {
                            return Err(b"Invalid range end");
                        }
                        i = next_i + 1 + len2;
                        continue;
                    }
                }
                if (first_c as u32) < 128 {
                    set_bitmap(&mut bitmap, first_c as u8);
                } else if !chars.contains(&first_c) {
                    chars.push(first_c);
                }
                i = next_i;
                continue;
            }
        }
        let (first, after_first) =
            if pat[i] == b'[' && i + 1 < n && (pat[i + 1] == b'.' || pat[i + 1] == b'=') {
                parse_collating_or_equiv(pat, i, pat[i + 1])?
            } else {
                (pat[i], i + 1)
            };
        if after_first + 1 < n && pat[after_first] == b'-' && pat[after_first + 1] != b']' {
            let rstart = after_first + 1;
            let (last, after_last) = if pat[rstart] == b'['
                && rstart + 1 < n
                && (pat[rstart + 1] == b'.' || pat[rstart + 1] == b'=')
            {
                parse_collating_or_equiv(pat, rstart, pat[rstart + 1])?
            } else {
                (pat[rstart], rstart + 1)
            };
            if first <= last {
                for b in first..=last {
                    set_bitmap(&mut bitmap, b);
                }
            } else if cfg.sed_mode {
                return Err(b"Invalid range end");
            }
            i = after_last;
        } else {
            set_bitmap(&mut bitmap, first);
            i = after_first;
        }
    }
    Err(b"Unmatched [ or [^")
}

fn parse_uint_until(pat: &[u8], mut i: usize) -> Option<(Option<usize>, usize)> {
    if i >= pat.len() || !pat[i].is_ascii_digit() {
        return Some((None, i));
    }
    let mut val = 0usize;
    while i < pat.len() && pat[i].is_ascii_digit() {
        val = val
            .saturating_mul(10)
            .saturating_add(usize::from(pat[i] - b'0'));
        i += 1;
    }
    Some((Some(val), i))
}

struct Parser<'a> {
    pat: &'a [u8],
    pos: usize,
    cfg: ParseConfig,
    next_group: usize,
    closed_groups: usize,
}

impl<'a> Parser<'a> {
    fn parse_branches(&mut self, in_group: bool) -> Result<Vec<Vec<Node>>, &'static [u8]> {
        let mut branches = Vec::new();
        let is_ere = self.cfg.is_ere;
        loop {
            let seq = self.parse_seq(in_group)?;
            branches.push(seq);
            if is_ere && self.pos < self.pat.len() && self.pat[self.pos] == b'|' {
                self.pos += 1;
                continue;
            }
            if !is_ere
                && self.pos + 1 < self.pat.len()
                && self.pat[self.pos] == b'\\'
                && self.pat[self.pos + 1] == b'|'
            {
                self.pos += 2;
                continue;
            }
            break;
        }
        Ok(branches)
    }

    fn at_branch_end(&self, idx: usize) -> bool {
        if idx >= self.pat.len() {
            return true;
        }
        if self.cfg.is_ere {
            return self.pat[idx] == b'|' || self.pat[idx] == b')';
        }
        idx + 1 < self.pat.len()
            && self.pat[idx] == b'\\'
            && (self.pat[idx + 1] == b'|' || self.pat[idx + 1] == b')')
    }

    fn parse_seq(&mut self, in_group: bool) -> Result<Vec<Node>, &'static [u8]> {
        let mut nodes = Vec::new();
        let dot_newline = self.cfg.dot_newline;
        let is_gnu_default = self.cfg.is_gnu_default;
        let is_ere = self.cfg.is_ere;
        let is_perl = self.cfg.is_perl;

        while self.pos < self.pat.len() {
            if is_ere {
                let b = self.pat[self.pos];
                if b == b'|' {
                    break;
                }
                if b == b')' && in_group {
                    break;
                }
            } else if self.pos + 1 < self.pat.len() && self.pat[self.pos] == b'\\' {
                let esc = self.pat[self.pos + 1];
                if esc == b'|' {
                    break;
                }
                if esc == b')' {
                    if in_group {
                        break;
                    }
                    return Err(b"Unmatched ) or \\)");
                }
            }

            let mut is_anchor = false;
            let atom = if self.pat[self.pos] == b'[' {
                let (m, next_pos) = parse_bracket(self.pat, self.pos + 1, self.cfg)?;
                self.pos = next_pos;
                Node::Match(m)
            } else if self.pat[self.pos] == b'.' {
                self.pos += 1;
                if self.cfg.utf8_mode {
                    Node::Match(CharMatcher::AnyUtf8 { dot_newline })
                } else {
                    Node::Match(CharMatcher::Any { dot_newline })
                }
            } else if self.pat[self.pos] == b'^' && (is_gnu_default || is_ere || nodes.is_empty()) {
                self.pos += 1;
                is_anchor = true;
                Node::AnchorStart
            } else if self.pat[self.pos] == b'$'
                && (is_gnu_default || is_ere || self.at_branch_end(self.pos + 1))
            {
                self.pos += 1;
                is_anchor = true;
                Node::AnchorEnd
            } else if is_ere && self.pat[self.pos] == b'(' {
                self.pos += 1;
                if is_perl && self.pat[self.pos..].starts_with(b"?:") {
                    self.pos += 2;
                    let inner = self.parse_branches(true)?;
                    if self.pos >= self.pat.len() || self.pat[self.pos] != b')' {
                        return Err(b"Unmatched ( or \\(");
                    }
                    self.pos += 1;
                    Node::Group {
                        id: 0,
                        branches: inner,
                    }
                } else if is_perl
                    && (self.pat[self.pos..].starts_with(b"?=")
                        || self.pat[self.pos..].starts_with(b"?!"))
                {
                    let positive = self.pat[self.pos + 1] == b'=';
                    self.pos += 2;
                    let inner = self.parse_branches(true)?;
                    if self.pos >= self.pat.len() || self.pat[self.pos] != b')' {
                        return Err(b"Unmatched ( or \\(");
                    }
                    self.pos += 1;
                    nodes.push(Node::Lookahead {
                        positive,
                        branches: inner,
                    });
                    continue;
                } else if is_perl
                    && (self.pat[self.pos..].starts_with(b"?<=")
                        || self.pat[self.pos..].starts_with(b"?<!"))
                {
                    let positive = self.pat[self.pos + 2] == b'=';
                    self.pos += 3;
                    let inner = self.parse_branches(true)?;
                    if self.pos >= self.pat.len() || self.pat[self.pos] != b')' {
                        return Err(b"Unmatched ( or \\(");
                    }
                    self.pos += 1;
                    nodes.push(Node::Lookbehind {
                        positive,
                        branches: inner,
                    });
                    continue;
                } else {
                    self.next_group += 1;
                    let gid = self.next_group;
                    let inner = self.parse_branches(true)?;
                    if self.pos >= self.pat.len() || self.pat[self.pos] != b')' {
                        return Err(b"Unmatched ( or \\(");
                    }
                    self.pos += 1;
                    self.closed_groups = self.closed_groups.max(gid);
                    Node::Group {
                        id: gid,
                        branches: inner,
                    }
                }
            } else if self.pat[self.pos] == b'\\' {
                if self.pos + 1 >= self.pat.len() {
                    return Err(b"Trailing backslash");
                }
                let esc = self.pat[self.pos + 1];
                self.pos += 2;
                if is_ere {
                    match esc {
                        b'1'..=b'9' if self.cfg.sed_mode => {
                            let gid = usize::from(esc - b'0');
                            if gid > self.closed_groups {
                                return Err(b"Invalid back reference");
                            }
                            Node::Backref(gid)
                        }
                        b'd' if !self.cfg.sed_mode => Node::Match(class_bitmap_digit(false)),
                        b'D' if !self.cfg.sed_mode => Node::Match(class_bitmap_digit(true)),
                        b'w' => Node::Match(class_bitmap_word(false)),
                        b'W' => Node::Match(class_bitmap_word(true)),
                        b's' => Node::Match(class_bitmap_space(false)),
                        b'S' => Node::Match(class_bitmap_space(true)),
                        b'n' => Node::Match(CharMatcher::Literal(b'\n')),
                        b'r' if !self.cfg.sed_mode => Node::Match(CharMatcher::Literal(b'\r')),
                        b't' => Node::Match(CharMatcher::Literal(b'\t')),
                        b'b' => {
                            is_anchor = true;
                            Node::WordBoundary {
                                want_boundary: true,
                            }
                        }
                        b'B' => {
                            is_anchor = true;
                            Node::WordBoundary {
                                want_boundary: false,
                            }
                        }
                        b'<' => {
                            is_anchor = true;
                            Node::WordStart
                        }
                        b'>' => {
                            is_anchor = true;
                            Node::WordEnd
                        }
                        other if self.cfg.ignore_case => {
                            Node::Match(CharMatcher::LiteralIcase(other.to_ascii_lowercase()))
                        }
                        other => Node::Match(CharMatcher::Literal(other)),
                    }
                } else {
                    match esc {
                        b'(' => {
                            self.next_group += 1;
                            let gid = self.next_group;
                            let inner = self.parse_branches(true)?;
                            if self.pos + 1 >= self.pat.len()
                                || self.pat[self.pos] != b'\\'
                                || self.pat[self.pos + 1] != b')'
                            {
                                return Err(b"Unmatched ( or \\(");
                            }
                            self.pos += 2;
                            self.closed_groups = self.closed_groups.max(gid);
                            Node::Group {
                                id: gid,
                                branches: inner,
                            }
                        }
                        b'1'..=b'9' => {
                            let gid = usize::from(esc - b'0');
                            if gid > self.closed_groups {
                                return Err(b"Invalid back reference");
                            }
                            Node::Backref(gid)
                        }
                        b'w' => Node::Match(class_bitmap_word(false)),
                        b'W' => Node::Match(class_bitmap_word(true)),
                        b's' => Node::Match(class_bitmap_space(false)),
                        b'S' => Node::Match(class_bitmap_space(true)),
                        b'n' => Node::Match(CharMatcher::Literal(b'\n')),
                        b't' => Node::Match(CharMatcher::Literal(b'\t')),
                        b'b' => {
                            is_anchor = true;
                            Node::WordBoundary {
                                want_boundary: true,
                            }
                        }
                        b'B' => {
                            is_anchor = true;
                            Node::WordBoundary {
                                want_boundary: false,
                            }
                        }
                        b'<' => {
                            is_anchor = true;
                            Node::WordStart
                        }
                        b'>' => {
                            is_anchor = true;
                            Node::WordEnd
                        }
                        other if self.cfg.ignore_case => {
                            Node::Match(CharMatcher::LiteralIcase(other.to_ascii_lowercase()))
                        }
                        other => Node::Match(CharMatcher::Literal(other)),
                    }
                }
            } else if self.cfg.utf8_mode {
                if let Some((ch, clen)) = decode_utf8_char(&self.pat[self.pos..]) {
                    self.pos += clen;
                    if clen == 1 && self.cfg.ignore_case {
                        Node::Match(CharMatcher::LiteralIcase((ch as u8).to_ascii_lowercase()))
                    } else if clen == 1 {
                        Node::Match(CharMatcher::Literal(ch as u8))
                    } else {
                        Node::Match(CharMatcher::Utf8Literal(ch))
                    }
                } else {
                    let ch = self.pat[self.pos];
                    self.pos += 1;
                    Node::Match(CharMatcher::Literal(ch))
                }
            } else {
                let ch = self.pat[self.pos];
                self.pos += 1;
                if self.cfg.ignore_case {
                    Node::Match(CharMatcher::LiteralIcase(ch.to_ascii_lowercase()))
                } else {
                    Node::Match(CharMatcher::Literal(ch))
                }
            };

            if is_anchor && !(self.cfg.sed_mode && is_ere) {
                nodes.push(atom);
                continue;
            }

            let mut node = atom;
            let mut had_rep = false;
            loop {
                let take_lazy = |s: &mut Self| -> bool {
                    if is_perl && s.pos < s.pat.len() && s.pat[s.pos] == b'?' {
                        s.pos += 1;
                        true
                    } else {
                        false
                    }
                };
                if self.pos < self.pat.len() && self.pat[self.pos] == b'*' {
                    if had_rep && !is_ere && self.cfg.posix_strict_dup {
                        return Err(b"Invalid preceding regular expression");
                    }
                    self.pos += 1;
                    let lazy = take_lazy(self);
                    if had_rep && !is_ere && !lazy {
                        continue;
                    }
                    had_rep = true;
                    node = Node::Repeat {
                        atom: Box::new(node),
                        min: 0,
                        max: None,
                        lazy,
                    };
                } else if (is_gnu_default || is_ere)
                    && self.pos < self.pat.len()
                    && self.pat[self.pos] == b'+'
                {
                    self.pos += 1;
                    let lazy = take_lazy(self);
                    had_rep = true;
                    node = Node::Repeat {
                        atom: Box::new(node),
                        min: 1,
                        max: None,
                        lazy,
                    };
                } else if (is_gnu_default || is_ere)
                    && self.pos < self.pat.len()
                    && self.pat[self.pos] == b'?'
                {
                    self.pos += 1;
                    let lazy = take_lazy(self);
                    had_rep = true;
                    node = Node::Repeat {
                        atom: Box::new(node),
                        min: 0,
                        max: Some(1),
                        lazy,
                    };
                } else if !is_gnu_default
                    && !is_ere
                    && self.pos + 1 < self.pat.len()
                    && self.pat[self.pos] == b'\\'
                    && (self.pat[self.pos + 1] == b'+' || self.pat[self.pos + 1] == b'?')
                {
                    let op = self.pat[self.pos + 1];
                    self.pos += 2;
                    had_rep = true;
                    node = Node::Repeat {
                        atom: Box::new(node),
                        min: if op == b'+' { 1 } else { 0 },
                        max: if op == b'+' { None } else { Some(1) },
                        lazy: false,
                    };
                } else if is_ere && self.pos < self.pat.len() && self.pat[self.pos] == b'{' {
                    if let Some((min_opt, p1)) = parse_uint_until(self.pat, self.pos + 1) {
                        if let Some(min_val) = min_opt {
                            if self.cfg.sed_mode && min_val > RE_DUP_MAX {
                                break;
                            }
                            let mut cur = p1;
                            let mut over_max = false;
                            let max_opt = if cur < self.pat.len() && self.pat[cur] == b',' {
                                cur += 1;
                                let (m2, p2) = parse_uint_until(self.pat, cur).unwrap();
                                cur = p2;
                                if self.cfg.sed_mode && m2.is_some_and(|mx| mx > RE_DUP_MAX) {
                                    over_max = true;
                                }
                                m2
                            } else {
                                Some(min_val)
                            };
                            if over_max {
                                return Err(b"Invalid content of \\{\\}");
                            }
                            if cur < self.pat.len() && self.pat[cur] == b'}' {
                                if min_val > RE_DUP_MAX
                                    || max_opt.is_some_and(|mx| mx > RE_DUP_MAX || mx < min_val)
                                {
                                    return Err(b"Invalid content of \\{\\}");
                                }
                                self.pos = cur + 1;
                                let lazy = take_lazy(self);
                                had_rep = true;
                                node = Node::Repeat {
                                    atom: Box::new(node),
                                    min: min_val,
                                    max: max_opt,
                                    lazy,
                                };
                                continue;
                            }
                        }
                    }
                    break;
                } else if !is_ere && !is_gnu_default
                    && self.pos + 1 < self.pat.len()
                    && self.pat[self.pos] == b'\\'
                    && self.pat[self.pos + 1] == b'{'
                {
                    if self.cfg.sed_mode {
                        let (min_opt, p1) = parse_uint_until(self.pat, self.pos + 2).unwrap();
                        let min_val = min_opt.ok_or(b"Invalid content of \\{\\}" as &[u8])?;
                        if min_val > RE_DUP_MAX {
                            return Err(b"Invalid content of \\{\\}");
                        }
                        let mut cur = p1;
                        let max_opt = if cur < self.pat.len() && self.pat[cur] == b',' {
                            cur += 1;
                            let (m2, p2) = parse_uint_until(self.pat, cur).unwrap();
                            if m2.is_some_and(|mx| mx > RE_DUP_MAX) {
                                return Err(b"Invalid content of \\{\\}");
                            }
                            cur = p2;
                            m2
                        } else {
                            Some(min_val)
                        };
                        if cur + 1 >= self.pat.len()
                            || self.pat[cur] != b'\\'
                            || self.pat[cur + 1] != b'}'
                        {
                            return Err(b"Invalid content of \\{\\}");
                        }
                        if max_opt.is_some_and(|mx| mx < min_val) {
                            return Err(b"Invalid content of \\{\\}");
                        }
                        self.pos = cur + 2;
                        had_rep = true;
                        node = Node::Repeat {
                            atom: Box::new(node),
                            min: min_val,
                            max: max_opt,
                            lazy: false,
                        };
                    } else {
                        let mut scan = self.pos + 2;
                        let mut end_brace = None;
                        while scan + 1 < self.pat.len() {
                            if self.pat[scan] == b'\\' && self.pat[scan + 1] == b'}' {
                                end_brace = Some(scan);
                                break;
                            }
                            scan += 1;
                        }
                        let Some(end_brace) = end_brace else {
                            return Err(b"Unmatched \\{");
                        };
                        let (min_opt, p1) = parse_uint_until(self.pat, self.pos + 2).unwrap();
                        let (min_val, max_opt) = if p1 < end_brace && self.pat[p1] == b',' {
                            let min_val = min_opt.unwrap_or(0);
                            let (m2, p2) = parse_uint_until(self.pat, p1 + 1).unwrap();
                            if p2 != end_brace {
                                return Err(b"Invalid content of \\{\\}");
                            }
                            (min_val, m2)
                        } else {
                            let min_val = min_opt.ok_or(b"Invalid content of \\{\\}" as &[u8])?;
                            if p1 != end_brace {
                                return Err(b"Invalid content of \\{\\}");
                            }
                            (min_val, Some(min_val))
                        };
                        if min_val > RE_DUP_MAX
                            || max_opt.is_some_and(|mx| mx > RE_DUP_MAX || mx < min_val)
                        {
                            return Err(b"Invalid content of \\{\\}");
                        }
                        self.pos = end_brace + 2;
                        had_rep = true;
                        node = Node::Repeat {
                            atom: Box::new(node),
                            min: min_val,
                            max: max_opt,
                            lazy: false,
                        };
                    }
                } else {
                    break;
                }
            }
            nodes.push(node);
        }
        Ok(nodes)
    }
}

fn build_compiled(
    pattern: &[u8],
    cfg: ParseConfig,
    delim: u8,
) -> Result<CompiledRegex, &'static [u8]> {
    let mut parser = Parser {
        pat: pattern,
        pos: 0,
        cfg,
        next_group: 0,
        closed_groups: 0,
    };
    let branches = parser.parse_branches(false)?;
    if parser.pos < pattern.len() {
        return Err(b"Unmatched ) or \\)");
    }
    let literal_fast = if !cfg.ignore_case && branches.len() == 1 {
        let mut lits = Vec::with_capacity(branches[0].len());
        let mut ok = !branches[0].is_empty();
        for n in &branches[0] {
            if let Node::Match(CharMatcher::Literal(c)) = n {
                lits.push(*c);
            } else {
                ok = false;
                break;
            }
        }
        if ok { Some(lits) } else { None }
    } else {
        None
    };
    let sedes_fast = if literal_fast.is_none()
        && !cfg.utf8_mode
        && !cfg.is_perl
        && !cfg.is_gnu_default
        && delim == b'\n'
    {
        crate::parse::parse(pattern, cfg.is_ere, cfg.ignore_case, !cfg.dot_newline)
            .ok()
            .filter(|parsed| parsed.nsub == parser.next_group)
            .map(|parsed| {
                SedesFast(alloc::rc::Rc::new(RefCell::new((
                    crate::regex::Regex::new(parsed, true, cfg.ignore_case),
                    crate::regex::Occ::new(),
                    crate::regex::Regs::new(),
                ))))
            })
    } else {
        None
    };
    Ok(CompiledRegex {
        branches,
        num_groups: parser.next_group,
        ignore_case: cfg.ignore_case,
        multiline: cfg.multiline,
        delim,
        literal_fast,
        sedes_fast,
    })
}

pub fn compile_regex(pattern: &[u8], syntax: RegexSyntax) -> Result<CompiledRegex, &'static [u8]> {
    compile_regex_locale(pattern, syntax, false, LocaleKind::Posix)
}

pub fn compile_regex_icase(
    pattern: &[u8],
    syntax: RegexSyntax,
    ignore_case: bool,
) -> Result<CompiledRegex, &'static [u8]> {
    compile_regex_locale(pattern, syntax, ignore_case, LocaleKind::Posix)
}

pub fn compile_regex_locale(
    pattern: &[u8],
    syntax: RegexSyntax,
    ignore_case: bool,
    locale: LocaleKind,
) -> Result<CompiledRegex, &'static [u8]> {
    let cfg = ParseConfig {
        is_ere: matches!(
            syntax,
            RegexSyntax::PosixExtended | RegexSyntax::PosixExtendedNewline | RegexSyntax::Perl
        ),
        is_gnu_default: matches!(syntax, RegexSyntax::GnuDefault),
        is_perl: matches!(syntax, RegexSyntax::Perl),
        dot_newline: matches!(syntax, RegexSyntax::PosixBasic | RegexSyntax::PosixExtended),
        ignore_case,
        utf8_mode: locale == LocaleKind::Utf8,
        multiline: false,
        posix_strict_dup: false,
        sed_mode: false,
    };
    build_compiled(pattern, cfg, b'\n')
}

// ============================================================================
// General multi-state matcher for UTF-8, PCRE lookarounds/lazy, or > 9 groups
// ============================================================================

const MAX_STATES_PER_STEP: usize = 4096;

fn push_unique_state(out: &mut Vec<MatchState>, st: MatchState) {
    if out.len() < MAX_STATES_PER_STEP && !out.contains(&st) {
        out.push(st);
    }
}

fn match_seq_states(
    nodes: &[Node],
    hay: &[u8],
    init: MatchState,
    newline_anchor: bool,
    delim: u8,
    ignore_case: bool,
) -> Vec<MatchState> {
    let mut states = vec![init];
    for node in nodes {
        let mut next = Vec::new();
        for st in states {
            match_node_states(node, hay, st, newline_anchor, delim, ignore_case, &mut next);
        }
        if next.is_empty() {
            return next;
        }
        states = next;
    }
    states
}

fn match_node_states(
    node: &Node,
    hay: &[u8],
    st: MatchState,
    newline_anchor: bool,
    delim: u8,
    ignore_case: bool,
    out: &mut Vec<MatchState>,
) {
    let pos = st.pos;
    match node {
        Node::AnchorStart => {
            if pos == 0 || (newline_anchor && hay[pos - 1] == delim) {
                push_unique_state(out, st);
            }
        }
        Node::AnchorEnd => {
            if pos == hay.len() || (newline_anchor && hay[pos] == delim) {
                push_unique_state(out, st);
            }
        }
        Node::WordBoundary { want_boundary } => {
            let left = pos > 0 && is_word_byte(hay[pos - 1]);
            let right = pos < hay.len() && is_word_byte(hay[pos]);
            if (left != right) == *want_boundary {
                push_unique_state(out, st);
            }
        }
        Node::WordStart => {
            let left = pos > 0 && is_word_byte(hay[pos - 1]);
            let right = pos < hay.len() && is_word_byte(hay[pos]);
            if !left && right {
                push_unique_state(out, st);
            }
        }
        Node::WordEnd => {
            let left = pos > 0 && is_word_byte(hay[pos - 1]);
            let right = pos < hay.len() && is_word_byte(hay[pos]);
            if left && !right {
                push_unique_state(out, st);
            }
        }
        Node::Match(cm) => {
            if let Some(advance) = cm.matches_at(hay, pos) {
                let mut ns = st;
                ns.pos = pos + advance;
                push_unique_state(out, ns);
            }
        }
        Node::Group { id, branches } => {
            let gid = *id;
            for br in branches {
                for mut ns in
                    match_seq_states(br, hay, st.clone(), newline_anchor, delim, ignore_case)
                {
                    if gid >= 1 && gid <= ns.caps.len() {
                        ns.caps[gid - 1] = Some((pos, ns.pos));
                    }
                    push_unique_state(out, ns);
                }
            }
        }
        Node::Lookahead { positive, branches } => {
            let matched = match_branches_general(
                branches,
                hay,
                pos,
                newline_anchor,
                delim,
                st.caps.len(),
                ignore_case,
            )
            .is_some();
            if matched == *positive {
                push_unique_state(out, st);
            }
        }
        Node::Lookbehind { positive, branches } => {
            let mut matched = false;
            let mut start = pos;
            loop {
                let init = MatchState {
                    pos: start,
                    caps: vec![None; st.caps.len()],
                };
                for br in branches {
                    if match_seq_states(br, hay, init.clone(), newline_anchor, delim, ignore_case)
                        .iter()
                        .any(|res| res.pos == pos)
                    {
                        matched = true;
                        break;
                    }
                }
                if matched || start == 0 {
                    break;
                }
                start -= 1;
            }
            if matched == *positive {
                push_unique_state(out, st);
            }
        }
        Node::Backref(gid) => {
            if *gid >= 1 && *gid <= st.caps.len() {
                if let Some((s, e)) = st.caps[*gid - 1] {
                    let sub = &hay[s..e];
                    let ok = if ignore_case {
                        hay.len() - pos >= sub.len()
                            && hay[pos..pos + sub.len()].eq_ignore_ascii_case(sub)
                    } else {
                        hay[pos..].starts_with(sub)
                    };
                    if ok {
                        let mut ns = st;
                        ns.pos = pos + sub.len();
                        push_unique_state(out, ns);
                    }
                }
            }
        }
        Node::Repeat {
            atom,
            min,
            max,
            lazy,
        } => {
            if matches!(
                atom.as_ref(),
                Node::Group { .. }
                    | Node::Lookahead { .. }
                    | Node::Lookbehind { .. }
                    | Node::Repeat { .. }
            ) {
                #[allow(clippy::too_many_arguments)]
                fn repeat_dfs(
                    atom: &Node,
                    min: usize,
                    max: Option<usize>,
                    lazy: bool,
                    hay: &[u8],
                    cst: MatchState,
                    step: usize,
                    newline_anchor: bool,
                    delim: u8,
                    ignore_case: bool,
                    out: &mut Vec<MatchState>,
                ) {
                    if lazy && step >= min {
                        push_unique_state(out, cst.clone());
                    }
                    if max.is_none_or(|mx| step < mx) {
                        let mut next = Vec::new();
                        match_node_states(
                            atom,
                            hay,
                            cst.clone(),
                            newline_anchor,
                            delim,
                            ignore_case,
                            &mut next,
                        );
                        for ns in next {
                            if ns.pos == cst.pos && step >= min && ns == cst {
                                continue;
                            }
                            if max.is_none() && ns.pos == cst.pos && step >= min && step > 1 {
                                continue;
                            }
                            repeat_dfs(
                                atom,
                                min,
                                max,
                                lazy,
                                hay,
                                ns,
                                step + 1,
                                newline_anchor,
                                delim,
                                ignore_case,
                                out,
                            );
                        }
                    }
                    if !lazy && step >= min {
                        push_unique_state(out, cst);
                    }
                }
                repeat_dfs(
                    atom,
                    *min,
                    *max,
                    *lazy,
                    hay,
                    st,
                    0,
                    newline_anchor,
                    delim,
                    ignore_case,
                    out,
                );
            } else {
                let mut layers: Vec<Vec<MatchState>> = Vec::new();
                let mut cur = vec![st];
                let mut step = 0usize;
                if *min == 0 {
                    layers.push(cur.clone());
                }
                loop {
                    if let Some(mx) = max {
                        if step >= *mx {
                            break;
                        }
                    }
                    let mut next = Vec::new();
                    for cst in &cur {
                        match_node_states(
                            atom,
                            hay,
                            cst.clone(),
                            newline_anchor,
                            delim,
                            ignore_case,
                            &mut next,
                        );
                    }
                    if next.is_empty() || next == cur {
                        break;
                    }
                    step += 1;
                    if step >= *min {
                        layers.push(next.clone());
                    }
                    cur = next;
                }
                if *lazy {
                    for layer in layers {
                        for ns in layer {
                            push_unique_state(out, ns);
                        }
                    }
                } else {
                    for layer in layers.into_iter().rev() {
                        for ns in layer {
                            push_unique_state(out, ns);
                        }
                    }
                }
            }
        }
    }
}

fn match_branches_general(
    branches: &[Vec<Node>],
    hay: &[u8],
    pos: usize,
    newline_anchor: bool,
    delim: u8,
    num_groups: usize,
    ignore_case: bool,
) -> Option<MatchState> {
    let init = MatchState {
        pos,
        caps: vec![None; num_groups],
    };
    let mut best: Option<MatchState> = None;
    for branch in branches {
        for st in match_seq_states(branch, hay, init.clone(), newline_anchor, delim, ignore_case) {
            if best.as_ref().is_none_or(|b| st.pos > b.pos) {
                best = Some(st);
            }
        }
    }
    best
}

impl CompiledRegex {
    #[inline]
    pub fn num_groups(&self) -> usize {
        self.num_groups
    }

    pub fn has_match(&self, hay: &[u8]) -> bool {
        if let Some(ref lit) = self.literal_fast {
            return crate::bytes::find(hay, lit).is_some();
        }
        if let Some(ref cell) = self.sedes_fast {
            let (re, occ, regs) = &mut *cell.0.borrow_mut();
            occ.changed();
            return re.exec(hay, 0, crate::regex::Mode::Bool, regs, occ);
        }
        self.find_next_captures(hay, 0, true).is_some()
    }

    fn match_at(&self, hay: &[u8], pos: usize, newline_anchor: bool) -> Option<MatchState> {
        match_branches_general(
            &self.branches,
            hay,
            pos,
            newline_anchor,
            self.delim,
            self.num_groups,
            self.ignore_case,
        )
    }

    /// Find the earliest match starting at or after `start_from`, returning `(start, end, captures)`.
    pub fn find_next_captures(
        &self,
        hay: &[u8],
        start_from: usize,
        newline_anchor: bool,
    ) -> Option<(usize, usize, Vec<Option<(usize, usize)>>)> {
        if start_from > hay.len() {
            return None;
        }
        if self.num_groups == 0 {
            if let Some(ref lit) = self.literal_fast {
                let rel = crate::bytes::find(&hay[start_from..], lit)?;
                let p = start_from + rel;
                return Some((p, p + lit.len(), Vec::new()));
            }
        }
        if newline_anchor {
            if let Some(ref cell) = self.sedes_fast {
                let (re, occ, regs) = &mut *cell.0.borrow_mut();
                occ.changed();
                let mode = if self.num_groups == 0 {
                    crate::regex::Mode::Span
                } else {
                    crate::regex::Mode::Caps
                };
                if re.exec(hay, start_from, mode, regs, occ) {
                    let mut caps = Vec::new();
                    if self.num_groups > 0 {
                        caps.reserve(self.num_groups);
                        for g in 1..=self.num_groups {
                            let pair = regs.get(g).copied().unwrap_or((-1, -1));
                            caps.push(
                                (pair.0 >= 0 && pair.1 >= 0)
                                    .then_some((pair.0 as usize, pair.1 as usize)),
                            );
                        }
                    }
                    return Some((regs[0].0 as usize, regs[0].1 as usize, caps));
                }
                return None;
            }
        }
        let mut start = start_from;
        while start <= hay.len() {
            if let Some(st) = self.match_at(hay, start, newline_anchor) {
                return Some((start, st.pos, st.caps));
            }
            start += 1;
        }
        None
    }

    /// Match anchored at index 0 with `newline_anchor = false` (matching GNU `expr` `re_match`).
    pub fn match_anchored_expr(&self, hay: &[u8]) -> Option<(usize, Option<(usize, usize)>)> {
        let st = self.match_at(hay, 0, false)?;
        let g1 = st.caps.first().copied().flatten();
        Some((st.pos, g1))
    }

    /// Match anchored at index 0 with caller-selected `newline_anchor` (matching GNU `re_match` at offset 0).
    pub fn match_prefix(&self, hay: &[u8], newline_anchor: bool) -> Option<usize> {
        let st = self.match_at(hay, 0, newline_anchor)?;
        Some(st.pos)
    }

    /// Exact equivalent of GNU `re_search(pat, buf, limit, limit - 1, 1 - limit, &regs)` for `tac -r`.
    pub fn search_backward(&self, hay: &[u8], limit: usize) -> Option<(usize, usize)> {
        if limit == 0 || limit > hay.len() {
            return None;
        }
        let sub = &hay[..limit];
        let mut start = limit - 1;
        loop {
            if let Some(st) = self.match_at(sub, start, true) {
                return Some((start, st.pos));
            }
            if start == 0 {
                break;
            }
            start -= 1;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emacs_braces_are_literal() {
        let pattern = br"ab\{2\}";
        let emacs = compile_regex(pattern, RegexSyntax::GnuDefault).unwrap();
        assert!(!emacs.has_match(b"abb"));
        assert!(emacs.has_match(b"ab{2}"));
        assert!(compile_regex(pattern, RegexSyntax::PosixBasic).unwrap().has_match(b"abb"));
    }

    #[test]
    fn matches_tac_nl_and_expr_groups() {
        let re = compile_regex(b"[0-9]+", RegexSyntax::GnuDefault).unwrap();
        let hay = b"a1b22c333";
        assert_eq!(re.search_backward(hay, 9), Some((8, 9)));
        assert_eq!(re.search_backward(hay, 8), Some((7, 8)));
        assert_eq!(re.search_backward(hay, 7), Some((6, 7)));
        assert_eq!(re.search_backward(hay, 6), Some((4, 5)));

        let bre = compile_regex(b"^foo\\|bar$", RegexSyntax::PosixBasic).unwrap();
        assert!(bre.has_match(b"foobar"));
        assert!(bre.has_match(b"xbar"));
        assert!(!bre.has_match(b"xbarx"));

        let ere = compile_regex(b"[a-z]*\\([0-9]*\\)", RegexSyntax::PosixBasic).unwrap();
        assert_eq!(ere.num_groups(), 1);
        assert_eq!(ere.match_anchored_expr(b"abc123"), Some((6, Some((3, 6)))));

        let backref = compile_regex(b"\\(a*\\)\\1", RegexSyntax::PosixBasic).unwrap();
        assert_eq!(backref.match_anchored_expr(b"aaaa"), Some((4, Some((0, 2)))));

        let posix_ere = compile_regex(b"^(sub|other)/[a-z]+$", RegexSyntax::PosixExtended).unwrap();
        assert!(posix_ere.has_match(b"sub/file"));
        assert!(!posix_ere.has_match(b"sub/123"));

        let nl = compile_regex(b"a.b", RegexSyntax::PosixBasicNewline).unwrap();
        assert!(nl.has_match(b"axb"));
        assert!(!nl.has_match(b"a\nb"));

        let ns = compile_regex(
            br"^\(.\)[ \t]*\(::\)?\([^][:]\|:[^:]\)*",
            RegexSyntax::GnuDefault,
        )
        .unwrap();
        assert_eq!(
            ns.find_next_captures(b"yy ", 0, true),
            Some((0, 3, vec![Some((0, 1)), None, Some((2, 3))]))
        );
    }
}
