// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use crate::fnmatch_glob::match_posix_class;
use crate::locale::LocaleKind;
use crate::mcel::decode_utf8_char;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SedRegexOpts {
    pub extended: bool,
    pub posix: bool,
    pub icase: bool,
    pub multiline: bool,
    pub delim: u8,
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

fn branches_are_fast_byte_dfs(branches: &[Vec<Node>]) -> bool {
    branches.iter().all(|seq| seq.iter().all(node_is_fast_byte_dfs))
}

fn node_is_fast_byte_dfs(n: &Node) -> bool {
    match n {
        Node::AnchorStart
        | Node::AnchorEnd
        | Node::WordBoundary { .. }
        | Node::WordStart
        | Node::WordEnd
        | Node::Backref(_) => true,
        Node::Match(cm) => cm.is_byte_only(),
        Node::Group { id, branches } => *id >= 1 && branches_are_fast_byte_dfs(branches),
        Node::Lookahead { .. } | Node::Lookbehind { .. } => false,
        Node::Repeat { atom, lazy, .. } => !*lazy && node_is_fast_byte_dfs(atom),
    }
}

fn collect_first_matcher(branches: &[Vec<Node>]) -> Option<CharMatcher> {
    if branches.len() != 1 {
        return None;
    }
    match branches[0].first() {
        Some(Node::Match(cm)) if cm.is_byte_only() => Some(cm.clone()),
        Some(Node::Repeat { atom, min, lazy: false, .. }) if *min >= 1 => match atom.as_ref() {
            Node::Match(cm) if cm.is_byte_only() => Some(cm.clone()),
            Node::Group { branches: inner, .. } => collect_first_matcher(inner),
            _ => None,
        },
        Some(Node::Group { branches: inner, .. }) => collect_first_matcher(inner),
        _ => None,
    }
}

fn collect_required_bytes_seq(nodes: &[Node], out: &mut Vec<u8>) {
    for n in nodes {
        if out.len() >= 4 {
            return;
        }
        match n {
            Node::Match(CharMatcher::Literal(c)) => {
                if !out.contains(c) {
                    out.push(*c);
                }
            }
            Node::Repeat { atom, min, .. } if *min >= 1 => {
                collect_required_bytes_seq(core::slice::from_ref(atom.as_ref()), out);
            }
            Node::Group { branches, .. } if branches.len() == 1 => {
                collect_required_bytes_seq(&branches[0], out);
            }
            _ => {}
        }
    }
}

#[derive(Clone, Debug)]
pub struct CompiledRegex {
    branches: Vec<Vec<Node>>,
    num_groups: usize,
    ignore_case: bool,
    multiline: bool,
    delim: u8,
    fast_byte_dfs: bool,
    literal_fast: Option<Vec<u8>>,
    anchored_start: bool,
    first_matcher: Option<CharMatcher>,
    required_bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MatchState {
    pos: usize,
    caps: Vec<Option<(usize, usize)>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct MatchState9 {
    pos: usize,
    caps: [Option<(usize, usize)>; 9],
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
    let fast_byte_dfs = branches_are_fast_byte_dfs(&branches);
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
    let anchored_start = !branches.is_empty()
        && branches
            .iter()
            .all(|b| matches!(b.first(), Some(Node::AnchorStart)));
    let first_matcher = collect_first_matcher(&branches);
    let mut required_bytes = Vec::new();
    if !cfg.ignore_case && branches.len() == 1 {
        collect_required_bytes_seq(&branches[0], &mut required_bytes);
    }
    Ok(CompiledRegex {
        branches,
        num_groups: parser.next_group,
        ignore_case: cfg.ignore_case,
        multiline: cfg.multiline,
        delim,
        fast_byte_dfs,
        literal_fast,
        anchored_start,
        first_matcher,
        required_bytes,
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

pub fn compile_sed_regex(
    pattern: &[u8],
    opts: SedRegexOpts,
) -> Result<CompiledRegex, &'static [u8]> {
    let cfg = ParseConfig {
        is_ere: opts.extended,
        is_gnu_default: false,
        is_perl: false,
        dot_newline: !opts.multiline,
        ignore_case: opts.icase,
        utf8_mode: false,
        multiline: opts.multiline,
        posix_strict_dup: opts.posix,
        sed_mode: true,
    };
    build_compiled(pattern, cfg, opts.delim)
}

// ============================================================================
// Fast zero-alloc stack-DFS matcher for byte-mode <= 9 capture groups (`sed` + BRE/ERE)
// ============================================================================

#[inline]
fn push_unique_state9(out: &mut Vec<MatchState9>, st: MatchState9) {
    if !out.contains(&st) {
        out.push(st);
    }
}

fn eval_atom_states9(
    node: &Node,
    hay: &[u8],
    st: MatchState9,
    newline_anchor: bool,
    delim: u8,
    ignore_case: bool,
    out: &mut Vec<MatchState9>,
) {
    let pos = st.pos;
    match node {
        Node::AnchorStart => {
            if pos == 0 || (newline_anchor && hay[pos - 1] == delim) {
                push_unique_state9(out, st);
            }
        }
        Node::AnchorEnd => {
            if pos == hay.len() || (newline_anchor && hay[pos] == delim) {
                push_unique_state9(out, st);
            }
        }
        Node::WordBoundary { want_boundary } => {
            let left = pos > 0 && is_word_byte(hay[pos - 1]);
            let right = pos < hay.len() && is_word_byte(hay[pos]);
            if (left != right) == *want_boundary {
                push_unique_state9(out, st);
            }
        }
        Node::WordStart => {
            let left = pos > 0 && is_word_byte(hay[pos - 1]);
            let right = pos < hay.len() && is_word_byte(hay[pos]);
            if !left && right {
                push_unique_state9(out, st);
            }
        }
        Node::WordEnd => {
            let left = pos > 0 && is_word_byte(hay[pos - 1]);
            let right = pos < hay.len() && is_word_byte(hay[pos]);
            if left && !right {
                push_unique_state9(out, st);
            }
        }
        Node::Match(cm) => {
            if pos < hay.len() && cm.matches_byte(hay[pos]) {
                let mut ns = st;
                ns.pos = pos + 1;
                push_unique_state9(out, ns);
            }
        }
        Node::Group { id, branches } => {
            let gid = *id;
            for br in branches {
                let mut cur = vec![st];
                for n in br {
                    let mut next = Vec::new();
                    for cst in cur {
                        eval_atom_states9(
                            n,
                            hay,
                            cst,
                            newline_anchor,
                            delim,
                            ignore_case,
                            &mut next,
                        );
                    }
                    if next.is_empty() {
                        cur = next;
                        break;
                    }
                    cur = next;
                }
                for mut ns in cur {
                    if gid >= 1 && gid <= ns.caps.len() {
                        ns.caps[gid - 1] = Some((pos, ns.pos));
                    }
                    push_unique_state9(out, ns);
                }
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
                        push_unique_state9(out, ns);
                    }
                }
            }
        }
        Node::Repeat { atom, min, max, .. } => {
            let mut layers: Vec<Vec<MatchState9>> = Vec::new();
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
                for &cst in &cur {
                    eval_atom_states9(
                        atom,
                        hay,
                        cst,
                        newline_anchor,
                        delim,
                        ignore_case,
                        &mut next,
                    );
                }
                if next.is_empty() {
                    break;
                }
                step += 1;
                if step >= *min {
                    layers.push(next.clone());
                }
                if next == cur {
                    if step < *min {
                        layers.push(next);
                    }
                    break;
                }
                cur = next;
            }
            for layer in layers.into_iter().rev() {
                for ns in layer {
                    push_unique_state9(out, ns);
                }
            }
        }
        Node::Lookahead { .. } | Node::Lookbehind { .. } => {}
    }
}

enum Cont<'a> {
    Done,
    CloseGroup {
        gid: usize,
        group_start: usize,
        prev_cap: Option<(usize, usize)>,
        after_nodes: &'a [Node],
        after_idx: usize,
        prev: &'a Cont<'a>,
    },
}

#[inline]
fn cont_is_done(nodes: &[Node], idx: usize, mut cont: &Cont<'_>) -> bool {
    if idx < nodes.len() {
        return false;
    }
    loop {
        match cont {
            Cont::Done => return true,
            Cont::CloseGroup {
                after_nodes,
                after_idx,
                prev,
                ..
            } => {
                if *after_idx < after_nodes.len() {
                    return false;
                }
                cont = prev;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn dfs_seq9(
    nodes: &[Node],
    mut idx: usize,
    hay: &[u8],
    mut pos: usize,
    caps: &mut [Option<(usize, usize)>; 9],
    cont: &Cont<'_>,
    newline_anchor: bool,
    delim: u8,
    ignore_case: bool,
    best: &mut Option<MatchState9>,
) {
    if best.as_ref().is_some_and(|b| b.pos == hay.len()) {
        return;
    }
    while idx >= nodes.len() {
        match cont {
            Cont::Done => {
                if best.is_none_or(|b| pos > b.pos) {
                    *best = Some(MatchState9 { pos, caps: *caps });
                }
                return;
            }
            Cont::CloseGroup {
                gid,
                group_start,
                prev_cap,
                after_nodes,
                after_idx,
                prev,
            } => {
                if *gid >= 1 && *gid <= caps.len() {
                    caps[*gid - 1] = Some((*group_start, pos));
                }
                dfs_seq9(
                    after_nodes,
                    *after_idx,
                    hay,
                    pos,
                    caps,
                    prev,
                    newline_anchor,
                    delim,
                    ignore_case,
                    best,
                );
                if *gid >= 1 && *gid <= caps.len() {
                    caps[*gid - 1] = *prev_cap;
                }
                return;
            }
        }
    }

    loop {
        if idx >= nodes.len() {
            dfs_seq9(
                nodes,
                idx,
                hay,
                pos,
                caps,
                cont,
                newline_anchor,
                delim,
                ignore_case,
                best,
            );
            return;
        }
        match &nodes[idx] {
            Node::AnchorStart => {
                if pos == 0 || (newline_anchor && hay[pos - 1] == delim) {
                    idx += 1;
                } else {
                    return;
                }
            }
            Node::AnchorEnd => {
                if pos == hay.len() || (newline_anchor && hay[pos] == delim) {
                    idx += 1;
                } else {
                    return;
                }
            }
            Node::WordBoundary { want_boundary } => {
                let left = pos > 0 && is_word_byte(hay[pos - 1]);
                let right = pos < hay.len() && is_word_byte(hay[pos]);
                if (left != right) == *want_boundary {
                    idx += 1;
                } else {
                    return;
                }
            }
            Node::WordStart => {
                let left = pos > 0 && is_word_byte(hay[pos - 1]);
                let right = pos < hay.len() && is_word_byte(hay[pos]);
                if !left && right {
                    idx += 1;
                } else {
                    return;
                }
            }
            Node::WordEnd => {
                let left = pos > 0 && is_word_byte(hay[pos - 1]);
                let right = pos < hay.len() && is_word_byte(hay[pos]);
                if left && !right {
                    idx += 1;
                } else {
                    return;
                }
            }
            Node::Match(cm) => {
                if pos < hay.len() && cm.matches_byte(hay[pos]) {
                    pos += 1;
                    idx += 1;
                } else {
                    return;
                }
            }
            Node::Backref(gid) => {
                if *gid >= 1 && *gid <= caps.len() {
                    if let Some((s, e)) = caps[*gid - 1] {
                        let sub = &hay[s..e];
                        let ok = if ignore_case {
                            hay.len() - pos >= sub.len()
                                && hay[pos..pos + sub.len()].eq_ignore_ascii_case(sub)
                        } else {
                            hay[pos..].starts_with(sub)
                        };
                        if ok {
                            pos += sub.len();
                            idx += 1;
                            continue;
                        }
                    }
                }
                return;
            }
            Node::Group { id, branches } => {
                let gid = *id;
                let prev_cap = if gid >= 1 && gid <= caps.len() {
                    caps[gid - 1]
                } else {
                    None
                };
                if branches.len() == 1 && branches[0].len() == 1 {
                    if let Node::Repeat { atom, min, max, .. } = &branches[0][0] {
                        if let Node::Match(cm) = atom.as_ref() {
                            let mut rep_br = 0usize;
                            while idx + 1 + rep_br < nodes.len()
                                && matches!(nodes[idx + 1 + rep_br], Node::Backref(bg) if bg == gid)
                            {
                                rep_br += 1;
                            }
                            if rep_br > 0 {
                                let max_by_len = (hay.len() - pos) / (1 + rep_br);
                                let limit = max.map_or(max_by_len, |m| m.min(max_by_len));
                                let mut avail = 0usize;
                                while avail < limit && cm.matches_byte(hay[pos + avail]) {
                                    avail += 1;
                                }
                                for k in (*min..=avail).rev() {
                                    let sub = &hay[pos..pos + k];
                                    let mut ok = true;
                                    for r in 0..rep_br {
                                        let off = pos + k + r * k;
                                        let slice = &hay[off..off + k];
                                        let eq = if ignore_case {
                                            slice.eq_ignore_ascii_case(sub)
                                        } else {
                                            slice == sub
                                        };
                                        if !eq {
                                            ok = false;
                                            break;
                                        }
                                    }
                                    if ok {
                                        if gid >= 1 && gid <= caps.len() {
                                            caps[gid - 1] = Some((pos, pos + k));
                                        }
                                        dfs_seq9(
                                            nodes,
                                            idx + 1 + rep_br,
                                            hay,
                                            pos + k * (1 + rep_br),
                                            caps,
                                            cont,
                                            newline_anchor,
                                            delim,
                                            ignore_case,
                                            best,
                                        );
                                        if best.as_ref().is_some_and(|b| b.pos == hay.len()) {
                                            return;
                                        }
                                    }
                                }
                                if gid >= 1 && gid <= caps.len() {
                                    caps[gid - 1] = prev_cap;
                                }
                                return;
                            }
                        }
                    }
                }
                let next_cont = Cont::CloseGroup {
                    gid,
                    group_start: pos,
                    prev_cap,
                    after_nodes: nodes,
                    after_idx: idx + 1,
                    prev: cont,
                };
                for br in branches {
                    dfs_seq9(
                        br,
                        0,
                        hay,
                        pos,
                        caps,
                        &next_cont,
                        newline_anchor,
                        delim,
                        ignore_case,
                        best,
                    );
                    if gid >= 1 && gid <= caps.len() {
                        caps[gid - 1] = prev_cap;
                    }
                    if best.as_ref().is_some_and(|b| b.pos == hay.len()) {
                        return;
                    }
                }
                return;
            }
            Node::Repeat { atom, min, max, .. } => {
                if let Node::Match(cm) = atom.as_ref() {
                    let max_steps = max.unwrap_or(hay.len() - pos);
                    let mut max_k = 0usize;
                    while max_k < max_steps
                        && pos + max_k < hay.len()
                        && cm.matches_byte(hay[pos + max_k])
                    {
                        max_k += 1;
                    }
                    if max_k < *min {
                        return;
                    }
                    if cont_is_done(nodes, idx + 1, cont) {
                        pos += max_k;
                        idx += 1;
                        continue;
                    }
                    let next_match = match nodes.get(idx + 1) {
                        Some(Node::Match(ncm)) => Some(ncm),
                        _ => None,
                    };
                    for k in (*min..=max_k).rev() {
                        if let Some(ncm) = next_match {
                            if pos + k >= hay.len() || !ncm.matches_byte(hay[pos + k]) {
                                continue;
                            }
                        }
                        dfs_seq9(
                            nodes,
                            idx + 1,
                            hay,
                            pos + k,
                            caps,
                            cont,
                            newline_anchor,
                            delim,
                            ignore_case,
                            best,
                        );
                        if best.as_ref().is_some_and(|b| b.pos == hay.len()) {
                            return;
                        }
                    }
                    return;
                }
                let init_st = MatchState9 { pos, caps: *caps };
                let mut layers: Vec<Vec<MatchState9>> = Vec::new();
                let mut cur = vec![init_st];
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
                    for &cst in &cur {
                        eval_atom_states9(
                            atom,
                            hay,
                            cst,
                            newline_anchor,
                            delim,
                            ignore_case,
                            &mut next,
                        );
                    }
                    if next.is_empty() {
                        break;
                    }
                    step += 1;
                    if step >= *min {
                        layers.push(next.clone());
                    }
                    if next == cur {
                        if step < *min {
                            layers.push(next);
                        }
                        break;
                    }
                    cur = next;
                }
                let saved = *caps;
                for layer in layers.into_iter().rev() {
                    for ns in layer {
                        *caps = ns.caps;
                        dfs_seq9(
                            nodes,
                            idx + 1,
                            hay,
                            ns.pos,
                            caps,
                            cont,
                            newline_anchor,
                            delim,
                            ignore_case,
                            best,
                        );
                        if best.as_ref().is_some_and(|b| b.pos == hay.len()) {
                            return;
                        }
                    }
                }
                *caps = saved;
                return;
            }
            Node::Lookahead { .. } | Node::Lookbehind { .. } => return,
        }
    }
}

fn match_branches_dfs9(
    branches: &[Vec<Node>],
    hay: &[u8],
    pos: usize,
    newline_anchor: bool,
    delim: u8,
    ignore_case: bool,
) -> Option<MatchState9> {
    let mut best: Option<MatchState9> = None;
    for branch in branches {
        let mut caps = [None; 9];
        dfs_seq9(
            branch,
            0,
            hay,
            pos,
            &mut caps,
            &Cont::Done,
            newline_anchor,
            delim,
            ignore_case,
            &mut best,
        );
        if best.as_ref().is_some_and(|b| b.pos == hay.len()) {
            break;
        }
    }
    best
}

// ============================================================================
// General multi-state matcher for UTF-8, PCRE lookarounds/lazy, or > 9 groups
// ============================================================================

fn push_unique_state(out: &mut Vec<MatchState>, st: MatchState) {
    if !out.contains(&st) {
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
        self.find_next_captures(hay, 0, true).is_some()
    }

    fn match_at(&self, hay: &[u8], pos: usize, newline_anchor: bool) -> Option<MatchState> {
        if self.fast_byte_dfs && self.num_groups <= 9 {
            let st = match_branches_dfs9(
                &self.branches,
                hay,
                pos,
                newline_anchor,
                self.delim,
                self.ignore_case,
            )?;
            Some(MatchState {
                pos: st.pos,
                caps: st.caps[..self.num_groups].to_vec(),
            })
        } else {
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
    }

    /// Fast `sed` search returning up to 9 capture groups without heap allocation.
    pub fn find_next_sed(
        &self,
        hay: &[u8],
        start_from: usize,
    ) -> Option<(usize, usize, [Option<(usize, usize)>; 9])> {
        if let Some(ref lit) = self.literal_fast {
            if start_from + lit.len() > hay.len() {
                return None;
            }
            let first = lit[0];
            let mut i = start_from;
            let end_limit = hay.len() - lit.len();
            while i <= end_limit {
                if let Some(rel) = hay[i..=end_limit].iter().position(|&b| b == first) {
                    let p = i + rel;
                    if &hay[p..p + lit.len()] == lit.as_slice() {
                        return Some((p, p + lit.len(), [None; 9]));
                    }
                    i = p + 1;
                } else {
                    break;
                }
            }
            return None;
        }
        if !self.required_bytes.is_empty() {
            let tail = &hay[start_from.min(hay.len())..];
            for &rb in &self.required_bytes {
                if !tail.contains(&rb) {
                    return None;
                }
            }
        }
        let mut start = start_from;
        if self.anchored_start {
            while start <= hay.len() {
                if start == 0 || (self.multiline && hay[start - 1] == self.delim) {
                    if let Some(st) = match_branches_dfs9(
                        &self.branches,
                        hay,
                        start,
                        self.multiline,
                        self.delim,
                        self.ignore_case,
                    ) {
                        return Some((start, st.pos, st.caps));
                    }
                }
                if !self.multiline || start >= hay.len() {
                    break;
                }
                if let Some(rel) = hay[start..].iter().position(|&b| b == self.delim) {
                    start = start + rel + 1;
                } else {
                    break;
                }
            }
            return None;
        }
        if let Some(ref fm) = self.first_matcher {
            while start < hay.len() {
                if !fm.matches_byte(hay[start]) {
                    start += 1;
                    continue;
                }
                if let Some(st) = match_branches_dfs9(
                    &self.branches,
                    hay,
                    start,
                    self.multiline,
                    self.delim,
                    self.ignore_case,
                ) {
                    return Some((start, st.pos, st.caps));
                }
                start += 1;
            }
            return None;
        }
        while start <= hay.len() {
            if let Some(st) = match_branches_dfs9(
                &self.branches,
                hay,
                start,
                self.multiline,
                self.delim,
                self.ignore_case,
            ) {
                return Some((start, st.pos, st.caps));
            }
            start += 1;
        }
        None
    }

    /// Find the earliest match starting at or after `start_from`, returning `(start, end, captures)`.
    pub fn find_next_captures(
        &self,
        hay: &[u8],
        start_from: usize,
        newline_anchor: bool,
    ) -> Option<(usize, usize, Vec<Option<(usize, usize)>>)> {
        if self.fast_byte_dfs && self.num_groups == 0 {
            if let Some(ref lit) = self.literal_fast {
                if start_from + lit.len() > hay.len() {
                    return None;
                }
                let first = lit[0];
                let mut i = start_from;
                let end_limit = hay.len() - lit.len();
                while i <= end_limit {
                    if let Some(rel) = hay[i..=end_limit].iter().position(|&b| b == first) {
                        let p = i + rel;
                        if &hay[p..p + lit.len()] == lit.as_slice() {
                            return Some((p, p + lit.len(), Vec::new()));
                        }
                        i = p + 1;
                    } else {
                        break;
                    }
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
