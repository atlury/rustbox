// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::{boxed::Box, vec, vec::Vec};
use rustbox_primitive_core::{
    fnmatch_glob::match_posix_class, locale::LocaleKind, mcel::decode_utf8_char,
};

const RE_DUP_MAX: usize = 32767;
const MAX_STATES_PER_STEP: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegexSyntax {
    GnuDefault,
    PosixBasic,
    PosixExtended,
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
}

#[derive(Clone, Debug)]
enum Node {
    AnchorStart,
    AnchorEnd,
    WordBoundary { want_boundary: bool },
    WordStart,
    WordEnd,
    Match(CharMatcher),
    Group { id: usize, branches: Vec<Vec<Node>> },
    Lookahead { positive: bool, branches: Vec<Vec<Node>> },
    Lookbehind { positive: bool, branches: Vec<Vec<Node>> },
    Backref(usize),
    Repeat {
        atom: Box<Node>,
        min: usize,
        max: Option<usize>,
        lazy: bool,
    },
}

#[derive(Clone, Debug)]
pub struct CompiledRegex {
    branches: Vec<Vec<Node>>,
    num_groups: usize,
    ignore_case: bool,
    literal_fast: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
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

fn class_bitmap(pred: fn(u8) -> bool, negated: bool) -> CharMatcher {
    let mut bitmap = [0u64; 4];
    for b in 0u8..=255 {
        if pred(b) {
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
    let negated = pat[i] == b'^';
    if negated {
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
                if !matches!(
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
                ) {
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
            }
            i = after_last;
        } else {
            set_bitmap(&mut bitmap, first);
            i = after_first;
        }
    }
    Err(b"Unmatched [ or [^")
}

fn parse_uint_until(pat: &[u8], mut i: usize) -> (Option<usize>, usize) {
    if i >= pat.len() || !pat[i].is_ascii_digit() {
        return (None, i);
    }
    let mut val = 0usize;
    while i < pat.len() && pat[i].is_ascii_digit() {
        val = val
            .saturating_mul(10)
            .saturating_add(usize::from(pat[i] - b'0'));
        i += 1;
    }
    (Some(val), i)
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
        loop {
            branches.push(self.parse_seq(in_group)?);
            if self.cfg.is_ere && self.pat.get(self.pos) == Some(&b'|') {
                self.pos += 1;
            } else if !self.cfg.is_ere && self.pat.get(self.pos..self.pos + 2) == Some(b"\\|") {
                self.pos += 2;
            } else {
                break;
            }
        }
        Ok(branches)
    }

    fn at_branch_end(&self, idx: usize) -> bool {
        if idx >= self.pat.len() {
            return true;
        }
        if self.cfg.is_ere {
            matches!(self.pat[idx], b'|' | b')')
        } else {
            matches!(self.pat.get(idx..idx + 2), Some(b"\\|" | b"\\)"))
        }
    }

    fn lit_char(&self, b: u8) -> Node {
        if self.cfg.ignore_case {
            Node::Match(CharMatcher::LiteralIcase(b.to_ascii_lowercase()))
        } else {
            Node::Match(CharMatcher::Literal(b))
        }
    }

    fn parse_seq(&mut self, in_group: bool) -> Result<Vec<Node>, &'static [u8]> {
        let mut nodes = Vec::new();
        let ParseConfig {
            is_ere,
            is_gnu_default,
            is_perl,
            dot_newline,
            ..
        } = self.cfg;

        while self.pos < self.pat.len() {
            if is_ere {
                let b = self.pat[self.pos];
                if b == b'|' || (b == b')' && in_group) {
                    break;
                }
            } else if let Some(&esc) = (self.pat[self.pos] == b'\\')
                .then(|| self.pat.get(self.pos + 1))
                .flatten()
            {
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
                Node::Match(if self.cfg.utf8_mode {
                    CharMatcher::AnyUtf8 { dot_newline }
                } else {
                    CharMatcher::Any { dot_newline }
                })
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
                let rest = &self.pat[self.pos..];
                if is_perl && rest.starts_with(b"?:") {
                    self.pos += 2;
                    let inner = self.parse_branches(true)?;
                    if self.pat.get(self.pos) != Some(&b')') {
                        return Err(b"Unmatched ( or \\(");
                    }
                    self.pos += 1;
                    Node::Group { id: 0, branches: inner }
                } else if is_perl && (rest.starts_with(b"?=") || rest.starts_with(b"?!")) {
                    let positive = rest[1] == b'=';
                    self.pos += 2;
                    let inner = self.parse_branches(true)?;
                    if self.pat.get(self.pos) != Some(&b')') {
                        return Err(b"Unmatched ( or \\(");
                    }
                    self.pos += 1;
                    nodes.push(Node::Lookahead { positive, branches: inner });
                    continue;
                } else if is_perl && (rest.starts_with(b"?<=") || rest.starts_with(b"?<!")) {
                    let positive = rest[2] == b'=';
                    self.pos += 3;
                    let inner = self.parse_branches(true)?;
                    if self.pat.get(self.pos) != Some(&b')') {
                        return Err(b"Unmatched ( or \\(");
                    }
                    self.pos += 1;
                    nodes.push(Node::Lookbehind { positive, branches: inner });
                    continue;
                } else {
                    self.next_group += 1;
                    let gid = self.next_group;
                    let inner = self.parse_branches(true)?;
                    if self.pat.get(self.pos) != Some(&b')') {
                        return Err(b"Unmatched ( or \\(");
                    }
                    self.pos += 1;
                    self.closed_groups = self.closed_groups.max(gid);
                    Node::Group { id: gid, branches: inner }
                }
            } else if self.pat[self.pos] == b'\\' {
                let Some(&esc) = self.pat.get(self.pos + 1) else {
                    return Err(b"Trailing backslash");
                };
                self.pos += 2;
                match esc {
                    b'(' if !is_ere => {
                        self.next_group += 1;
                        let gid = self.next_group;
                        let inner = self.parse_branches(true)?;
                        if self.pat.get(self.pos..self.pos + 2) != Some(b"\\)") {
                            return Err(b"Unmatched ( or \\(");
                        }
                        self.pos += 2;
                        self.closed_groups = self.closed_groups.max(gid);
                        Node::Group { id: gid, branches: inner }
                    }
                    b'1'..=b'9' if !is_ere => {
                        let gid = usize::from(esc - b'0');
                        if gid > self.closed_groups {
                            return Err(b"Invalid back reference");
                        }
                        Node::Backref(gid)
                    }
                    b'd' | b'D' if is_ere => {
                        Node::Match(class_bitmap(|b| b.is_ascii_digit(), esc == b'D'))
                    }
                    b'w' | b'W' => Node::Match(class_bitmap(is_word_byte, esc == b'W')),
                    b's' | b'S' => Node::Match(class_bitmap(
                        |b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c),
                        esc == b'S',
                    )),
                    b'n' => Node::Match(CharMatcher::Literal(b'\n')),
                    b'r' if is_ere => Node::Match(CharMatcher::Literal(b'\r')),
                    b't' => Node::Match(CharMatcher::Literal(b'\t')),
                    b'b' | b'B' => {
                        is_anchor = true;
                        Node::WordBoundary {
                            want_boundary: esc == b'b',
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
                    other => self.lit_char(other),
                }
            } else if self.cfg.utf8_mode {
                if let Some((ch, clen)) = decode_utf8_char(&self.pat[self.pos..]) {
                    self.pos += clen;
                    if clen == 1 {
                        self.lit_char(ch as u8)
                    } else {
                        Node::Match(CharMatcher::Utf8Literal(ch))
                    }
                } else {
                    let ch = self.pat[self.pos];
                    self.pos += 1;
                    self.lit_char(ch)
                }
            } else {
                let ch = self.pat[self.pos];
                self.pos += 1;
                self.lit_char(ch)
            };

            if is_anchor {
                nodes.push(atom);
                continue;
            }

            let mut node = atom;
            let mut had_rep = false;
            loop {
                let take_lazy = |s: &mut Self| -> bool {
                    if is_perl && s.pat.get(s.pos) == Some(&b'?') {
                        s.pos += 1;
                        true
                    } else {
                        false
                    }
                };
                let cur = self.pat.get(self.pos).copied();
                if cur == Some(b'*') {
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
                } else if (is_gnu_default || is_ere) && matches!(cur, Some(b'+' | b'?')) {
                    let op = cur.unwrap();
                    self.pos += 1;
                    let lazy = take_lazy(self);
                    had_rep = true;
                    node = Node::Repeat {
                        atom: Box::new(node),
                        min: usize::from(op == b'+'),
                        max: (op == b'?').then_some(1),
                        lazy,
                    };
                } else if !is_gnu_default
                    && !is_ere
                    && matches!(self.pat.get(self.pos..self.pos + 2), Some(b"\\+" | b"\\?"))
                {
                    let op = self.pat[self.pos + 1];
                    self.pos += 2;
                    had_rep = true;
                    node = Node::Repeat {
                        atom: Box::new(node),
                        min: usize::from(op == b'+'),
                        max: (op == b'?').then_some(1),
                        lazy: false,
                    };
                } else if is_ere && cur == Some(b'{') {
                    if let (Some(min_val), p1) = parse_uint_until(self.pat, self.pos + 1) {
                        let mut cur_i = p1;
                        let max_opt = if self.pat.get(cur_i) == Some(&b',') {
                            let (m2, p2) = parse_uint_until(self.pat, cur_i + 1);
                            cur_i = p2;
                            m2
                        } else {
                            Some(min_val)
                        };
                        if self.pat.get(cur_i) == Some(&b'}') {
                            if min_val > RE_DUP_MAX
                                || max_opt.is_some_and(|mx| mx > RE_DUP_MAX || mx < min_val)
                            {
                                return Err(b"Invalid content of \\{\\}");
                            }
                            self.pos = cur_i + 1;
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
                    break;
                } else if !is_ere
                    && !is_gnu_default
                    && self.pat.get(self.pos..self.pos + 2) == Some(b"\\{")
                {
                    let end_brace = self.pat[self.pos + 2..]
                        .windows(2)
                        .position(|w| w == b"\\}")
                        .map(|off| self.pos + 2 + off)
                        .ok_or(b"Unmatched \\{" as &[u8])?;
                    let (min_opt, p1) = parse_uint_until(self.pat, self.pos + 2);
                    let (min_val, max_opt) = if p1 < end_brace && self.pat[p1] == b',' {
                        let (m2, p2) = parse_uint_until(self.pat, p1 + 1);
                        if p2 != end_brace {
                            return Err(b"Invalid content of \\{\\}");
                        }
                        (min_opt.unwrap_or(0), m2)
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
                } else {
                    break;
                }
            }
            nodes.push(node);
        }
        Ok(nodes)
    }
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
        is_ere: matches!(syntax, RegexSyntax::PosixExtended | RegexSyntax::Perl),
        is_gnu_default: matches!(syntax, RegexSyntax::GnuDefault),
        is_perl: matches!(syntax, RegexSyntax::Perl),
        dot_newline: matches!(syntax, RegexSyntax::PosixBasic | RegexSyntax::PosixExtended),
        ignore_case,
        utf8_mode: locale == LocaleKind::Utf8,
    };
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
    let literal_fast = if !cfg.ignore_case && branches.len() == 1 && !branches[0].is_empty() {
        let mut lits = Vec::with_capacity(branches[0].len());
        let mut ok = true;
        for n in &branches[0] {
            if let Node::Match(CharMatcher::Literal(c)) = n {
                lits.push(*c);
            } else {
                ok = false;
                break;
            }
        }
        ok.then_some(lits)
    } else {
        None
    };
    Ok(CompiledRegex {
        branches,
        num_groups: parser.next_group,
        ignore_case: cfg.ignore_case,
        literal_fast,
    })
}

struct StateList {
    items: Vec<MatchState>,
    seen: crate::FxSet<MatchState>,
}

impl StateList {
    fn new() -> Self {
        Self {
            items: Vec::new(),
            seen: crate::FxSet::new(),
        }
    }
}

fn push_unique_state(out: &mut StateList, st: MatchState) {
    if out.items.len() < MAX_STATES_PER_STEP && out.seen.insert(st.clone()) {
        out.items.push(st);
    }
}

fn match_seq_states(
    nodes: &[Node],
    hay: &[u8],
    init: MatchState,
    newline_anchor: bool,
    ignore_case: bool,
) -> Vec<MatchState> {
    let mut states = vec![init];
    for node in nodes {
        let mut next = StateList::new();
        for st in states {
            match_node_states(node, hay, st, newline_anchor, ignore_case, &mut next);
        }
        if next.items.is_empty() {
            return next.items;
        }
        states = next.items;
    }
    states
}

fn match_node_states(
    node: &Node,
    hay: &[u8],
    st: MatchState,
    newline_anchor: bool,
    ignore_case: bool,
    out: &mut StateList,
) {
    let pos = st.pos;
    match node {
        Node::AnchorStart => {
            if pos == 0 || (newline_anchor && hay[pos - 1] == b'\n') {
                push_unique_state(out, st);
            }
        }
        Node::AnchorEnd => {
            if pos == hay.len() || (newline_anchor && hay[pos] == b'\n') {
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
            if (pos == 0 || !is_word_byte(hay[pos - 1])) && pos < hay.len() && is_word_byte(hay[pos])
            {
                push_unique_state(out, st);
            }
        }
        Node::WordEnd => {
            if pos > 0 && is_word_byte(hay[pos - 1]) && (pos == hay.len() || !is_word_byte(hay[pos]))
            {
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
                for mut ns in match_seq_states(br, hay, st.clone(), newline_anchor, ignore_case) {
                    if gid >= 1 && gid <= ns.caps.len() {
                        ns.caps[gid - 1] = Some((pos, ns.pos));
                    }
                    push_unique_state(out, ns);
                }
            }
        }
        Node::Lookahead { positive, branches } => {
            let matched =
                match_branches_general(branches, hay, pos, newline_anchor, st.caps.len(), ignore_case)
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
                    if match_seq_states(br, hay, init.clone(), newline_anchor, ignore_case)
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
                    ignore_case: bool,
                    out: &mut StateList,
                ) {
                    if lazy && step >= min {
                        push_unique_state(out, cst.clone());
                    }
                    if max.is_none_or(|mx| step < mx) {
                        let mut next = StateList::new();
                        match_node_states(
                            atom,
                            hay,
                            cst.clone(),
                            newline_anchor,
                            ignore_case,
                            &mut next,
                        );
                        for ns in next.items {
                            if ns.pos == cst.pos && step >= min && (ns == cst || (max.is_none() && step > 1)) {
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
                while max.is_none_or(|mx| step < mx) {
                    let mut next = StateList::new();
                    for cst in &cur {
                        match_node_states(
                            atom,
                            hay,
                            cst.clone(),
                            newline_anchor,
                            ignore_case,
                            &mut next,
                        );
                    }
                    if next.items.is_empty() || next.items == cur {
                        break;
                    }
                    step += 1;
                    if step >= *min {
                        layers.push(next.items.clone());
                    }
                    cur = next.items;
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
    num_groups: usize,
    ignore_case: bool,
) -> Option<MatchState> {
    let init = MatchState {
        pos,
        caps: vec![None; num_groups],
    };
    let mut best: Option<MatchState> = None;
    for branch in branches {
        for st in match_seq_states(branch, hay, init.clone(), newline_anchor, ignore_case) {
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
        self.find_next_captures(hay, 0, true).is_some()
    }

    fn match_at(&self, hay: &[u8], pos: usize, newline_anchor: bool) -> Option<MatchState> {
        match_branches_general(
            &self.branches,
            hay,
            pos,
            newline_anchor,
            self.num_groups,
            self.ignore_case,
        )
    }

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
        let mut start = start_from;
        while start <= hay.len() {
            if let Some(st) = self.match_at(hay, start, newline_anchor) {
                return Some((start, st.pos, st.caps));
            }
            start += 1;
        }
        None
    }

    pub fn match_anchored_expr(&self, hay: &[u8]) -> Option<(usize, Option<(usize, usize)>)> {
        let st = self.match_at(hay, 0, false)?;
        let g1 = st.caps.first().copied().flatten();
        Some((st.pos, g1))
    }

    pub fn match_prefix(&self, hay: &[u8], newline_anchor: bool) -> Option<usize> {
        self.match_at(hay, 0, newline_anchor).map(|st| st.pos)
    }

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

        let nl = compile_regex(b"a.b", RegexSyntax::GnuDefault).unwrap();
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
