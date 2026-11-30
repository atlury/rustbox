// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use crate::fnmatch_glob::match_posix_class;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegexSyntax {
    /// GNU default `re_syntax_options = 0` (`RE_SYNTAX_EMACS`-like, used by `tac -r`).
    GnuDefault,
    /// `RE_SYNTAX_POSIX_BASIC & ~RE_CONTEXT_INVALID_DUP & ~RE_NO_EMPTY_RANGES` (used by `nl -bp`).
    PosixBasic,
}

#[derive(Clone, Debug)]
enum CharMatcher {
    Literal(u8),
    Any { dot_newline: bool },
    Class { negated: bool, bitmap: [u64; 4] },
}

impl CharMatcher {
    fn matches(&self, b: u8) -> bool {
        match *self {
            CharMatcher::Literal(c) => b == c,
            CharMatcher::Any { dot_newline } => dot_newline || b != b'\n',
            CharMatcher::Class { negated, bitmap } => {
                let bit = ((bitmap[(b >> 6) as usize] >> (b & 63)) & 1) != 0;
                if negated { !bit } else { bit }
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
    Group(Vec<Vec<Node>>),
    Repeat {
        atom: Box<Node>,
        min: usize,
        max: Option<usize>,
    },
}

use alloc::boxed::Box;

#[derive(Clone, Debug)]
pub struct CompiledRegex {
    branches: Vec<Vec<Node>>,
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn set_bitmap(bitmap: &mut [u64; 4], b: u8) {
    bitmap[(b >> 6) as usize] |= 1u64 << (b & 63);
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

fn parse_bracket(pat: &[u8], start: usize) -> Result<(CharMatcher, usize), &'static [u8]> {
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
    while i < n {
        if pat[i] == b']' && i > content_start {
            return Ok((CharMatcher::Class { negated, bitmap }, i + 1));
        }
        if pat[i] == b'[' && i + 1 < n && pat[i + 1] == b':' {
            if let Some(rel_end) = pat[i + 2..].windows(2).position(|w| w == b":]") {
                let cname = &pat[i + 2..i + 2 + rel_end];
                let mut found = false;
                for name in [
                    &b"alnum"[..],
                    b"alpha",
                    b"blank",
                    b"cntrl",
                    b"digit",
                    b"graph",
                    b"lower",
                    b"print",
                    b"punct",
                    b"space",
                    b"upper",
                    b"xdigit",
                ] {
                    if cname == name {
                        found = true;
                        break;
                    }
                }
                if !found {
                    return Err(b"Invalid character class name");
                }
                for b in 0u8..=255 {
                    if match_posix_class(cname, b) {
                        set_bitmap(&mut bitmap, b);
                    }
                }
                i += 2 + rel_end + 2;
                continue;
            }
        }
        let first = pat[i];
        if i + 2 < n && pat[i + 1] == b'-' && pat[i + 2] != b']' {
            let last = pat[i + 2];
            if first <= last {
                for b in first..=last {
                    set_bitmap(&mut bitmap, b);
                }
            }
            i += 3;
        } else {
            set_bitmap(&mut bitmap, first);
            i += 1;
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
        val = val.saturating_mul(10).saturating_add(usize::from(pat[i] - b'0'));
        i += 1;
    }
    Some((Some(val), i))
}

struct Parser<'a> {
    pat: &'a [u8],
    pos: usize,
    syntax: RegexSyntax,
}

impl<'a> Parser<'a> {
    fn parse_branches(&mut self, in_group: bool) -> Result<Vec<Vec<Node>>, &'static [u8]> {
        let mut branches = Vec::new();
        loop {
            let seq = self.parse_seq(in_group)?;
            branches.push(seq);
            if self.pos + 1 < self.pat.len()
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
        idx + 1 < self.pat.len()
            && self.pat[idx] == b'\\'
            && (self.pat[idx + 1] == b'|' || self.pat[idx + 1] == b')')
    }

    fn parse_seq(&mut self, in_group: bool) -> Result<Vec<Node>, &'static [u8]> {
        let mut nodes = Vec::new();
        let dot_newline = matches!(self.syntax, RegexSyntax::PosixBasic);
        let is_gnu_default = matches!(self.syntax, RegexSyntax::GnuDefault);

        while self.pos < self.pat.len() {
            if self.pos + 1 < self.pat.len() && self.pat[self.pos] == b'\\' {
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

            let atom = if self.pat[self.pos] == b'[' {
                let (m, next_pos) = parse_bracket(self.pat, self.pos + 1)?;
                self.pos = next_pos;
                Node::Match(m)
            } else if self.pat[self.pos] == b'.' {
                self.pos += 1;
                Node::Match(CharMatcher::Any { dot_newline })
            } else if self.pat[self.pos] == b'^' && (is_gnu_default || nodes.is_empty()) {
                self.pos += 1;
                nodes.push(Node::AnchorStart);
                continue;
            } else if self.pat[self.pos] == b'$'
                && (is_gnu_default || self.at_branch_end(self.pos + 1))
            {
                self.pos += 1;
                nodes.push(Node::AnchorEnd);
                continue;
            } else if self.pat[self.pos] == b'\\' {
                if self.pos + 1 >= self.pat.len() {
                    return Err(b"Trailing backslash");
                }
                let esc = self.pat[self.pos + 1];
                self.pos += 2;
                match esc {
                    b'(' => {
                        let inner = self.parse_branches(true)?;
                        if self.pos + 1 >= self.pat.len()
                            || self.pat[self.pos] != b'\\'
                            || self.pat[self.pos + 1] != b')'
                        {
                            return Err(b"Unmatched ( or \\(");
                        }
                        self.pos += 2;
                        Node::Group(inner)
                    }
                    b'w' => Node::Match(class_bitmap_word(false)),
                    b'W' => Node::Match(class_bitmap_word(true)),
                    b's' => Node::Match(class_bitmap_space(false)),
                    b'S' => Node::Match(class_bitmap_space(true)),
                    b'b' => {
                        nodes.push(Node::WordBoundary {
                            want_boundary: true,
                        });
                        continue;
                    }
                    b'B' => {
                        nodes.push(Node::WordBoundary {
                            want_boundary: false,
                        });
                        continue;
                    }
                    b'<' => {
                        nodes.push(Node::WordStart);
                        continue;
                    }
                    b'>' => {
                        nodes.push(Node::WordEnd);
                        continue;
                    }
                    other => Node::Match(CharMatcher::Literal(other)),
                }
            } else {
                let ch = self.pat[self.pos];
                self.pos += 1;
                Node::Match(CharMatcher::Literal(ch))
            };

            let mut node = atom;
            loop {
                if self.pos < self.pat.len() && self.pat[self.pos] == b'*' {
                    self.pos += 1;
                    node = Node::Repeat {
                        atom: Box::new(node),
                        min: 0,
                        max: None,
                    };
                } else if is_gnu_default
                    && self.pos < self.pat.len()
                    && self.pat[self.pos] == b'+'
                {
                    self.pos += 1;
                    node = Node::Repeat {
                        atom: Box::new(node),
                        min: 1,
                        max: None,
                    };
                } else if is_gnu_default
                    && self.pos < self.pat.len()
                    && self.pat[self.pos] == b'?'
                {
                    self.pos += 1;
                    node = Node::Repeat {
                        atom: Box::new(node),
                        min: 0,
                        max: Some(1),
                    };
                } else if !is_gnu_default
                    && self.pos + 1 < self.pat.len()
                    && self.pat[self.pos] == b'\\'
                    && (self.pat[self.pos + 1] == b'+' || self.pat[self.pos + 1] == b'?')
                {
                    let op = self.pat[self.pos + 1];
                    self.pos += 2;
                    node = Node::Repeat {
                        atom: Box::new(node),
                        min: if op == b'+' { 1 } else { 0 },
                        max: if op == b'+' { None } else { Some(1) },
                    };
                } else if self.pos + 1 < self.pat.len()
                    && self.pat[self.pos] == b'\\'
                    && self.pat[self.pos + 1] == b'{'
                {
                    let (min_opt, p1) = parse_uint_until(self.pat, self.pos + 2).unwrap();
                    let min_val = min_opt.ok_or(b"Invalid content of \\{\\}" as &[u8])?;
                    let mut cur = p1;
                    let max_opt = if cur < self.pat.len() && self.pat[cur] == b',' {
                        cur += 1;
                        let (m2, p2) = parse_uint_until(self.pat, cur).unwrap();
                        cur = p2;
                        m2
                    } else {
                        Some(min_val)
                    };
                    if cur + 1 >= self.pat.len() || self.pat[cur] != b'\\' || self.pat[cur + 1] != b'}'
                    {
                        return Err(b"Invalid content of \\{\\}");
                    }
                    if let Some(mx) = max_opt {
                        if mx < min_val {
                            return Err(b"Invalid content of \\{\\}");
                        }
                    }
                    self.pos = cur + 2;
                    node = Node::Repeat {
                        atom: Box::new(node),
                        min: min_val,
                        max: max_opt,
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
    let mut parser = Parser {
        pat: pattern,
        pos: 0,
        syntax,
    };
    let branches = parser.parse_branches(false)?;
    if parser.pos < pattern.len() {
        return Err(b"Unmatched ) or \\)");
    }
    Ok(CompiledRegex { branches })
}

fn match_branches(branches: &[Vec<Node>], hay: &[u8], pos: usize) -> Option<usize> {
    let mut best: Option<usize> = None;
    for branch in branches {
        for end in match_seq(branch, hay, pos) {
            best = Some(match best {
                Some(b) => b.max(end),
                None => end,
            });
        }
    }
    best
}

fn match_seq(nodes: &[Node], hay: &[u8], pos: usize) -> Vec<usize> {
    let mut positions = vec![pos];
    for node in nodes {
        let mut next = Vec::new();
        for &p in &positions {
            match_node(node, hay, p, &mut next);
        }
        next.sort_unstable();
        next.dedup();
        if next.is_empty() {
            return next;
        }
        positions = next;
    }
    positions
}

fn match_node(node: &Node, hay: &[u8], pos: usize, out: &mut Vec<usize>) {
    match node {
        Node::AnchorStart => {
            if pos == 0 || hay[pos - 1] == b'\n' {
                out.push(pos);
            }
        }
        Node::AnchorEnd => {
            if pos == hay.len() || hay[pos] == b'\n' {
                out.push(pos);
            }
        }
        Node::WordBoundary { want_boundary } => {
            let left = pos > 0 && is_word_byte(hay[pos - 1]);
            let right = pos < hay.len() && is_word_byte(hay[pos]);
            if (left != right) == *want_boundary {
                out.push(pos);
            }
        }
        Node::WordStart => {
            let left = pos > 0 && is_word_byte(hay[pos - 1]);
            let right = pos < hay.len() && is_word_byte(hay[pos]);
            if !left && right {
                out.push(pos);
            }
        }
        Node::WordEnd => {
            let left = pos > 0 && is_word_byte(hay[pos - 1]);
            let right = pos < hay.len() && is_word_byte(hay[pos]);
            if left && !right {
                out.push(pos);
            }
        }
        Node::Match(cm) => {
            if pos < hay.len() && cm.matches(hay[pos]) {
                out.push(pos + 1);
            }
        }
        Node::Group(branches) => {
            for br in branches {
                for end in match_seq(br, hay, pos) {
                    out.push(end);
                }
            }
        }
        Node::Repeat { atom, min, max } => {
            let mut cur = vec![pos];
            let mut step = 0usize;
            if *min == 0 {
                out.extend_from_slice(&cur);
            }
            loop {
                if let Some(mx) = max {
                    if step >= *mx {
                        break;
                    }
                }
                let mut next = Vec::new();
                for &p in &cur {
                    match_node(atom, hay, p, &mut next);
                }
                next.sort_unstable();
                next.dedup();
                if next.is_empty() || next == cur {
                    break;
                }
                step += 1;
                if step >= *min {
                    out.extend_from_slice(&next);
                }
                cur = next;
            }
        }
    }
}

impl CompiledRegex {
    pub fn has_match(&self, hay: &[u8]) -> bool {
        let mut start = 0usize;
        while start <= hay.len() {
            if match_branches(&self.branches, hay, start).is_some() {
                return true;
            }
            start += 1;
        }
        false
    }

    /// Exact equivalent of GNU `re_search(pat, buf, limit, limit - 1, 1 - limit, &regs)` for `tac -r`.
    pub fn search_backward(&self, hay: &[u8], limit: usize) -> Option<(usize, usize)> {
        if limit == 0 || limit > hay.len() {
            return None;
        }
        let sub = &hay[..limit];
        let mut start = limit - 1;
        loop {
            if let Some(end) = match_branches(&self.branches, sub, start) {
                return Some((start, end));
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
    fn matches_tac_and_nl_regexes() {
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
    }
}
