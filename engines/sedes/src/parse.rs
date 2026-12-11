//! BRE/ERE parser shaped after gnulib regcomp.c (peek_token, parse_reg_exp,
//! parse_branch, parse_expression, parse_dup_op, parse_bracket_exp) with the
//! syntax bits GNU sed 4.10 sets, single-byte C locale.  The tree it builds
//! is the tree gnulib builds (intervals expanded into copies), because the
//! order of alternatives in that tree decides the groups.

use alloc::{boxed::Box, string::String, vec, vec::Vec};

pub type Set = [u64; 4];

pub fn set_has(s: &Set, b: u8) -> bool {
    s[(b >> 6) as usize] >> (b & 63) & 1 != 0
}
pub fn set_add(s: &mut Set, b: u8) {
    s[(b >> 6) as usize] |= 1 << (b & 63);
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Assert {
    Bol,
    Eol,
    BufFirst,
    BufLast,
    NoWordBefore,
    NoWordAfter,
    WordFirst,
    WordLast,
    InsideWord,
    InsideNotWord,
}

#[derive(Clone, Debug)]
pub enum Ast {
    Empty,
    Set(Set),
    /// Two or more bytes one after the other: what `Cat(Cat(Set, Set), Set)`
    /// of one-byte sets says, in one node.  A script of thousands of regexes
    /// is mostly such text, and a node for every byte and another for every
    /// join made its parse, its memory and every walk of the trees.
    Lit(Vec<u8>),
    Cat(Box<Ast>, Box<Ast>),
    Alt(Box<Ast>, Box<Ast>),
    Star(Box<Ast>),
    /// group number (0-based), body, gnulib's opt_subexp mark
    Group(usize, Box<Ast>, bool),
    Assert(Assert),
    Backref(usize),
}

pub struct Parsed {
    pub ast: Ast,
    pub nsub: usize,
    pub has_backref: bool,
    /// a repetition whose body can match the empty string
    pub nullable_loop: bool,
    pub nodes: usize,
    /// what kinds of node the tree has (`SH_*`)
    pub shape: u8,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Tok {
    Char(u8),
    Alt,
    BackRef(usize),
    Anchor(Assert),
    WordDelim,
    NotWordDelim,
    Word,
    NotWord,
    Space,
    NotSpace,
    OpenSub,
    CloseSub,
    Star,
    Plus,
    Quest,
    OpenDup,
    CloseDup,
    OpenBracket,
    Period,
    End,
    BackSlash,
}

// The compiler walks expanded syntax trees recursively. Bound the worst-case
// chain as well as nesting before a group has produced its first node.
pub const MAX_NODES: usize = 2048;
const MAX_GROUP_DEPTH: usize = 64;
const RE_DUP_MAX: i64 = 0x7fff;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dialect {
    Basic,
    Extended,
    Awk,
}

struct P<'a> {
    raw: &'a [u8],
    pos: usize, // position after the current token
    tok: Tok,
    dialect: Dialect,
    icase: bool,
    newline: bool,
    nsub: usize,
    completed: u32,
    has_backref: bool,
    nodes: usize,
    opt_nullable: bool,
    /// bytes one after the other are kept as one `Lit` (off: the check of debug builds)
    merge: bool,
}

fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

pub fn class_set(name: &[u8]) -> Option<Set> {
    let f: fn(u8) -> bool = match name {
        b"alpha" => |c| c.is_ascii_alphabetic(),
        b"upper" => |c| c.is_ascii_uppercase(),
        b"lower" => |c| c.is_ascii_lowercase(),
        b"digit" => |c| c.is_ascii_digit(),
        b"alnum" => |c| c.is_ascii_alphanumeric(),
        b"punct" => |c| c.is_ascii_punctuation(),
        b"space" => |c| c == b' ' || (9..=13).contains(&c),
        b"blank" => |c| c == b' ' || c == b'\t',
        b"cntrl" => |c| c < 32 || c == 127,
        b"print" => |c| (32..127).contains(&c),
        b"graph" => |c| (33..127).contains(&c),
        b"xdigit" => |c| c.is_ascii_hexdigit(),
        _ => return None,
    };
    let mut s = [0u64; 4];
    for b in 0..=255u8 {
        if f(b) {
            set_add(&mut s, b);
        }
    }
    Some(s)
}

impl<'a> P<'a> {
    /// the pattern byte as gnulib's re_string gives it: upper-cased under I
    fn at(&self, i: usize) -> u8 {
        let c = self.raw[i];
        if self.icase {
            c.to_ascii_uppercase()
        } else {
            c
        }
    }
    fn peek(&self, pos: usize, caret_here: bool) -> (Tok, usize) {
        if pos >= self.raw.len() {
            return (Tok::End, 0);
        }
        let c = self.at(pos);
        if c == b'\\' {
            if pos + 1 >= self.raw.len() {
                return (Tok::BackSlash, 1);
            }
            let c2 = self.raw[pos + 1]; // peek_byte_case: not translated
            let bre = self.dialect == Dialect::Basic;
            let t = match c2 {
                b'|' if bre => Tok::Alt,
                b'1'..=b'9' => Tok::BackRef((c2 - b'1') as usize),
                b'<' => Tok::Anchor(Assert::WordFirst),
                b'>' => Tok::Anchor(Assert::WordLast),
                b'b' => Tok::WordDelim,
                b'B' => Tok::NotWordDelim,
                b'w' => Tok::Word,
                b'W' => Tok::NotWord,
                b's' => Tok::Space,
                b'S' => Tok::NotSpace,
                b'`' => Tok::Anchor(Assert::BufFirst),
                b'\'' => Tok::Anchor(Assert::BufLast),
                b'(' if bre => Tok::OpenSub,
                b')' if bre => Tok::CloseSub,
                b'+' if bre => Tok::Plus,
                b'?' if bre => Tok::Quest,
                b'{' if bre => Tok::OpenDup,
                b'}' if bre => Tok::CloseDup,
                _ => Tok::Char(c2),
            };
            return (t, 2);
        }
        let ere = self.dialect != Dialect::Basic;
        let t = match c {
            b'|' if ere => Tok::Alt,
            b'*' => Tok::Star,
            b'+' if ere => Tok::Plus,
            b'?' if ere => Tok::Quest,
            b'{' if ere => {
                // GNU awk treats an incomplete interval as ordinary text.
                // Other ERE users retain their existing syntax diagnostics.
                let mut rest = self.raw[pos + 1..].iter().copied().peekable();
                if self.dialect == Dialect::Awk {
                    while rest.next_if(u8::is_ascii_digit).is_some() {}
                    if rest.next_if_eq(&b',').is_some() {
                        while rest.next_if(u8::is_ascii_digit).is_some() {}
                    }
                }
                if self.dialect != Dialect::Awk || rest.peek() == Some(&b'}') {
                    Tok::OpenDup
                } else {
                    Tok::Char(c)
                }
            }
            b'}' if ere => Tok::CloseDup,
            b'(' if ere => Tok::OpenSub,
            b')' if ere => Tok::CloseSub,
            b'[' => Tok::OpenBracket,
            b'.' => Tok::Period,
            b'^' => {
                if !ere && !caret_here && pos != 0 {
                    Tok::Char(c)
                } else {
                    Tok::Anchor(Assert::Bol)
                }
            }
            b'$' => {
                if !ere && pos + 1 != self.raw.len() {
                    // Only two two-byte BRE tokens can terminate the branch.
                    if !matches!(self.raw.get(pos + 1..pos + 3), Some(b"\\|" | b"\\)")) {
                        return (Tok::Char(c), 1);
                    }
                }
                Tok::Anchor(Assert::Eol)
            }
            _ => Tok::Char(c),
        };
        (t, 1)
    }
    fn fetch(&mut self, caret_here: bool) {
        let (t, n) = self.peek(self.pos, caret_here);
        self.tok = t;
        self.pos += n;
    }
    fn node(&mut self) -> Result<(), String> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err("refused: regular expression too big for sedes".into());
        }
        Ok(())
    }
    fn fold(&self, s: Set) -> Set {
        if !self.icase {
            return s;
        }
        let mut r = [0u64; 4];
        for b in 0..=255u8 {
            if set_has(&s, b.to_ascii_uppercase()) {
                set_add(&mut r, b);
            }
        }
        r
    }
    fn char_set(&self, c: u8) -> Ast {
        let mut s = [0u64; 4];
        set_add(&mut s, c);
        Ast::Set(self.fold(s))
    }
    fn not_set(&self, mut s: Set) -> Set {
        if self.newline {
            set_add(&mut s, b'\n');
        }
        [!s[0], !s[1], !s[2], !s[3]]
    }

    fn parse_reg_exp(&mut self, nest: usize) -> Result<Option<Ast>, String> {
        let initial = self.completed;
        let mut tree = self.parse_branch(nest)?;
        while self.tok == Tok::Alt {
            self.fetch(true);
            let branch = if self.tok != Tok::Alt
                && self.tok != Tok::End
                && (nest == 0 || self.tok != Tok::CloseSub)
            {
                let acc = self.completed;
                self.completed = initial;
                let b = self.parse_branch(nest)?;
                self.completed |= acc;
                b
            } else {
                None
            };
            self.node()?;
            tree = Some(Ast::Alt(
                Box::new(tree.unwrap_or(Ast::Empty)),
                Box::new(branch.unwrap_or(Ast::Empty)),
            ));
        }
        Ok(tree)
    }
    fn parse_branch(&mut self, nest: usize) -> Result<Option<Ast>, String> {
        let mut tree = self.parse_expression(nest)?;
        while self.tok != Tok::Alt
            && self.tok != Tok::End
            && (nest == 0 || self.tok != Tok::CloseSub)
        {
            let expr = self.parse_expression(nest)?;
            tree = match (tree, expr) {
                (Some(t), Some(e)) => {
                    self.node()?;
                    Some(if self.merge {
                        join(t, e)
                    } else {
                        Ast::Cat(Box::new(t), Box::new(e))
                    })
                }
                (None, e) => e,
                (t, None) => t,
            };
        }
        Ok(tree)
    }
    fn parse_expression(&mut self, nest: usize) -> Result<Option<Ast>, String> {
        let mut tree: Option<Ast>;
        match self.tok {
            Tok::Char(c) => {
                self.node()?;
                tree = Some(self.char_set(c));
            }
            Tok::OpenSub => {
                tree = Some(self.parse_sub_exp(nest + 1)?);
            }
            Tok::OpenBracket => {
                self.node()?;
                tree = Some(self.parse_bracket()?);
            }
            Tok::BackRef(i) => {
                if self.completed & (1 << i) == 0 {
                    return Err("Invalid back reference".into());
                }
                self.has_backref = true;
                self.node()?;
                tree = Some(Ast::Backref(i));
            }
            Tok::OpenDup | Tok::Star | Tok::Plus | Tok::Quest => {
                if self.dialect != Dialect::Basic
                    && !(self.dialect == Dialect::Awk && self.tok == Tok::OpenDup)
                {
                    // RE_CONTEXT_INVALID_OPS
                    return Err("Invalid preceding regular expression".into());
                }
                let c = self.raw[self.pos - 1];
                let c = if self.pos >= 2
                    && self.raw[self.pos - 2] == b'\\'
                    && matches!(self.tok, Tok::OpenDup | Tok::Plus | Tok::Quest)
                {
                    c
                } else if self.icase {
                    c.to_ascii_uppercase()
                } else {
                    c
                };
                self.node()?;
                tree = Some(self.char_set(c));
            }
            Tok::CloseSub => {
                return Err("Unmatched ) or \\)".into());
            }
            Tok::CloseDup => {
                let c = self.raw[self.pos - 1];
                self.node()?;
                tree = Some(self.char_set(c));
            }
            Tok::Anchor(a) => {
                self.node()?;
                self.fetch(false);
                return Ok(Some(Ast::Assert(a)));
            }
            Tok::WordDelim | Tok::NotWordDelim => {
                self.node()?;
                let (a, b) = if self.tok == Tok::WordDelim {
                    (Assert::WordFirst, Assert::WordLast)
                } else {
                    (Assert::InsideWord, Assert::InsideNotWord)
                };
                self.fetch(false);
                return Ok(Some(Ast::Alt(
                    Box::new(Ast::Assert(a)),
                    Box::new(Ast::Assert(b)),
                )));
            }
            Tok::Period => {
                self.node()?;
                let mut s = [!0u64; 4];
                if self.newline {
                    s[0] &= !(1 << b'\n');
                }
                tree = Some(Ast::Set(s));
            }
            Tok::Word | Tok::NotWord | Tok::Space | Tok::NotSpace => {
                self.node()?;
                let mut s = [0u64; 4];
                if matches!(self.tok, Tok::Word | Tok::NotWord) {
                    for b in 0..=255u8 {
                        if is_word(b) {
                            set_add(&mut s, b);
                        }
                    }
                } else {
                    s = class_set(b"space").unwrap();
                }
                if matches!(self.tok, Tok::NotWord | Tok::NotSpace) {
                    // (build_charclass_op: no newline rule here, unlike [^...])
                    s = [!s[0], !s[1], !s[2], !s[3]];
                }
                tree = Some(Ast::Set(self.fold(s)));
            }
            Tok::Alt | Tok::End => return Ok(None),
            Tok::BackSlash => return Err("Trailing backslash".into()),
        }
        self.fetch(false);
        while matches!(self.tok, Tok::Star | Tok::Plus | Tok::Quest | Tok::OpenDup) {
            tree = self.parse_dup_op(tree)?;
        }
        Ok(tree)
    }
    fn parse_sub_exp(&mut self, nest: usize) -> Result<Ast, String> {
        if nest > MAX_GROUP_DEPTH {
            return Err("refused: regular expression nesting exceeds 64 levels".into());
        }
        let cur = self.nsub;
        self.nsub += 1;
        self.fetch(true);
        let tree = if self.tok == Tok::CloseSub {
            None
        } else {
            let t = self.parse_reg_exp(nest)?;
            if self.tok != Tok::CloseSub {
                return Err("Unmatched ( or \\(".into());
            }
            t
        };
        if cur <= 8 {
            self.completed |= 1 << cur;
        }
        self.node()?;
        Ok(Ast::Group(cur, Box::new(tree.unwrap_or(Ast::Empty)), false))
    }
    fn fetch_number(&mut self) -> i64 {
        let mut num: i64 = -1;
        loop {
            self.fetch(false);
            if self.tok == Tok::End {
                return -2;
            }
            let c = match self.tok {
                Tok::Char(c) => Some(c),
                _ => None,
            };
            if self.tok == Tok::CloseDup || c == Some(b',') {
                break;
            }
            num = match c {
                Some(d) if d.is_ascii_digit() && num != -2 => {
                    if num == -1 {
                        (d - b'0') as i64
                    } else {
                        core::cmp::min(RE_DUP_MAX + 1, num * 10 + (d - b'0') as i64)
                    }
                }
                _ => -2,
            };
        }
        num
    }
    fn dup(&mut self, t: &Ast) -> Result<Ast, String> {
        self.nodes += count(t);
        if self.nodes > MAX_NODES {
            return Err("refused: regular expression too big for sedes".into());
        }
        Ok(t.clone())
    }
    fn parse_dup_op(&mut self, elem: Option<Ast>) -> Result<Option<Ast>, String> {
        let (start, end);
        if self.tok == Tok::OpenDup {
            let mut e = 0;
            let mut s = self.fetch_number();
            if s == -1 {
                if self.tok == Tok::Char(b',') {
                    s = 0;
                } else {
                    return Err("Invalid content of \\{\\}".into());
                }
            }
            if s != -2 {
                e = if self.tok == Tok::CloseDup {
                    s
                } else if self.tok == Tok::Char(b',') {
                    self.fetch_number()
                } else {
                    -2
                };
            }
            if s == -2 || e == -2 {
                return Err(if self.tok == Tok::End {
                    "Unmatched { or \\{".into()
                } else {
                    "Invalid content of \\{\\}".into()
                });
            }
            if (e != -1 && s > e) || self.tok != Tok::CloseDup {
                return Err("Invalid content of \\{\\}".into());
            }
            if RE_DUP_MAX < (if e == -1 { s } else { e }) {
                return Err("Regular expression too big".into());
            }
            start = s;
            end = e;
        } else {
            start = if self.tok == Tok::Plus { 1 } else { 0 };
            end = if self.tok == Tok::Quest { 1 } else { -1 };
        }
        self.fetch(false);
        let Some(mut elem) = elem else {
            return Ok(None);
        };
        if !(start == 1 && end == 1) && end != -1 && nullable(&elem) {
            self.opt_nullable = true;
        }
        if start == 0 && end == 0 {
            return Ok(None);
        }
        let mut old_tree = None;
        if start > 0 {
            let mut tree = elem.clone();
            for _ in 2..=start {
                let d = self.dup(&elem)?;
                self.node()?;
                tree = Ast::Cat(Box::new(tree), Box::new(d));
            }
            if start == end {
                return Ok(Some(tree));
            }
            elem = self.dup(&elem)?;
            old_tree = Some(tree);
        }
        if let Ast::Group(_, _, opt) = &mut elem {
            *opt = true;
        }
        self.node()?;
        let mut tree = if end == -1 {
            Ast::Star(Box::new(elem.clone()))
        } else {
            Ast::Alt(Box::new(elem.clone()), Box::new(Ast::Empty))
        };
        if end != -1 {
            for _ in (start + 2)..=end {
                let d = self.dup(&elem)?;
                self.node()?;
                self.node()?;
                tree = Ast::Alt(
                    Box::new(Ast::Cat(Box::new(tree), Box::new(d))),
                    Box::new(Ast::Empty),
                );
            }
        }
        if let Some(o) = old_tree {
            self.node()?;
            tree = Ast::Cat(Box::new(o), Box::new(tree));
        }
        Ok(Some(tree))
    }

    // ---- bracket expressions (parse_bracket_exp, single-byte locale) ----
    /// (kind, len): kind 0 char, 1 close, 2 '^', 3 '-', 4 '[.', 5 '[=', 6 '[:', 7 end
    fn peek_bracket(&self, pos: usize) -> (u8, u8, usize) {
        if pos >= self.raw.len() {
            return (7, 0, 0);
        }
        let c = self.at(pos);
        if c == b'[' && pos + 1 < self.raw.len() {
            match self.raw[pos + 1] {
                b'.' => return (4, c, 2),
                b'=' => return (5, c, 2),
                b':' => return (6, c, 2),
                _ => return (0, c, 1),
            }
        }
        match c {
            b']' => (1, c, 1),
            b'^' => (2, c, 1),
            b'-' => (3, c, 1),
            _ => (0, c, 1),
        }
    }
    /// an element: Ok((is_class_or_equiv, set_or_char))
    fn bracket_elem(
        &mut self,
        tok: (u8, u8, usize),
        accept_hyphen: bool,
    ) -> Result<(bool, Option<u8>, Set), String> {
        let (kind, c, len) = tok;
        self.pos += len;
        let mut s = [0u64; 4];
        if (4..=6).contains(&kind) {
            let delim = match kind {
                4 => b'.',
                5 => b'=',
                _ => b':',
            };
            if self.pos >= self.raw.len() {
                return Err("Unmatched [, [^, [:, [., or [=".into());
            }
            let mut name = Vec::new();
            loop {
                if name.len() >= 32 {
                    return Err("Unmatched [, [^, [:, [., or [=".into());
                }
                // class names are read untranslated, the others translated
                let ch = if kind == 6 {
                    self.raw[self.pos]
                } else {
                    self.at(self.pos)
                };
                self.pos += 1;
                if self.pos >= self.raw.len() {
                    return Err("Unmatched [, [^, [:, [., or [=".into());
                }
                if ch == delim && self.raw[self.pos] == b']' {
                    break;
                }
                name.push(ch);
            }
            self.pos += 1;
            match kind {
                6 => {
                    let n: &[u8] = if self.icase && (name == b"upper" || name == b"lower") {
                        b"alpha"
                    } else {
                        &name
                    };
                    match class_set(n) {
                        Some(cs) => return Ok((true, None, cs)),
                        None => return Err("Invalid character class name".into()),
                    }
                }
                _ => {
                    if name.len() != 1 {
                        return Err("Invalid collation character".into());
                    }
                    set_add(&mut s, name[0]);
                    return Ok((kind == 5, Some(name[0]), s));
                }
            }
        }
        if kind == 3 && !accept_hyphen {
            let t2 = self.peek_bracket(self.pos);
            if t2.0 != 1 {
                return Err("Invalid range end".into());
            }
        }
        set_add(&mut s, c);
        Ok((false, Some(c), s))
    }
    fn parse_bracket(&mut self) -> Result<Ast, String> {
        const EBRACK: &str = "Unmatched [, [^, [:, [., or [=";
        let mut sb = [0u64; 4];
        let mut tok = self.peek_bracket(self.pos);
        if tok.0 == 7 {
            return Err(EBRACK.into());
        }
        let mut non_match = false;
        if tok.0 == 2 {
            non_match = true;
            self.pos += tok.2;
            tok = self.peek_bracket(self.pos);
            if tok.0 == 7 {
                return Err(EBRACK.into());
            }
        }
        if tok.0 == 1 {
            tok.0 = 0;
        }
        let mut first_round = true;
        // dfa.c's colon_warning_state: [:alpha:] written without its outer brackets
        let mut colon = (tok.0 == 0 && tok.1 == b':') as u8;
        loop {
            colon &= !2;
            let single_colon = tok.0 == 0 && tok.1 == b':';
            let single = tok.0 <= 3;
            let start = self.bracket_elem(tok, first_round)?;
            first_round = false;
            tok = self.peek_bracket(self.pos);
            let mut is_range = false;
            let mut tok2 = (0, 0, 0);
            if !start.0 {
                if tok.0 == 7 {
                    return Err(EBRACK.into());
                }
                if tok.0 == 3 {
                    tok2 = self.peek_bracket(self.pos + tok.2);
                    if tok2.0 == 7 {
                        return Err(EBRACK.into());
                    }
                    if tok2.0 == 1 {
                        tok.0 = 0; // the last '-' is an ordinary character
                    } else {
                        self.pos += tok.2;
                        is_range = true;
                    }
                }
            }
            colon |= if is_range || !single {
                8
            } else if single_colon {
                2
            } else {
                4
            };
            if is_range {
                let end = self.bracket_elem(tok2, true)?;
                let (Some(a), Some(b)) = (start.1, end.1) else {
                    return Err("Invalid range end".into());
                };
                if start.0 || end.0 || a > b {
                    return Err("Invalid range end".into());
                }
                for c in a..=b {
                    set_add(&mut sb, c);
                }
                tok = self.peek_bracket(self.pos);
            } else {
                for i in 0..4 {
                    sb[i] |= start.2[i];
                }
            }
            if tok.0 == 7 {
                return Err(EBRACK.into());
            }
            if tok.0 == 1 {
                break;
            }
        }
        self.pos += 1; // the closing bracket
        if colon == 7 {
            return Err("character class syntax is [[:space:]], not [:space:]".into());
        }
        if non_match {
            sb = self.not_set(sb);
        }
        Ok(Ast::Set(self.fold(sb)))
    }
}

/// the byte of a set of one byte
pub fn one_byte(s: &Set) -> Option<u8> {
    let i = if s[0] != 0 {
        0
    } else if s[1] != 0 {
        1
    } else if s[2] != 0 {
        2
    } else {
        3
    };
    if s[i] & (s[i].wrapping_sub(1)) != 0 || s[i] == 0 || s[i + 1..].iter().any(|w| *w != 0) {
        return None;
    }
    Some((i * 64) as u8 + s[i].trailing_zeros() as u8)
}

/// `t` then `e`.  A byte after bytes joins them, also when the bytes are
/// the right side of a concatenation: (x ab) c is x (abc).
fn join(mut t: Ast, e: Ast) -> Ast {
    if let Ast::Set(se) = &e {
        if let Some(c) = one_byte(se) {
            let last = match &mut t {
                Ast::Cat(_, b) => &mut **b,
                x => x,
            };
            match last {
                Ast::Lit(v) => {
                    v.push(c);
                    return t;
                }
                Ast::Set(sl) => {
                    if let Some(a) = one_byte(sl) {
                        *last = Ast::Lit(vec![a, c]);
                        return t;
                    }
                }
                _ => {}
            }
        }
    }
    Ast::Cat(Box::new(t), Box::new(e))
}

fn count(t: &Ast) -> usize {
    match t {
        Ast::Lit(v) => 2 * v.len() - 1,
        Ast::Cat(a, b) | Ast::Alt(a, b) => 1 + count(a) + count(b),
        Ast::Star(a) | Ast::Group(_, a, _) => 1 + count(a),
        _ => 1,
    }
}

fn any(t: &Ast, f: &dyn Fn(&Ast) -> bool) -> bool {
    f(t) || match t {
        Ast::Cat(a, b) | Ast::Alt(a, b) => any(a, f) || any(b, f),
        Ast::Star(a) | Ast::Group(_, a, _) => any(a, f),
        _ => false,
    }
}

pub const SH_ANCHOR: u8 = 1;
pub const SH_WORD: u8 = 2;
pub const SH_NOT_DELIM: u8 = 4;
pub const SH_STAR: u8 = 8;
pub const SH_GROUP: u8 = 16;
pub const SH_BACKREF: u8 = 32;
/// The kinds of node in `t`, in one pass: most regexes of a long script
/// have no assertion, and what is asked of a tree about its assertions,
/// loops and groups need not walk a tree that has none.
fn shape(t: &Ast) -> u8 {
    match t {
        Ast::Cat(a, b) | Ast::Alt(a, b) => shape(a) | shape(b),
        Ast::Star(a) => SH_STAR | shape(a),
        Ast::Group(_, a, _) => SH_GROUP | shape(a),
        Ast::Assert(Assert::Bol | Assert::Eol | Assert::BufFirst | Assert::BufLast) => SH_ANCHOR,
        Ast::Assert(Assert::InsideWord | Assert::InsideNotWord) => SH_WORD | SH_NOT_DELIM,
        Ast::Assert(_) => SH_WORD,
        Ast::Backref(_) => SH_BACKREF,
        _ => 0,
    }
}

#[allow(dead_code)]
fn has_word_assert(t: &Ast) -> bool {
    any(t, &|x| {
        matches!(
            x,
            Ast::Assert(
                Assert::NoWordBefore
                    | Assert::NoWordAfter
                    | Assert::WordFirst
                    | Assert::WordLast
                    | Assert::InsideWord
                    | Assert::InsideNotWord
            )
        )
    })
}

#[allow(dead_code)]
fn has_not_word_delim(t: &Ast) -> bool {
    any(t, &|x| {
        matches!(x, Ast::Assert(Assert::InsideWord | Assert::InsideNotWord))
    })
}

#[allow(dead_code)]
fn has_star(t: &Ast) -> bool {
    any(t, &|x| matches!(x, Ast::Star(_)))
}

pub fn nullable(t: &Ast) -> bool {
    match t {
        Ast::Empty | Ast::Assert(_) | Ast::Backref(_) | Ast::Star(_) => true,
        Ast::Set(_) | Ast::Lit(_) => false,
        Ast::Cat(a, b) => nullable(a) && nullable(b),
        Ast::Alt(a, b) => nullable(a) || nullable(b),
        Ast::Group(_, a, _) => nullable(a),
    }
}

fn analyse(t: &Ast, in_loop: bool, nullable_loop: &mut bool) {
    match t {
        Ast::Cat(a, b) | Ast::Alt(a, b) => {
            if let Ast::Alt(l, _) = t {
                // an empty way tried first inside a loop: \(\(\|a\)a\)* on
                // "aaaa" gives \1 = aa in GNU, and no rule here says why
                if in_loop && nullable(l) {
                    *nullable_loop = true;
                }
            }
            analyse(a, in_loop, nullable_loop);
            analyse(b, in_loop, nullable_loop);
        }
        Ast::Star(a) => {
            if nullable(a) {
                *nullable_loop = true;
            }
            analyse(a, true, nullable_loop);
        }
        Ast::Group(_, a, _) => analyse(a, in_loop, nullable_loop),
        _ => {}
    }
}

/// How the paths through a tree can end: without a byte and without an
/// assertion; without a byte, past an assertion; with a byte last; with an
/// assertion after the last byte.
const END_EMPTY: u8 = 1;
const END_ASSERT: u8 = 2;
const END_BYTE: u8 = 4;
const END_BYTE_ASSERT: u8 = 8;
fn ends_cat(x: u8, y: u8) -> u8 {
    let mut r = y & (END_BYTE | END_BYTE_ASSERT);
    if y & END_EMPTY != 0 {
        r |= x;
    }
    if y & END_ASSERT != 0 {
        if x & (END_EMPTY | END_ASSERT) != 0 {
            r |= END_ASSERT;
        }
        if x & (END_BYTE | END_BYTE_ASSERT) != 0 {
            r |= END_BYTE_ASSERT;
        }
    }
    r
}
fn ends(t: &Ast) -> u8 {
    match t {
        Ast::Empty => END_EMPTY,
        Ast::Set(_) | Ast::Lit(_) => END_BYTE,
        Ast::Assert(_) => END_ASSERT,
        Ast::Backref(_) => END_EMPTY | END_BYTE,
        Ast::Group(_, a, _) => ends(a),
        Ast::Cat(a, b) => ends_cat(ends(a), ends(b)),
        Ast::Alt(a, b) => ends(a) | ends(b),
        Ast::Star(a) => {
            let x = ends(a);
            let mut r = END_EMPTY | x;
            loop {
                let n = r | ends_cat(r, x);
                if n == r {
                    return r;
                }
                r = n;
            }
        }
    }
}

pub fn parse(pat: &[u8], ere: bool, icase: bool, newline: bool) -> Result<Parsed, String> {
    parse_with_word_bounds(pat, ere, icase, newline, false)
}

/// Whole-word matching constrains the adjacent bytes without consuming them
/// or adding a capture group. The automaton can therefore choose the longest
/// alternative that satisfies both bounds.
pub fn parse_with_word_bounds(
    pat: &[u8],
    ere: bool,
    icase: bool,
    newline: bool,
    word: bool,
) -> Result<Parsed, String> {
    let dialect = if ere {
        Dialect::Extended
    } else {
        Dialect::Basic
    };
    let r = parse_as(pat, dialect, icase, newline, word, true);
    #[cfg(debug_assertions)]
    {
        // the tree with a node for every byte says the same
        use super::nfa::Nfa;
        let plain = parse_as(pat, dialect, icase, newline, word, false);
        match (&r, &plain) {
            (Ok(a), Ok(b)) => {
                assert!(
                    a.nsub == b.nsub
                        && a.has_backref == b.has_backref
                        && a.nullable_loop == b.nullable_loop
                        && a.nodes == b.nodes
                        && a.shape == b.shape,
                    "joined bytes change what is known of {:?}",
                    String::from_utf8_lossy(pat)
                );
                assert!(count(&a.ast) == count(&b.ast));
                for m in [false, true] {
                    let (x, y) = (
                        Nfa::new(&a.ast, a.nsub, m, icase),
                        Nfa::new(&b.ast, b.nsub, m, icase),
                    );
                    assert!(
                        alloc::format!("{:?}", x.st) == alloc::format!("{:?}", y.st)
                            && x.sets == y.sets
                            && x.only_at_zero == y.only_at_zero,
                        "joined bytes change the automaton of {:?}",
                        String::from_utf8_lossy(pat)
                    );
                }
            }
            (Err(a), Err(b)) => assert!(a == b),
            _ => panic!(
                "joined bytes change the verdict on {:?}",
                String::from_utf8_lossy(pat)
            ),
        }
    }
    r
}

/// The AWK interval dialect recognizes braces as repetition only for a complete interval.
pub fn parse_awk(pat: &[u8], icase: bool) -> Result<Parsed, String> {
    parse_as(pat, Dialect::Awk, icase, false, false, true)
}

fn parse_as(
    pat: &[u8],
    dialect: Dialect,
    icase: bool,
    newline: bool,
    word: bool,
    merge: bool,
) -> Result<Parsed, String> {
    let mut p = P {
        raw: pat,

        pos: 0,
        tok: Tok::End,
        dialect,
        icase,
        newline,
        nsub: 0,
        completed: 0,
        has_backref: false,
        nodes: 0,
        opt_nullable: false,
        merge,
    };
    p.fetch(true);
    let tree = p.parse_reg_exp(0)?;
    if p.tok != Tok::End {
        // only an unmatched close can stop the top level, and that is an error above
        return Err("Unmatched ) or \\)".into());
    }
    let mut ast = tree.unwrap_or(Ast::Empty);
    if word {
        for _ in 0..4 {
            p.node()?;
        }
        let start = Ast::Assert(Assert::NoWordBefore);
        let end = Ast::Assert(Assert::NoWordAfter);
        ast = Ast::Cat(
            Box::new(Ast::Cat(Box::new(start), Box::new(ast))),
            Box::new(end),
        );
    }
    let sh = shape(&ast);
    debug_assert!(
        (sh & SH_WORD != 0) == has_word_assert(&ast)
            && (sh & SH_NOT_DELIM != 0) == has_not_word_delim(&ast)
            && (sh & SH_STAR != 0) == has_star(&ast)
    );
    // (a)*\\ba* on "a|a": GNU leaves the group empty though the loop could take the a
    let mut nullable_loop = p.opt_nullable || (sh & SH_WORD != 0 && sh & SH_STAR != 0);
    // (without a loop, a group or a back-reference there is nothing to find)
    if sh & (SH_STAR | SH_GROUP | SH_BACKREF) != 0 {
        analyse(&ast, false, &mut nullable_loop);
    }
    // `.$|(a)` on "ca": gnulib duplicates what follows an assertion, the end
    // of the regex too, and reads the groups off the paths to the end with
    // the lowest number, which is the one reached without an assertion: the
    // group takes the a though the first alternative matches as well.
    // Which path wins is then not the first in priority order: the groups
    // of such a regex are not given (as with nullable_loop).
    // (no end past an assertion in a tree without one)
    if sh & (SH_ANCHOR | SH_WORD) != 0 {
        let e = ends(&ast);
        if e & (END_EMPTY | END_BYTE) != 0 && e & (END_ASSERT | END_BYTE_ASSERT) != 0 {
            nullable_loop = true;
        }
    } else {
        debug_assert!(ends(&ast) & (END_ASSERT | END_BYTE_ASSERT) == 0);
    }
    Ok(Parsed {
        ast,
        nsub: p.nsub,
        has_backref: p.has_backref,
        nullable_loop,
        nodes: p.nodes,
        shape: sh,
    })
}
