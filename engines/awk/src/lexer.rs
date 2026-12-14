use alloc::{
    string::{String, ToString},
    vec::Vec,
};
// Token stream for awk source.

#[derive(Debug, Clone, PartialEq)]
pub enum Tok {
    Num(f64),
    Str(String),
    Ident(String),
    Eof,
    Begin,
    End,
    If,
    Else,
    While,
    Do,
    For,
    In,
    Break,
    Continue,
    Next,
    Exit,
    Function,
    Return,
    Delete,
    Getline,
    Print,
    Printf,
    Nextfile,
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Semicolon,
    Colon,
    Question,
    Newline,
    Assign,
    PlusAssign,
    MinusAssign,
    MulAssign,
    DivAssign,
    ModAssign,
    PowAssign,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Caret,
    StarStar,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Match,
    NoMatch,
    AndAnd,
    OrOr,
    Not,
    Inc,
    Dec,
    Dollar,
    Pipe,
}

pub struct Lexer<'a> {
    src: &'a [u8],
    pos: usize,
    line: usize,
}

impl<'a> Lexer<'a> {
    pub fn new(src: &'a str) -> Self {
        Lexer {
            src: src.as_bytes(),
            pos: 0,
            line: 1,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn peek2(&self) -> Option<u8> {
        self.src.get(self.pos + 1).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let c = self.peek()?;
        self.pos += 1;
        if c == b'\n' {
            self.line += 1;
        }
        Some(c)
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            match self.peek() {
                Some(b' ') | Some(b'\t') | Some(b'\r') => {
                    self.pos += 1;
                }
                Some(b'\\') if self.peek2() == Some(b'\n') => {
                    self.pos += 2;
                    self.line += 1;
                }
                Some(b'#') => {
                    while let Some(c) = self.peek() {
                        if c == b'\n' {
                            break;
                        }
                        self.pos += 1;
                    }
                }
                _ => break,
            }
        }
    }

    /// Next token; Newline tokens separate statements when needed.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<(Tok, usize), String> {
        self.skip_ws_and_comments();
        let start_line = self.line;
        let c = match self.peek() {
            None => return Ok((Tok::Eof, start_line)),
            Some(c) => c,
        };

        // newlines are significant
        if c == b'\n' {
            self.pos += 1;
            self.line += 1;
            return Ok((Tok::Newline, start_line));
        }

        // string literal
        if c == b'"' {
            return self.lex_string(start_line);
        }

        // number
        if c.is_ascii_digit() || (c == b'.' && self.peek2().is_some_and(|d| d.is_ascii_digit())) {
            return self.lex_number(start_line);
        }

        // identifier / keyword
        if c.is_ascii_alphabetic() || c == b'_' {
            let begin = self.pos;
            while let Some(ch) = self.peek() {
                if ch.is_ascii_alphanumeric() || ch == b'_' {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            let s = core::str::from_utf8(&self.src[begin..self.pos])
                .unwrap()
                .to_string();
            if let Some(k) = keyword(&s) {
                return Ok((k, start_line));
            }
            return Ok((Tok::Ident(s), start_line));
        }

        // operators
        self.pos += 1;
        match c {
            b'{' => Ok((Tok::LBrace, start_line)),
            b'}' => Ok((Tok::RBrace, start_line)),
            b'(' => Ok((Tok::LParen, start_line)),
            b')' => Ok((Tok::RParen, start_line)),
            b'[' => Ok((Tok::LBracket, start_line)),
            b']' => Ok((Tok::RBracket, start_line)),
            b',' => Ok((Tok::Comma, start_line)),
            b';' => Ok((Tok::Semicolon, start_line)),
            b':' => Ok((Tok::Colon, start_line)),
            b'?' => Ok((Tok::Question, start_line)),
            b'$' => Ok((Tok::Dollar, start_line)),
            b'+' => {
                if self.peek() == Some(b'+') {
                    self.pos += 1;
                    Ok((Tok::Inc, start_line))
                } else if self.peek() == Some(b'=') {
                    self.pos += 1;
                    Ok((Tok::PlusAssign, start_line))
                } else {
                    Ok((Tok::Plus, start_line))
                }
            }
            b'-' => {
                if self.peek() == Some(b'-') {
                    self.pos += 1;
                    Ok((Tok::Dec, start_line))
                } else if self.peek() == Some(b'=') {
                    self.pos += 1;
                    Ok((Tok::MinusAssign, start_line))
                } else {
                    Ok((Tok::Minus, start_line))
                }
            }
            b'*' => {
                if self.peek() == Some(b'*') {
                    self.pos += 1;
                    Ok((Tok::StarStar, start_line))
                } else if self.peek() == Some(b'=') {
                    self.pos += 1;
                    Ok((Tok::MulAssign, start_line))
                } else {
                    Ok((Tok::Star, start_line))
                }
            }
            b'/' => {
                if self.peek() == Some(b'=') {
                    self.pos += 1;
                    Ok((Tok::DivAssign, start_line))
                } else {
                    Ok((Tok::Slash, start_line))
                }
            }
            b'%' => {
                if self.peek() == Some(b'=') {
                    self.pos += 1;
                    Ok((Tok::ModAssign, start_line))
                } else {
                    Ok((Tok::Percent, start_line))
                }
            }
            b'^' => {
                if self.peek() == Some(b'=') {
                    self.pos += 1;
                    Ok((Tok::PowAssign, start_line))
                } else {
                    Ok((Tok::Caret, start_line))
                }
            }
            b'=' => {
                if self.peek() == Some(b'=') {
                    self.pos += 1;
                    Ok((Tok::Eq, start_line))
                } else {
                    Ok((Tok::Assign, start_line))
                }
            }
            b'!' => {
                if self.peek() == Some(b'=') {
                    self.pos += 1;
                    Ok((Tok::Ne, start_line))
                } else if self.peek() == Some(b'~') {
                    self.pos += 1;
                    Ok((Tok::NoMatch, start_line))
                } else {
                    Ok((Tok::Not, start_line))
                }
            }
            b'<' => {
                if self.peek() == Some(b'=') {
                    self.pos += 1;
                    Ok((Tok::Le, start_line))
                } else {
                    Ok((Tok::Lt, start_line))
                }
            }
            b'>' => {
                if self.peek() == Some(b'=') {
                    self.pos += 1;
                    Ok((Tok::Ge, start_line))
                } else {
                    Ok((Tok::Gt, start_line))
                }
            }
            b'~' => Ok((Tok::Match, start_line)),
            b'&' => {
                if self.peek() == Some(b'&') {
                    self.pos += 1;
                    Ok((Tok::AndAnd, start_line))
                } else {
                    Err(format!("line {}: lone &", start_line))
                }
            }
            b'|' => {
                if self.peek() == Some(b'|') {
                    self.pos += 1;
                    Ok((Tok::OrOr, start_line))
                } else {
                    // single | used by print | cmd
                    Ok((Tok::Pipe, start_line))
                }
            }
            other => Err(format!("line {}: unexpected byte {:?}", start_line, other)),
        }
    }

    /// Lex a string starting at opening quote.
    fn lex_string(&mut self, line: usize) -> Result<(Tok, usize), String> {
        self.pos += 1; // opening "
        let mut out = String::new();
        loop {
            let c = self
                .bump()
                .ok_or_else(|| format!("line {}: unterminated string", line))?;
            // a raw newline ends the program, like gawk
            if c == b'\n' {
                return Err(format!("line {}: unterminated string", line));
            }
            match c {
                b'"' => break,
                b'\\' => {
                    let e = self
                        .bump()
                        .ok_or_else(|| format!("line {}: bad escape", line))?;
                    match e {
                        b'n' => out.push('\n'),
                        b't' => out.push('\t'),
                        b'r' => out.push('\r'),
                        b'f' => out.push('\u{c}'),
                        b'b' => out.push('\u{8}'),
                        b'\\' => out.push('\\'),
                        b'"' => out.push('"'),
                        b'a' => out.push('\u{7}'),
                        b'v' => out.push('\u{b}'),
                        b'/' => out.push('/'),
                        b'\n' => { /* line continuation */ }
                        b'0'..=b'7' => {
                            let mut v = (e - b'0') as u32;
                            for _ in 0..2 {
                                if let Some(d @ b'0'..=b'7') = self.peek() {
                                    v = v * 8 + (d - b'0') as u32;
                                    self.pos += 1;
                                }
                            }
                            out.push(char::from_u32(v).unwrap_or('\0'));
                        }
                        b'x' => {
                            let mut v = 0u32;
                            let mut n = 0;
                            while n < 2 {
                                if let Some(d) = self.peek().and_then(|c| (c as char).to_digit(16))
                                {
                                    v = v * 16 + d;
                                    self.pos += 1;
                                    n += 1;
                                } else {
                                    break;
                                }
                            }
                            out.push(char::from_u32(v).unwrap_or('\0'));
                        }
                        other => out.push(other as char),
                    }
                }
                other => {
                    // preserve UTF-8 multibyte
                    if other < 0x80 {
                        out.push(other as char);
                    } else {
                        self.pos -= 1;
                        let width = match other {
                            0xC2..=0xDF => 2,
                            0xE0..=0xEF => 3,
                            0xF0..=0xF4 => 4,
                            _ => return Err(format!("line {}: invalid utf8", line)),
                        };
                        let slice = self
                            .src
                            .get(self.pos..self.pos + width)
                            .ok_or_else(|| format!("line {}: invalid utf8", line))?;
                        let s = core::str::from_utf8(slice)
                            .map_err(|_| format!("line {}: invalid utf8", line))?;
                        out.push(s.chars().next().unwrap());
                        self.pos += width;
                    }
                }
            }
        }
        Ok((Tok::Str(out), line))
    }

    fn lex_number(&mut self, line: usize) -> Result<(Tok, usize), String> {
        let begin = self.pos;
        // 0x1f style hex literal
        if self.peek() == Some(b'0')
            && matches!(self.peek2(), Some(b'x') | Some(b'X'))
            && self
                .src
                .get(self.pos + 2)
                .copied()
                .is_some_and(|c| c.is_ascii_hexdigit())
        {
            self.pos += 2;
            while self.peek().is_some_and(|c| c.is_ascii_hexdigit()) {
                self.pos += 1;
            }
            let s = core::str::from_utf8(&self.src[begin + 2..self.pos]).unwrap();
            let n = u64::from_str_radix(s, 16)
                .map_err(|_| format!("line {line}: hexadecimal constant out of range"))?;
            return Ok((Tok::Num(n as f64), line));
        }
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() || c == b'.' {
                self.pos += 1;
            } else if (c == b'e' || c == b'E')
                && matches!(self.peek2(), Some(d) if d.is_ascii_digit() || d == b'+' || d == b'-')
            {
                self.pos += 1;
                if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
        let s = core::str::from_utf8(&self.src[begin..self.pos]).unwrap();
        let n: f64 = s
            .parse()
            .map_err(|_| format!("line {}: bad number {}", line, s))?;
        Ok((Tok::Num(n), line))
    }

    // The parser requests a literal only when slash begins an operand. When
    // the initial token was /=, its equal sign belongs to the expression.
    pub fn regex_body(&mut self, starts_with_equal: bool) -> Result<String, String> {
        let line = self.line;
        let mut pattern = Vec::new();
        if starts_with_equal {
            pattern.push(b'=');
        }
        let mut bracket = false;
        let mut element = None;
        while let Some(c) = self.bump() {
            match c {
                b'/' if !bracket => {
                    return String::from_utf8(pattern)
                        .map_err(|_| format!("line {line}: invalid regex encoding"));
                }
                b'\n' => break,
                b'\\' => {
                    let Some(escaped) = self.bump() else { break };
                    if escaped != b'\n' {
                        pattern.extend_from_slice(&[c, escaped]);
                    }
                    continue;
                }
                b'[' if !bracket => {
                    bracket = true;
                    pattern.push(c);
                    for &literal in b"^]" {
                        if self.peek() == Some(literal) {
                            self.bump();
                            pattern.push(literal);
                        }
                    }
                    continue;
                }
                b'[' if element.is_none() && matches!(self.peek(), Some(b':' | b'=' | b'.')) => {
                    element = self.peek();
                }
                c if element == Some(c) && self.peek() == Some(b']') => {
                    self.bump();
                    pattern.extend_from_slice(&[c, b']']);
                    element = None;
                    continue;
                }
                b']' if element.is_none() => bracket = false,
                _ => {}
            }
            pattern.push(c);
        }
        Err(format!("line {line}: unterminated regex"))
    }
}

fn keyword(s: &str) -> Option<Tok> {
    Some(match s {
        "BEGIN" => Tok::Begin,
        "END" => Tok::End,
        "if" => Tok::If,
        "else" => Tok::Else,
        "while" => Tok::While,
        "do" => Tok::Do,
        "for" => Tok::For,
        "in" => Tok::In,
        "break" => Tok::Break,
        "continue" => Tok::Continue,
        "next" => Tok::Next,
        "exit" => Tok::Exit,
        "function" | "func" => Tok::Function,
        "return" => Tok::Return,
        "delete" => Tok::Delete,
        "print" => Tok::Print,
        "printf" => Tok::Printf,
        "getline" => Tok::Getline,
        "nextfile" => Tok::Nextfile,
        _ => return None,
    })
}
