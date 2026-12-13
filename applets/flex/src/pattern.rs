use alloc::{collections::BTreeMap, string::String, vec, vec::Vec};
use rustbox_sedes::{
    parse::{Set, set_add},
    scanner::ScannerRegex,
};

type R = ScannerRegex;

const MAX_NEST_DEPTH: usize = 128;
const MAX_PATTERN_NODES: usize = 16_384;

struct Parser<'a> {
    s: &'a [u8],
    defs: &'a BTreeMap<String, String>,
    depth: usize,
    nodes: usize,
}

impl Parser<'_> {
    fn bump(&mut self, add: usize) -> Result<(), String> {
        self.nodes = self.nodes.saturating_add(add);
        if self.nodes > MAX_PATTERN_NODES {
            Err("scanner pattern exceeds node budget".into())
        } else {
            Ok(())
        }
    }

    fn pop(&mut self) -> Result<u8, String> {
        let (&c, s) = self.s.split_first().ok_or("incomplete scanner pattern")?;
        self.s = s;
        Ok(c)
    }

    fn eat(&mut self, b: u8) -> bool {
        if self.s.first() == Some(&b) {
            self.s = &self.s[1..];
            true
        } else {
            false
        }
    }

    fn escape(&mut self) -> Result<u8, String> {
        let c = self.pop()?;
        Ok(match c {
            b'n' => 10,
            b'r' => 13,
            b't' => 9,
            b'f' => 12,
            b'v' => 11,
            b'a' => 7,
            b'b' => 8,
            b'x' => {
                let mut v = 0u8;
                let mut count = 0;
                for _ in 0..2 {
                    if let Some(n) = self.s.first().and_then(|b| char::from(*b).to_digit(16)) {
                        v = (v << 4) | n as u8;
                        self.pop()?;
                        count += 1;
                    } else {
                        break;
                    }
                }
                if count == 0 {
                    return Err("bad hex escape".into());
                }
                v
            }
            b'0'..=b'7' => {
                let mut v = (c - b'0') as u16;
                for _ in 0..2 {
                    if let Some(n @ b'0'..=b'7') = self.s.first().copied() {
                        v = v * 8 + (n - b'0') as u16;
                        self.pop()?;
                    } else {
                        break;
                    }
                }
                u8::try_from(v).map_err(|_| "octal escape exceeds byte range")?
            }
            _ => c,
        })
    }

    fn class_byte(&mut self) -> Result<u8, String> {
        if self.eat(b'\\') {
            self.escape()
        } else {
            self.pop()
        }
    }

    fn class(&mut self) -> Result<R, String> {
        self.bump(1)?;
        let negate = self.eat(b'^');
        let mut set: Set = [0; 4];
        let mut first = true;
        while first || !self.eat(b']') {
            first = false;
            if self.s.starts_with(b"[:") {
                let end = self
                    .s
                    .windows(2)
                    .position(|w| w == b":]")
                    .ok_or("unclosed POSIX class")?;
                let kind = &self.s[2..end];
                self.s = &self.s[end + 2..];
                for b in 0..=255u8 {
                    let hit = match kind {
                        b"blank" => b == b' ' || b == 9,
                        b"space" => b.is_ascii_whitespace() || b == 11,
                        b"digit" => b.is_ascii_digit(),
                        b"alpha" => b.is_ascii_alphabetic(),
                        b"alnum" => b.is_ascii_alphanumeric(),
                        b"xdigit" => b.is_ascii_hexdigit(),
                        b"upper" => b.is_ascii_uppercase(),
                        b"lower" => b.is_ascii_lowercase(),
                        b"punct" => b.is_ascii_punctuation(),
                        b"cntrl" => b.is_ascii_control(),
                        b"graph" => b.is_ascii_graphic(),
                        b"print" => b.is_ascii_graphic() || b == b' ',
                        _ => return Err("unsupported POSIX class".into()),
                    };
                    if hit {
                        set_add(&mut set, b);
                    }
                }
                continue;
            }
            let start = self.class_byte()?;
            let end = if self.s.first() == Some(&b'-') && self.s.get(1) != Some(&b']') {
                self.pop()?;
                self.class_byte()?
            } else {
                start
            };
            if end < start {
                return Err("reversed scanner range".into());
            }
            for b in start..=end {
                set_add(&mut set, b);
            }
        }
        if negate {
            set = [!set[0], !set[1], !set[2], !set[3]];
        }
        Ok(ScannerRegex::set(set))
    }

    fn repeat_count(&mut self) -> Result<usize, String> {
        let digits = self.s.iter().take_while(|c| c.is_ascii_digit()).count();
        let count = core::str::from_utf8(&self.s[..digits])
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|n| *n <= 65535)
            .ok_or("invalid scanner repetition count")?;
        self.s = &self.s[digits..];
        Ok(count)
    }

    fn repeat(&mut self, r: R) -> Result<R, String> {
        let min = self.repeat_count()?;
        let max = if self.eat(b',') {
            if self.s.first() == Some(&b'}') {
                None
            } else {
                Some(self.repeat_count()?)
            }
        } else {
            Some(min)
        };
        if !self.eat(b'}') || max.is_some_and(|n| n < min) || (min == 0 && max.unwrap_or(0) == 0) {
            return Err("invalid scanner repetition range".into());
        }
        self.bump(max.unwrap_or(min + 1))?;
        let mut parts = vec![r.clone(); min];
        match max {
            Some(n) if n > min => {
                parts.extend(vec![ScannerRegex::opt(r); n - min]);
            }
            None => parts.push(ScannerRegex::star(r)),
            _ => {}
        }
        Ok(ScannerRegex::cat(parts))
    }

    fn group(&mut self) -> Result<R, String> {
        if self.depth >= MAX_NEST_DEPTH {
            return Err("scanner pattern nesting exceeds 128".into());
        }
        self.depth += 1;
        let mut branches = Vec::new();
        loop {
            let mut parts = Vec::new();
            while let Some(&c) = self.s.first() {
                if matches!(c, b'|' | b')' | b'/') || (self.s == b"$" && self.depth == 1) {
                    break;
                }
                self.pop()?;
                self.bump(1)?;
                let mut r = match c {
                    b'[' => self.class()?,
                    b'.' => {
                        let mut s = [u64::MAX; 4];
                        s[(b'\n' >> 6) as usize] &= !(1u64 << (b'\n' & 63));
                        ScannerRegex::Set(s)
                    }
                    b'\\' => ScannerRegex::byte(self.escape()?),
                    b'(' => {
                        let r = self.group()?;
                        if !self.eat(b')') {
                            return Err("unmatched parenthesis".into());
                        }
                        r
                    }
                    b'"' => {
                        let mut bytes = Vec::new();
                        while !self.eat(b'"') {
                            self.bump(1)?;
                            bytes.push(ScannerRegex::byte(self.class_byte()?));
                        }
                        ScannerRegex::cat(bytes)
                    }
                    b'{' => {
                        let end = self
                            .s
                            .iter()
                            .position(|c| *c == b'}')
                            .ok_or("unterminated definition")?;
                        let name = core::str::from_utf8(&self.s[..end])
                            .map_err(|_| "invalid definition")?;
                        self.s = &self.s[end + 1..];
                        let def = self.defs.get(name).ok_or("unknown scanner definition")?;
                        let mut child = Parser {
                            s: def.as_bytes(),
                            defs: self.defs,
                            depth: self.depth,
                            nodes: self.nodes,
                        };
                        let r = child.group()?;
                        self.nodes = child.nodes;
                        if !child.s.is_empty() {
                            return Err("invalid scanner definition".into());
                        }
                        r
                    }
                    b'*' | b'+' | b'?' => {
                        return Err("repetition without preceding expression".into());
                    }
                    _ => ScannerRegex::byte(c),
                };
                loop {
                    if self.s.first() == Some(&b'{')
                        && self.s.get(1).is_some_and(u8::is_ascii_digit)
                    {
                        self.pop()?;
                        r = self.repeat(r)?;
                    } else {
                        let count = self
                            .s
                            .iter()
                            .take_while(|c| matches!(c, b'?' | b'+' | b'*'))
                            .count();
                        if count == 0 {
                            break;
                        }
                        let ops = &self.s[..count];
                        self.s = &self.s[count..];
                        self.bump(1)?;
                        r = if ops.iter().all(|&op| op == b'+') {
                            ScannerRegex::plus(r)
                        } else if ops.iter().all(|&op| op == b'?') {
                            ScannerRegex::opt(r)
                        } else {
                            ScannerRegex::star(r)
                        };
                    }
                }
                parts.push(r);
            }
            branches.push(ScannerRegex::cat(parts));
            if !self.eat(b'|') {
                break;
            }
        }
        self.depth -= 1;
        Ok(ScannerRegex::alt(branches))
    }
}

fn width(r: &R) -> Option<usize> {
    match r {
        ScannerRegex::Empty => Some(0),
        ScannerRegex::Set(_) => Some(1),
        ScannerRegex::Cat(v) => v.iter().try_fold(0usize, |a, r| a.checked_add(width(r)?)),
        ScannerRegex::Alt(v) => {
            let mut w = None;
            for r in v {
                let n = width(r)?;
                if w.is_some_and(|w| w != n) {
                    return None;
                }
                w = Some(n);
            }
            w
        }
        ScannerRegex::Null | ScannerRegex::Star(_) => None,
    }
}

pub(crate) fn parse(text: &str, defs: &BTreeMap<String, String>) -> Result<(R, usize), String> {
    let mut p = Parser {
        s: text.as_bytes(),
        defs,
        depth: 0,
        nodes: 0,
    };
    let head = p.group()?;
    let result = if p.eat(b'$') {
        (ScannerRegex::cat(vec![head, ScannerRegex::byte(b'\n')]), 1)
    } else if p.eat(b'/') {
        let tail = p.group()?;
        let n = width(&tail).ok_or("variable trailing context is unsupported")?;
        (ScannerRegex::cat(vec![head, tail]), n)
    } else {
        (head, 0)
    };
    if !p.s.is_empty() {
        return Err("unexpected character in scanner pattern".into());
    }
    Ok(result)
}
