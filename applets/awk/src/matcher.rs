use crate::io::{decode, encode};
use alloc::{
    boxed::Box,
    string::{String, ToString},
    vec::Vec,
};
use rustbox_sedes::{
    parse,
    regex::{Mode, Occ, Regex, Regs},
};

#[derive(Default)]
pub struct Matcher {
    cache: Vec<(bool, String, Box<Regex>)>,
    occ: Option<Occ>,
}
impl Matcher {
    fn matches(
        &mut self,
        pattern: &str,
        buf: &[u8],
        icase: bool,
        from: usize,
        mode: Mode,
        regs: &mut Regs,
    ) -> Result<bool, String> {
        let hit = self
            .cache
            .iter()
            .position(|(ic, pat, _)| *ic == icase && pat == pattern);
        let idx = if let Some(pos) = hit {
            if pos > 0 {
                self.cache[..=pos].rotate_right(1);
            }
            0
        } else {
            if self.cache.len() >= 64 {
                self.cache.pop();
            }
            let raw = encode(pattern)?;
            let mut source = Vec::with_capacity(raw.len());
            let mut bytes = raw.into_iter().peekable();
            while let Some(b) = bytes.next() {
                if b != b'\\' {
                    source.push(b);
                    continue;
                }
                match bytes.next() {
                    Some(c @ (b'0'..=b'7' | b'x')) => {
                        let hex = c == b'x';
                        let radix = if hex { 16 } else { 8 };
                        let mut value = if hex { 0 } else { c - b'0' };
                        for n in 0..2 {
                            let Some(d) = bytes.peek().and_then(|b| (*b as char).to_digit(radix))
                            else {
                                if hex && n == 0 {
                                    value = c;
                                }
                                break;
                            };
                            bytes.next();
                            value = value.wrapping_mul(radix as u8).wrapping_add(d as u8);
                        }
                        source.push(value);
                    }
                    Some(b't') => source.push(b'\t'),
                    Some(b'n') => source.push(b'\n'),
                    Some(b'r') => source.push(b'\r'),
                    Some(b'f') => source.push(12),
                    Some(b'v') => source.push(11),
                    Some(b'a') => source.push(7),
                    Some(b'b') => source.push(8),
                    Some(c) => source.extend([b'\\', c]),
                    None => source.push(b'\\'),
                }
            }
            let ast = parse::parse_awk(&source, icase)
                .map_err(|e| format!("invalid regular expression: {e}"))?;
            self.cache.insert(0, (icase, String::from(pattern), Box::new(Regex::new(ast, false, icase))));
            0
        };
        let occ = self.occ.get_or_insert_with(Occ::new);
        occ.changed();
        Ok(self.cache[idx].2.exec(buf, from, mode, regs, occ))
    }
    fn span(
        &mut self,
        p: &str,
        bytes: &[u8],
        icase: bool,
        from: usize,
    ) -> Result<Option<(usize, usize)>, String> {
        let mut regs = Regs::new();
        Ok(self
            .matches(p, bytes, icase, from, Mode::Span, &mut regs)?
            .then(|| (regs[0].0 as usize, regs[0].1 as usize)))
    }
    pub fn find(
        &mut self,
        p: &str,
        text: &str,
        icase: bool,
        from: usize,
    ) -> Result<Option<(usize, usize)>, String> {
        self.span(p, &encode(text)?, icase, from)
    }
    pub fn split(&mut self, s: &str, fs: &str, i: bool) -> Result<Vec<String>, String> {
        if s.is_empty() {
            return Ok(Vec::new());
        }
        if fs == " " {
            return Ok(s
                .split([' ', '\t', '\n'])
                .filter(|field| !field.is_empty())
                .map(String::from)
                .collect());
        }
        if fs.is_empty() {
            return Ok(s.chars().map(|c| c.to_string()).collect());
        }
        if fs.chars().count() == 1 {
            return Ok(s.split(fs).map(String::from).collect());
        }
        let bytes = encode(s)?;
        let mut fields = Vec::new();
        let mut start = 0;
        let mut from = 0;
        while from <= bytes.len() {
            let Some((lo, hi)) = self.span(fs, &bytes, i, from)? else {
                break;
            };
            if hi == lo {
                from = hi + 1;
                continue;
            }
            fields.push(decode(&bytes[start..lo]));
            start = hi;
            from = hi;
        }
        fields.push(decode(&bytes[start..]));
        Ok(fields)
    }
    pub fn replace(
        &mut self,
        p: &str,
        s: &str,
        r: &str,
        i: bool,
        occurrence: Option<usize>,
        groups: bool,
    ) -> Result<(String, usize), String> {
        let bytes = encode(s)?;
        let mut out = String::new();
        let mut start = 0;
        let mut from = 0;
        let mut count = 0;
        let mut seen = 0;
        let mut regs = Regs::new();
        let mode = if groups { Mode::Caps } else { Mode::Span };
        while from <= bytes.len() && self.matches(p, &bytes, i, from, mode, &mut regs)? {
            let (lo, hi) = (regs[0].0 as usize, regs[0].1 as usize);
            from = if lo == hi { hi + 1 } else { hi };
            if lo == hi && count != 0 && start == lo {
                continue;
            }
            seen += 1;
            if occurrence.is_some_and(|n| n != seen) {
                continue;
            }
            out.push_str(&decode(&bytes[start..lo]));
            let mut chars = r.chars().peekable();
            while let Some(c) = chars.next() {
                match c {
                    '&' => out.push_str(&decode(&bytes[lo..hi])),
                    '\\' if groups => match chars.next() {
                        Some(d @ '0'..='9') => {
                            if let Some(&(a, b)) = regs.get((d as u8 - b'0') as usize)
                                && a >= 0
                            {
                                out.push_str(&decode(&bytes[a as usize..b as usize]));
                            }
                        }
                        other => out.push(other.unwrap_or('\\')),
                    },
                    '\\' if matches!(chars.peek(), Some('&' | '\\')) => {
                        out.push(chars.next().unwrap())
                    }
                    _ => out.push(c),
                }
            }
            count += 1;
            start = hi;
            if occurrence.is_some() {
                break;
            }
        }
        out.push_str(&decode(&bytes[start..]));
        Ok((out, count))
    }
}
