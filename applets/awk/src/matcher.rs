use crate::io::{decode, encode};
use alloc::{
    boxed::Box,
    collections::BTreeMap,
    string::{String, ToString},
    vec::Vec,
};
use rustbox_sedes::{
    parse,
    regex::{Mode, Occ, Regex, Regs},
};

#[derive(Default)]
pub struct Matcher {
    cache: BTreeMap<(bool, String), Box<Regex>>,
    occ: Option<Occ>,
}
impl Matcher {
    fn span(
        &mut self,
        pattern: &str,
        buf: &[u8],
        icase: bool,
        from: usize,
    ) -> Result<Option<(usize, usize)>, String> {
        let key = (icase, pattern.into());
        if !self.cache.contains_key(&key) {
            if self.cache.len() >= 128 {
                self.cache.clear()
            }
            let raw = encode(pattern)?;
            let mut source = Vec::with_capacity(raw.len());
            let mut bytes = raw.into_iter();
            while let Some(b) = bytes.next() {
                if b != b'\\' {
                    source.push(b);
                    continue;
                }
                match bytes.next() {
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
            let ast = parse::parse_awk(&source, icase)?;
            self.cache
                .insert(key.clone(), Box::new(Regex::new(ast, false, icase)));
        }
        let occ = self.occ.get_or_insert_with(Occ::new);
        occ.changed();
        let mut regs = Regs::new();
        Ok(self
            .cache
            .get_mut(&key)
            .unwrap()
            .exec(buf, from, Mode::Span, &mut regs, occ)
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
        all: bool,
    ) -> Result<(String, usize), String> {
        let bytes = encode(s)?;
        let mut out = String::new();
        let mut start = 0;
        let mut from = 0;
        let mut count = 0;
        while from <= bytes.len() {
            let Some((lo, hi)) = self.span(p, &bytes, i, from)? else {
                break;
            };
            if lo == hi && count > 0 && lo == start {
                from = hi + 1;
                continue;
            }
            out.push_str(&decode(&bytes[start..lo]));
            let mut chars = r.chars().peekable();
            while let Some(c) = chars.next() {
                match c {
                    '&' => out.push_str(&decode(&bytes[lo..hi])),
                    '\\' if matches!(chars.peek(), Some('&' | '\\')) => {
                        out.push(chars.next().unwrap())
                    }
                    _ => out.push(c),
                }
            }
            count += 1;
            start = hi;
            from = if lo == hi { hi + 1 } else { hi };
            if !all {
                break;
            }
        }
        out.push_str(&decode(&bytes[start..]));
        Ok((out, count))
    }
}
