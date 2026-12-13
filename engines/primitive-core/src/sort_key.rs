// SPDX-License-Identifier: GPL-3.0-or-later
use alloc::{string::String, vec::Vec};
use core::cmp::Ordering;

#[derive(Default)]
pub struct Order {
    keys: Vec<KeyField>,
    global: KeyOpts,
    sep: Option<u8>,
    pub stable: bool,
    pub unique: bool,
}
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct KeyOpts {
    ignore_blanks_start: bool,
    ignore_blanks_end: bool,
    numeric: bool,
    version: bool,
    reverse: bool,
    fold: bool,
    dictionary: bool,
    printable: bool,
}
impl KeyOpts {
    fn flag(&mut self, flag: u8, start: bool, end: bool) -> Result<(), String> {
        match flag {
            b'b' => {
                self.ignore_blanks_start |= start;
                self.ignore_blanks_end |= end;
            }
            b'n' => self.numeric = true,
            b'V' => self.version = true,
            b'r' => self.reverse = true,
            b'f' => self.fold = true,
            b'd' => self.dictionary = true,
            b'i' => self.printable = true,
            _ => return Err("sort: unsupported key modifier".into()),
        }
        if self.numeric && self.version {
            return Err("sort: incompatible key modes".into());
        }
        Ok(())
    }
    fn compare(&self, a: &[u8], b: &[u8]) -> Ordering {
        let ord = if self.numeric {
            numeric(a, b)
        } else if self.version {
            filevercmp(a, b)
        } else if self.fold || self.dictionary || self.printable {
            let transform = |c: u8| {
                if (self.dictionary && !(c.is_ascii_alphanumeric() || is_blank(c)))
                    || (!self.dictionary && self.printable && !(32..=126).contains(&c))
                {
                    None
                } else {
                    Some(if self.fold { c.to_ascii_uppercase() } else { c })
                }
            };
            a.iter()
                .copied()
                .filter_map(transform)
                .cmp(b.iter().copied().filter_map(transform))
        } else {
            a.cmp(b)
        };
        if self.reverse { ord.reverse() } else { ord }
    }
}

fn is_blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}
fn unblank(s: &[u8]) -> &[u8] {
    &s[s.iter().position(|&b| !is_blank(b)).unwrap_or(s.len())..]
}

fn numeric(a: &[u8], b: &[u8]) -> Ordering {
    fn parts(raw: &[u8]) -> (bool, &[u8], &[u8]) {
        let s = unblank(raw);
        let digits = s.strip_prefix(b"-").unwrap_or(s);
        let end = digits
            .iter()
            .position(|b| !b.is_ascii_digit())
            .unwrap_or(digits.len());
        let integer = &digits[..end];
        let integer = &integer[integer
            .iter()
            .position(|&b| b != b'0')
            .unwrap_or(integer.len())..];
        let rest = digits[end..].strip_prefix(b".").unwrap_or_default();
        let frac = &rest[..rest
            .iter()
            .position(|b| !b.is_ascii_digit())
            .unwrap_or(rest.len())];
        let frac = &frac[..frac.iter().rposition(|&b| b != b'0').map_or(0, |i| i + 1)];
        (
            s.starts_with(b"-") && !(integer.is_empty() && frac.is_empty()),
            integer,
            frac,
        )
    }
    let (an, ai, af) = parts(a);
    let (bn, bi, bf) = parts(b);
    if an != bn {
        return bn.cmp(&an);
    }
    let ord = ai
        .len()
        .cmp(&bi.len())
        .then_with(|| ai.cmp(bi))
        .then_with(|| af.cmp(bf));
    if an { ord.reverse() } else { ord }
}
struct KeyField {
    sword: usize,
    schar: usize,
    eword: Option<usize>,
    echar: usize,
    opts: KeyOpts,
}
fn position(raw: &mut &[u8]) -> Result<usize, String> {
    let n = raw
        .iter()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(raw.len());
    if n == 0 {
        return Err("sort: missing key position".into());
    }
    let v = raw[..n]
        .iter()
        .try_fold(0usize, |n, b| {
            n.checked_mul(10)?.checked_add((b - b'0') as usize)
        })
        .ok_or("sort: key position overflow")?;
    *raw = &raw[n..];
    Ok(v)
}
fn field(raw: &[u8]) -> Result<KeyField, String> {
    let mut parts = raw.splitn(2, |&b| b == b',');
    let mut opts = KeyOpts::default();
    let mut parse = |mut s: &[u8], start: bool| -> Result<(usize, usize), String> {
        let word = position(&mut s)?
            .checked_sub(1)
            .ok_or("sort: field numbers start at 1")?;
        let offset = if let Some(after) = s.strip_prefix(b".") {
            s = after;
            let n = position(&mut s)?;
            if start {
                n.checked_sub(1).ok_or("sort: start column begins at 1")?
            } else {
                n
            }
        } else {
            0
        };
        for &k in s {
            opts.flag(k, start, !start)?;
        }
        Ok((word, offset))
    };
    let (sword, schar) = parse(parts.next().unwrap_or_default(), true)?;
    let end = parts.next().map(|s| parse(s, false)).transpose()?;
    Ok(KeyField {
        sword,
        schar,
        eword: end.map(|v| v.0),
        echar: end.map_or(0, |v| v.1),
        opts,
    })
}
fn find_field_bounds(line: &[u8], tab: Option<u8>, kf: &KeyField) -> (usize, usize) {
    let mut i = 0usize;
    let mut beg = 0usize;
    if kf.sword != usize::MAX {
        if let Some(sep) = tab {
            let mut rem = kf.sword;
            while i < line.len() && rem > 0 {
                if let Some(rel) = line[i..].iter().position(|&b| b == sep) {
                    i += rel + 1;
                    rem -= 1;
                } else {
                    i = line.len();
                    break;
                }
            }
            beg = i;
        } else {
            let mut rem = kf.sword;
            while i < line.len() && rem > 0 {
                while i < line.len() && is_blank(line[i]) {
                    i += 1;
                }
                while i < line.len() && !is_blank(line[i]) {
                    i += 1;
                }
                rem -= 1;
            }
            beg = i;
        }
    }
    if kf.opts.ignore_blanks_start {
        while beg < line.len() && is_blank(line[beg]) {
            beg += 1;
        }
    }
    beg = beg.saturating_add(kf.schar).min(line.len());

    let lim = match kf.eword {
        None => line.len(),
        Some(ew) => {
            let mut p = 0usize;
            if let Some(sep) = tab {
                let mut rem = ew;
                while p < line.len() && rem > 0 {
                    if let Some(rel) = line[p..].iter().position(|&b| b == sep) {
                        p += rel + 1;
                        rem -= 1;
                    } else {
                        p = line.len();
                        break;
                    }
                }
                if kf.echar == 0 {
                    if p < line.len() {
                        if let Some(rel) = line[p..].iter().position(|&b| b == sep) {
                            p += rel;
                        } else {
                            p = line.len();
                        }
                    }
                    p
                } else {
                    if kf.opts.ignore_blanks_end {
                        while p < line.len() && is_blank(line[p]) {
                            p += 1;
                        }
                    }
                    p.saturating_add(kf.echar).min(line.len())
                }
            } else {
                let mut rem = ew;
                while p < line.len() && rem > 0 {
                    while p < line.len() && is_blank(line[p]) {
                        p += 1;
                    }
                    while p < line.len() && !is_blank(line[p]) {
                        p += 1;
                    }
                    rem -= 1;
                }
                if kf.echar == 0 {
                    while p < line.len() && is_blank(line[p]) {
                        p += 1;
                    }
                    while p < line.len() && !is_blank(line[p]) {
                        p += 1;
                    }
                    p
                } else {
                    if kf.opts.ignore_blanks_end {
                        while p < line.len() && is_blank(line[p]) {
                            p += 1;
                        }
                    }
                    p.saturating_add(kf.echar).min(line.len())
                }
            }
        }
    };
    if beg >= lim { (beg, beg) } else { (beg, lim) }
}
fn file_prefixlen(s: &[u8]) -> usize {
    let n = s.len();
    let mut prefixlen = 0usize;
    let mut i = 0usize;
    while i < n {
        i += 1;
        prefixlen = i;
        while i + 1 < n && s[i] == b'.' && (s[i + 1].is_ascii_alphabetic() || s[i + 1] == b'~') {
            i += 2;
            while i < n && (s[i].is_ascii_alphanumeric() || s[i] == b'~') {
                i += 1;
            }
        }
    }
    prefixlen
}
fn verrevcmp(s1: &[u8], s2: &[u8]) -> Ordering {
    let order_val = |s: &[u8], pos: usize| -> i32 {
        if pos == s.len() {
            return -1;
        }
        let c = s[pos];
        if c.is_ascii_digit() {
            0
        } else if c.is_ascii_alphabetic() {
            i32::from(c)
        } else if c == b'~' {
            -2
        } else {
            i32::from(c) + 256
        }
    };

    let mut s1_pos = 0usize;
    let mut s2_pos = 0usize;
    while s1_pos < s1.len() || s2_pos < s2.len() {
        let mut first_diff: Option<Ordering> = None;
        while (s1_pos < s1.len() && !s1[s1_pos].is_ascii_digit())
            || (s2_pos < s2.len() && !s2[s2_pos].is_ascii_digit())
        {
            let o1 = order_val(s1, s1_pos);
            let o2 = order_val(s2, s2_pos);
            if o1 != o2 {
                return o1.cmp(&o2);
            }
            s1_pos += 1;
            s2_pos += 1;
        }
        while s1_pos < s1.len() && s1[s1_pos] == b'0' {
            s1_pos += 1;
        }
        while s2_pos < s2.len() && s2[s2_pos] == b'0' {
            s2_pos += 1;
        }
        while s1_pos < s1.len()
            && s2_pos < s2.len()
            && s1[s1_pos].is_ascii_digit()
            && s2[s2_pos].is_ascii_digit()
        {
            if first_diff.is_none() && s1[s1_pos] != s2[s2_pos] {
                first_diff = Some(s1[s1_pos].cmp(&s2[s2_pos]));
            }
            s1_pos += 1;
            s2_pos += 1;
        }
        if s1_pos < s1.len() && s1[s1_pos].is_ascii_digit() {
            return Ordering::Greater;
        }
        if s2_pos < s2.len() && s2[s2_pos].is_ascii_digit() {
            return Ordering::Less;
        }
        if let Some(d) = first_diff {
            return d;
        }
    }
    Ordering::Equal
}
pub fn filevercmp(a: &[u8], b: &[u8]) -> Ordering {
    if a.is_empty() {
        return if b.is_empty() {
            Ordering::Equal
        } else {
            Ordering::Less
        };
    }
    if b.is_empty() {
        return Ordering::Greater;
    }
    if a[0] == b'.' {
        if b[0] != b'.' {
            return Ordering::Less;
        }
        if a == b"." {
            return if b == b"." {
                Ordering::Equal
            } else {
                Ordering::Less
            };
        }
        if b == b"." {
            return Ordering::Greater;
        }
        if a == b".." {
            return if b == b".." {
                Ordering::Equal
            } else {
                Ordering::Less
            };
        }
        if b == b".." {
            return Ordering::Greater;
        }
    } else if b[0] == b'.' {
        return Ordering::Greater;
    }

    let apref = file_prefixlen(a);
    let bpref = file_prefixlen(b);
    let one_pass_only = apref == a.len() && bpref == b.len();
    let res = verrevcmp(&a[..apref], &b[..bpref]);
    if res != Ordering::Equal || one_pass_only {
        res
    } else {
        verrevcmp(a, b)
    }
}
impl Order {
    pub fn new(flags: &[u8], args: &[(u8, &[u8])]) -> Result<Self, String> {
        let mut order = Self {
            stable: flags.contains(&b's'),
            unique: flags.contains(&b'u'),
            ..Default::default()
        };
        for &f in flags {
            if b"bnVrfdi".contains(&f) {
                order.global.flag(f, true, true)?;
            }
        }
        for &(key, v) in args {
            if key == b'k' {
                let mut k = field(v)?;
                if k.opts == KeyOpts::default() {
                    k.opts = order.global;
                }
                order.keys.push(k);
            }
            if key == b't' {
                let sep = match v {
                    [b] => *b,
                    b"\\0" => 0,
                    _ => return Err("sort: expected a one-byte separator".into()),
                };
                if order.sep.is_some_and(|s| s != sep) {
                    return Err("sort: conflicting field separators".into());
                }
                order.sep = Some(sep);
            }
        }
        Ok(order)
    }
    #[inline]
    pub fn has_fast_prefix(&self) -> bool {
        self.keys.is_empty() && !self.global.numeric && !self.global.version
    }

    #[inline]
    pub fn prefix_key(&self, a: &[u8]) -> u64 {
        let ka = if self.global.ignore_blanks_start {
            unblank(a)
        } else {
            a
        };
        let mut buf = [0u8; 8];
        if self.global.fold || self.global.dictionary || self.global.printable {
            let mut n = 0usize;
            for &c in ka {
                if (self.global.dictionary && !(c.is_ascii_alphanumeric() || is_blank(c)))
                    || (!self.global.dictionary && self.global.printable && !(32..=126).contains(&c))
                {
                    continue;
                }
                buf[n] = if self.global.fold {
                    c.to_ascii_uppercase()
                } else {
                    c
                };
                n += 1;
                if n == 8 {
                    break;
                }
            }
        } else {
            let take = ka.len().min(8);
            buf[..take].copy_from_slice(&ka[..take]);
        }
        let w = u64::from_be_bytes(buf);
        if self.global.reverse { !w } else { w }
    }

    #[inline]
    pub fn compare_prefixed(
        &self,
        a: &[u8],
        pa: u64,
        b: &[u8],
        pb: u64,
        fast_prefix: bool,
    ) -> Ordering {
        if fast_prefix && pa != pb {
            return pa.cmp(&pb);
        }
        self.compare(a, b)
    }

    pub fn compare(&self, a: &[u8], b: &[u8]) -> Ordering {
        let mut ord = Ordering::Equal;
        if self.keys.is_empty() {
            let (ka, kb) = if self.global.ignore_blanks_start {
                (unblank(a), unblank(b))
            } else {
                (a, b)
            };
            ord = self.global.compare(ka, kb);
        } else {
            for key in &self.keys {
                let (lo, hi) = find_field_bounds(a, self.sep, key);
                let (l, h) = find_field_bounds(b, self.sep, key);
                ord = key.opts.compare(&a[lo..hi], &b[l..h]);
                if ord != Ordering::Equal {
                    break;
                }
            }
        }
        if ord == Ordering::Equal && !self.stable && !self.unique {
            ord = if self.global.reverse {
                b.cmp(a)
            } else {
                a.cmp(b)
            };
        }
        ord
    }
}
