use alloc::{
    boxed::Box,
    rc::Rc,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::{borrow::Borrow, cmp::Ordering, fmt, ops};

#[repr(transparent)]
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct RcStr(Rc<String>);

impl From<String> for RcStr {
    #[inline]
    fn from(s: String) -> Self {
        Self(Rc::new(s))
    }
}

impl From<&str> for RcStr {
    #[inline]
    fn from(s: &str) -> Self {
        Self(Rc::new(String::from(s)))
    }
}

impl From<alloc::borrow::Cow<'_, str>> for RcStr {
    #[inline]
    fn from(s: alloc::borrow::Cow<'_, str>) -> Self {
        Self(Rc::new(s.into_owned()))
    }
}

impl ops::Deref for RcStr {
    type Target = str;
    #[inline]
    fn deref(&self) -> &str {
        self.0.as_str()
    }
}

impl AsRef<str> for RcStr {
    #[inline]
    fn as_ref(&self) -> &str {
        self.0.as_str()
    }
}

impl Borrow<str> for RcStr {
    #[inline]
    fn borrow(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Display for RcStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

const OBJ_INDEX_THRESHOLD: usize = 16;

#[inline]
fn hash_key(s: &str) -> usize {
    let mut h = 0u64;
    let mut b = s.as_bytes();
    while b.len() >= 8 {
        let w = u64::from_le_bytes(b[..8].try_into().unwrap());
        h = (h.rotate_left(5) ^ w).wrapping_mul(0x517c_c1b7_2722_0a95);
        b = &b[8..];
    }
    for &x in b {
        h = (h.rotate_left(5) ^ u64::from(x)).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
    h as usize
}

#[derive(Clone, Debug, Default)]
pub struct ObjMap {
    entries: Vec<(RcStr, V)>,
    index: Option<Vec<u32>>,
}

impl ObjMap {
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            entries: Vec::with_capacity(cap),
            index: None,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn iter(&self) -> core::slice::Iter<'_, (RcStr, V)> {
        self.entries.iter()
    }

    fn rebuild_index(&mut self) {
        if self.entries.len() < OBJ_INDEX_THRESHOLD {
            self.index = None;
            return;
        }
        let cap = (self.entries.len().saturating_mul(2))
            .next_power_of_two()
            .max(32);
        let mask = cap - 1;
        let mut slots = vec![u32::MAX; cap];
        for (idx, (k, _)) in self.entries.iter().enumerate() {
            let mut s = hash_key(k) & mask;
            while slots[s] != u32::MAX {
                s = (s + 1) & mask;
            }
            slots[s] = idx as u32;
        }
        self.index = Some(slots);
    }

    pub fn get(&self, key: &str) -> Option<&V> {
        self.position(key).map(|idx| &self.entries[idx].1)
    }

    pub fn has(&self, key: &str) -> bool {
        self.position(key).is_some()
    }

    pub fn position(&self, key: &str) -> Option<usize> {
        if let Some(slots) = &self.index {
            let mask = slots.len() - 1;
            let mut s = hash_key(key) & mask;
            loop {
                let cur = slots[s];
                if cur == u32::MAX {
                    return None;
                }
                if &*self.entries[cur as usize].0 == key {
                    return Some(cur as usize);
                }
                s = (s + 1) & mask;
            }
        } else {
            self.entries.iter().position(|p| &*p.0 == key)
        }
    }

    pub fn put(&mut self, k: RcStr, v: V) {
        if let Some(pos) = self.position(&k) {
            self.entries[pos].1 = v;
            return;
        }
        let idx = self.entries.len();
        self.entries.push((k, v));
        if let Some(slots) = &mut self.index {
            if (self.entries.len() + 1) * 10 >= slots.len() * 7 {
                self.rebuild_index();
            } else {
                let mask = slots.len() - 1;
                let mut s = hash_key(&self.entries[idx].0) & mask;
                while slots[s] != u32::MAX {
                    s = (s + 1) & mask;
                }
                slots[s] = idx as u32;
            }
        } else if self.entries.len() >= OBJ_INDEX_THRESHOLD {
            self.rebuild_index();
        }
    }

    pub fn get_mut_at(&mut self, idx: usize) -> &mut V {
        &mut self.entries[idx].1
    }

    pub fn remove_at(&mut self, idx: usize) {
        self.entries.remove(idx);
        if self.index.is_some() {
            self.rebuild_index();
        }
    }

    pub fn into_entries(self) -> Vec<(RcStr, V)> {
        self.entries
    }
}

#[derive(Clone, Debug, Default)]
pub enum V {
    #[default]
    Null,
    Bool(bool),
    Num(f64),
    Wide(Box<i128>),
    Str(RcStr),
    Array(Rc<Vec<V>>),
    Object(Rc<ObjMap>),
}
use V::*;

const _: [(); 16 - core::mem::size_of::<V>()] = [];

pub type Res<T = V> = core::result::Result<T, String>;

#[inline]
pub fn err(reason: &str) -> String {
    String::from(reason)
}

impl From<bool> for V {
    fn from(v: bool) -> Self {
        Bool(v)
    }
}
impl From<isize> for V {
    fn from(v: isize) -> Self {
        integer(v as i128)
    }
}
impl From<String> for V {
    fn from(v: String) -> Self {
        Str(v.into())
    }
}
impl From<&str> for V {
    fn from(v: &str) -> Self {
        Str(v.into())
    }
}
impl From<RcStr> for V {
    fn from(v: RcStr) -> Self {
        Str(v)
    }
}
impl FromIterator<V> for V {
    fn from_iter<T: IntoIterator<Item = V>>(it: T) -> Self {
        Array(Rc::new(it.into_iter().collect()))
    }
}

pub fn integer(n: i128) -> V {
    if n.unsigned_abs() >= 1 << 53 {
        Wide(Box::new(n))
    } else {
        Num(n as f64)
    }
}

pub fn number(v: f64) -> Res {
    if v.abs() < (1u64 << 53) as f64 {
        Ok(Num(v))
    } else if v >= i128::MIN as f64 && v < -(i128::MIN as f64) {
        Ok(Wide(Box::new(v as i128)))
    } else {
        Err(err("number outside supported range"))
    }
}

fn wide(a: V, b: V, op: fn(i128, i128) -> Option<i128>) -> Res {
    let exact = |x| match x {
        Wide(i) => Ok(*i),
        Num(n) if n as i128 as f64 == n => Ok(n as i128),
        _ => Err(err("expected integer")),
    };
    op(exact(a)?, exact(b)?)
        .map(integer)
        .ok_or_else(|| err("invalid integer arithmetic"))
}

// ─── Bounded Zero-Copy RFC 8259 JSON Slice Parser & String Escaper ──────────

pub fn fmt_json_str(s: &str, f: &mut dyn fmt::Write) -> fmt::Result {
    f.write_char('"')?;
    for c in s.chars() {
        match c {
            '\\' => f.write_str("\\\\")?,
            '"' => f.write_str("\\\"")?,
            '\u{08}' => f.write_str("\\b")?,
            '\u{0c}' => f.write_str("\\f")?,
            '\n' => f.write_str("\\n")?,
            '\r' => f.write_str("\\r")?,
            '\t' => f.write_str("\\t")?,
            c if (c as u32) < 32 || c == '\u{7f}' => write!(f, "\\u{:04x}", c as u16)?,
            c => f.write_char(c)?,
        }
    }
    f.write_char('"')
}

pub struct JsonLexer<'a> {
    s: &'a [u8],
}

impl<'a> JsonLexer<'a> {
    pub fn new(s: &'a [u8]) -> Self {
        Self { s }
    }

    #[inline]
    pub fn skip_ws(&mut self) -> Option<u8> {
        while let Some(&b) = self.s.first() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.s = &self.s[1..];
            } else {
                return Some(b);
            }
        }
        None
    }

    pub fn next_value(&mut self) -> Res<Option<V>> {
        let Some(_) = self.skip_ws() else {
            return Ok(None);
        };
        self.parse_depth(128).map(Some)
    }

    fn eat(&mut self, b: u8) -> bool {
        if self.s.first() == Some(&b) {
            self.s = &self.s[1..];
            true
        } else {
            false
        }
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        let chunk = self.s.get(..4)?;
        let mut v = 0u16;
        for &b in chunk {
            let d = match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => return None,
            };
            v = (v << 4) | (d as u16);
        }
        self.s = &self.s[4..];
        Some(v)
    }

    pub fn parse_str_raw(&mut self) -> Res<String> {
        if !self.eat(b'"') {
            return Err(err("invalid JSON"));
        }
        let mut out = String::new();
        loop {
            // Fast SWAR scan over unescaped non-control bytes
            let mut i = 0usize;
            while i + 8 <= self.s.len() {
                let w = u64::from_le_bytes(self.s[i..i + 8].try_into().unwrap());
                let xq = w ^ 0x2222_2222_2222_2222;
                let xb = w ^ 0x5c5c_5c5c_5c5c_5c5c;
                let mask = (w.wrapping_sub(0x2020_2020_2020_2020) & !w)
                    | (xq.wrapping_sub(0x0101_0101_0101_0101) & !xq)
                    | (xb.wrapping_sub(0x0101_0101_0101_0101) & !xb);
                if (mask & 0x8080_8080_8080_8080) != 0 {
                    break;
                }
                i += 8;
            }
            while i < self.s.len() && !matches!(self.s[i], b'"' | b'\\' | 0x00..=0x1f) {
                i += 1;
            }
            if i > 0 {
                let run = core::str::from_utf8(&self.s[..i]).map_err(|_| err("invalid UTF-8"))?;
                out.push_str(run);
                self.s = &self.s[i..];
            }
            let Some(&b) = self.s.first() else {
                return Err(err("unterminated JSON string"));
            };
            self.s = &self.s[1..];
            match b {
                b'"' => return Ok(out),
                0x00..=0x1f => return Err(err("unescaped control character in JSON string")),
                b'\\' => {
                    let Some(&esc) = self.s.first() else {
                        return Err(err("unterminated escape"));
                    };
                    self.s = &self.s[1..];
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.parse_hex4().ok_or_else(|| err("bad \\u escape"))?;
                            let cp = if (0xD800..=0xDBFF).contains(&hi) {
                                if !self.s.starts_with(b"\\u") {
                                    return Err(err("unpaired UTF-16 surrogate"));
                                }
                                self.s = &self.s[2..];
                                let lo = self.parse_hex4().ok_or_else(|| err("bad \\u escape"))?;
                                if !(0xDC00..=0xDFFF).contains(&lo) {
                                    return Err(err("invalid low UTF-16 surrogate"));
                                }
                                0x10000 + (((hi as u32 - 0xD800) << 10) | (lo as u32 - 0xDC00))
                            } else if (0xDC00..=0xDFFF).contains(&hi) {
                                return Err(err("unexpected low UTF-16 surrogate"));
                            } else {
                                hi as u32
                            };
                            out.push(char::from_u32(cp).ok_or_else(|| err("invalid Unicode scalar"))?);
                        }
                        _ => return Err(err("invalid JSON string escape")),
                    }
                }
                _ => unreachable!(),
            }
        }
    }

    fn parse_num(&mut self) -> Res<V> {
        let start = self.s;
        let mut i = 0usize;
        if start.get(i) == Some(&b'-') {
            i += 1;
        }
        match start.get(i) {
            Some(b'0') => {
                i += 1;
                if start.get(i).is_some_and(u8::is_ascii_digit) {
                    return Err(err("leading zero in JSON number"));
                }
            }
            Some(b'1'..=b'9') => {
                i += 1;
                while start.get(i).is_some_and(u8::is_ascii_digit) {
                    i += 1;
                }
            }
            _ => return Err(err("invalid JSON number")),
        }
        if start.get(i) == Some(&b'.') {
            i += 1;
            let d0 = i;
            while start.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
            if i == d0 {
                return Err(err("invalid fraction in JSON number"));
            }
        }
        if matches!(start.get(i), Some(b'e' | b'E')) {
            i += 1;
            if matches!(start.get(i), Some(b'+' | b'-')) {
                i += 1;
            }
            let d0 = i;
            while start.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
            if i == d0 {
                return Err(err("invalid exponent in JSON number"));
            }
        }
        let num_s = core::str::from_utf8(&start[..i]).map_err(|_| err("invalid number"))?;
        self.s = &start[i..];
        V::from_num(num_s)
    }

    fn parse_depth(&mut self, depth: usize) -> Res<V> {
        let d = depth
            .checked_sub(1)
            .ok_or_else(|| err("invalid JSON or nesting exceeds 128"))?;
        let b = self.skip_ws().ok_or_else(|| err("expected JSON"))?;
        match b {
            b'n' if self.s.starts_with(b"null") => {
                self.s = &self.s[4..];
                Ok(Null)
            }
            b't' if self.s.starts_with(b"true") => {
                self.s = &self.s[4..];
                Ok(Bool(true))
            }
            b'f' if self.s.starts_with(b"false") => {
                self.s = &self.s[5..];
                Ok(Bool(false))
            }
            b'0'..=b'9' | b'-' => self.parse_num(),
            b'"' => self.parse_str_raw().map(|s| Str(RcStr::from(s))),
            b'[' => {
                self.s = &self.s[1..];
                let mut arr = Vec::new();
                if self.skip_ws() == Some(b']') {
                    self.s = &self.s[1..];
                    return Ok(Array(Rc::new(arr)));
                }
                loop {
                    arr.push(self.parse_depth(d)?);
                    match self.skip_ws() {
                        Some(b',') => self.s = &self.s[1..],
                        Some(b']') => {
                            self.s = &self.s[1..];
                            return Ok(Array(Rc::new(arr)));
                        }
                        _ => return Err(err("invalid JSON array")),
                    }
                }
            }
            b'{' => {
                self.s = &self.s[1..];
                let mut obj = ObjMap::default();
                if self.skip_ws() == Some(b'}') {
                    self.s = &self.s[1..];
                    return Ok(Object(Rc::new(obj)));
                }
                loop {
                    if self.skip_ws() != Some(b'"') {
                        return Err(err("expected JSON object key"));
                    }
                    let key = self.parse_str_raw()?;
                    if self.skip_ws() != Some(b':') {
                        return Err(err("expected ':' in JSON object"));
                    }
                    self.s = &self.s[1..];
                    let val = self.parse_depth(d)?;
                    obj.put(RcStr::from(key), val);
                    match self.skip_ws() {
                        Some(b',') => self.s = &self.s[1..],
                        Some(b'}') => {
                            self.s = &self.s[1..];
                            return Ok(Object(Rc::new(obj)));
                        }
                        _ => return Err(err("invalid JSON object")),
                    }
                }
            }
            _ => Err(err("invalid JSON")),
        }
    }
}

pub fn parse_single(data: &[u8]) -> Res<V> {
    let mut lex = JsonLexer::new(data);
    let v = lex.next_value()?.ok_or_else(|| err("expected JSON"))?;
    if lex.skip_ws().is_some() {
        return Err(err("unexpected trailing input"));
    }
    Ok(v)
}

// ─── Value Algebra & Lens Primitives ────────────────────────────────────────

impl V {
    fn rank(&self) -> usize {
        match self {
            Null => 0,
            Bool(_) => 1,
            Num(_) | Wide(_) => 2,
            Str(_) => 3,
            Array(_) => 4,
            Object(_) => 5,
        }
    }

    pub fn kind(&self) -> V {
        Str(RcStr::from(
            ["null", "boolean", "number", "string", "array", "object"][self.rank()],
        ))
    }

    pub fn length(self) -> Res {
        Ok(match self {
            Null => Num(0.),
            Num(n) => Num(n.abs()),
            Wide(n) => integer(
                n.checked_abs()
                    .ok_or_else(|| err("absolute value overflow"))?,
            ),
            Str(s) => Num(s.chars().count() as f64),
            Array(a) => Num(a.len() as f64),
            Object(o) => Num(o.len() as f64),
            _ => return Err(err("boolean has no length")),
        })
    }

    pub fn sorted(self, unique: bool) -> Res {
        let Array(a) = self else {
            return Err(err("expected array"));
        };
        let mut a = Rc::unwrap_or_clone(a);
        a.sort();
        if unique {
            a.dedup();
        }
        Ok(Array(Rc::new(a)))
    }

    pub fn int(&self) -> Res<isize> {
        match self {
            Num(n) if *n == (*n as isize) as f64 => Ok(*n as isize),
            Wide(n) => Ok((**n).clamp(isize::MIN as i128, isize::MAX as i128) as isize),
            _ => Err(err("expected integer")),
        }
    }

    pub fn from_num(n: &str) -> Res {
        if n != "-0"
            && n.strip_prefix('-')
                .unwrap_or(n)
                .bytes()
                .all(|c| c.is_ascii_digit())
        {
            return n
                .parse()
                .map(integer)
                .map_err(|_| err("integer outside signed 128-bit range"));
        }
        number(n.parse().map_err(|_| err("invalid number"))?)
    }

    pub fn as_bool(&self) -> bool {
        !matches!(self, Null | Bool(false))
    }

    pub fn into_string(self) -> String {
        match self {
            Str(s) => String::from(&*s),
            other => other.to_string(),
        }
    }

    pub fn key_values(self) -> Res<Vec<(V, V)>> {
        match self {
            Array(a) => Ok(Rc::unwrap_or_clone(a)
                .into_iter()
                .enumerate()
                .map(|(i, v)| (Num(i as f64), v))
                .collect()),
            Object(o) => Ok(Rc::unwrap_or_clone(o)
                .into_entries()
                .into_iter()
                .map(|(k, v)| (Str(k), v))
                .collect()),
            _ => Err(err("expected array or object")),
        }
    }

    pub fn values_vec(self) -> Res<Vec<V>> {
        match self {
            Array(a) => Ok(Rc::unwrap_or_clone(a)),
            Object(o) => Ok(Rc::unwrap_or_clone(o)
                .into_entries()
                .into_iter()
                .map(|(_, v)| v)
                .collect()),
            _ => Err(err("expected array or object")),
        }
    }

    pub fn index(&self, i: &Self) -> Res {
        Ok(match (self, i) {
            (Null, Str(_) | Num(_) | Wide(_)) => Null,
            (Array(a), Num(_) | Wide(_)) => position(i.int()?, a.len())
                .and_then(|j| a.get(j))
                .cloned()
                .unwrap_or_default(),
            (Object(o), Str(k)) => o.get(k).cloned().unwrap_or_default(),
            _ => return Err(err("incompatible index")),
        })
    }

    pub fn slice(&self, start: Option<&Self>, end: Option<&Self>) -> Res {
        Ok(match self {
            Null => Null,
            Str(s) => {
                let r = bounds(start, end, s.chars().count())?;
                V::from(s.chars().skip(r.start).take(r.len()).collect::<String>())
            }
            Array(a) => a[bounds(start, end, a.len())?].iter().cloned().collect(),
            _ => return Err(err("expected string or array")),
        })
    }

    pub fn update_values<E>(
        self,
        optional: bool,
        f: &mut dyn FnMut(Self) -> core::result::Result<Option<Self>, E>,
    ) -> core::result::Result<Self, E>
    where
        E: From<String>,
    {
        match self {
            Array(a) => {
                let mut out = Vec::with_capacity(a.len());
                for v in Rc::unwrap_or_clone(a) {
                    if let Some(nv) = f(v)? {
                        out.push(nv);
                    }
                }
                Ok(Array(Rc::new(out)))
            }
            Object(o) => {
                let entries = Rc::unwrap_or_clone(o).into_entries();
                let mut out = ObjMap::with_capacity(entries.len());
                for (k, v) in entries {
                    if let Some(nv) = f(v)? {
                        out.put(k, nv);
                    }
                }
                Ok(Object(Rc::new(out)))
            }
            x if optional => Ok(x),
            _ => Err(E::from(err("expected array or object"))),
        }
    }

    pub fn update_index<E>(
        mut self,
        i: &Self,
        optional: bool,
        f: &mut dyn FnMut(Self) -> core::result::Result<Option<Self>, E>,
    ) -> core::result::Result<Self, E>
    where
        E: From<String>,
    {
        if self == Null {
            self = match i {
                Str(_) => Object(Default::default()),
                Num(_) | Wide(_) => Array(Default::default()),
                _ => Null,
            };
        }
        match (&mut self, i) {
            (Object(o), Str(k)) => {
                let pairs = Rc::make_mut(o);
                if let Some(j) = pairs.position(k) {
                    let cur = core::mem::take(pairs.get_mut_at(j));
                    match f(cur)? {
                        Some(v) => *pairs.get_mut_at(j) = v,
                        None => pairs.remove_at(j),
                    }
                } else if let Some(v) = f(Null)? {
                    pairs.put(k.clone(), v);
                }
            }
            (Array(a), Num(_) | Wide(_)) => {
                let v = Rc::make_mut(a);
                let idx = match i.int() {
                    Ok(n) => n,
                    Err(e) => return if optional { Ok(self) } else { Err(E::from(e)) },
                };
                let Some(j) = position(idx, v.len()).filter(|&j| j < 1 << 20) else {
                    return if optional {
                        Ok(self)
                    } else {
                        Err(E::from(err("array index out of range")))
                    };
                };
                match f(v.get(j).cloned().unwrap_or_default())? {
                    Some(x) => {
                        if v.len() <= j {
                            v.resize(j + 1, Null);
                        }
                        v[j] = x;
                    }
                    None if j < v.len() => {
                        v.remove(j);
                    }
                    _ => {}
                }
            }
            _ if optional => return Ok(self),
            _ => return Err(E::from(err("invalid update index"))),
        }
        Ok(self)
    }

    pub fn update_slice<E>(
        self,
        start: Option<&Self>,
        end: Option<&Self>,
        optional: bool,
        f: &mut dyn FnMut(Self) -> core::result::Result<Option<Self>, E>,
    ) -> core::result::Result<Self, E>
    where
        E: From<String>,
    {
        let Array(mut a) = self else {
            return if optional {
                Ok(self)
            } else {
                Err(E::from(err("expected array")))
            };
        };
        let range = match bounds(start, end, a.len()) {
            Ok(r) => r,
            Err(e) => return if optional { Ok(Array(a)) } else { Err(E::from(e)) },
        };
        let result = f(a[range.clone()].iter().cloned().collect())?;
        let replacement = match result {
            Some(Array(x)) => Rc::unwrap_or_clone(x),
            None => vec![],
            _ => return Err(E::from(err("expected array replacement"))),
        };
        Rc::make_mut(&mut a).splice(range, replacement);
        Ok(Array(a))
    }

    pub fn render(
        &self,
        out: &mut dyn fmt::Write,
        pretty: bool,
        sorted: bool,
        depth: usize,
    ) -> fmt::Result {
        let indent = |out: &mut dyn fmt::Write, n| {
            if pretty {
                write!(out, "\n{:width$}", "", width = n * 2)
            } else {
                Ok(())
            }
        };
        match self {
            Null => out.write_str("null"),
            Bool(b) => out.write_str(if *b { "true" } else { "false" }),
            Num(n) => write!(out, "{n}"),
            Wide(n) => write!(out, "{n}"),
            Str(s) => fmt_json_str(s.as_ref(), out),
            Array(a) => {
                out.write_char('[')?;
                for (i, v) in a.iter().enumerate() {
                    if i > 0 {
                        out.write_char(',')?;
                    }
                    indent(out, depth + 1)?;
                    v.render(out, pretty, sorted, depth + 1)?;
                }
                if !a.is_empty() {
                    indent(out, depth)?;
                }
                out.write_char(']')
            }
            Object(o) => {
                out.write_char('{')?;
                let sep = if pretty { ": " } else { ":" };
                if sorted && o.len() > 1 {
                    let mut order: Vec<_> = o.iter().collect();
                    order.sort_unstable_by_key(|p| &*p.0);
                    for (i, (key, value)) in order.into_iter().enumerate() {
                        if i > 0 {
                            out.write_char(',')?;
                        }
                        indent(out, depth + 1)?;
                        fmt_json_str(key, out)?;
                        out.write_str(sep)?;
                        value.render(out, pretty, sorted, depth + 1)?;
                    }
                } else {
                    for (i, (key, value)) in o.iter().enumerate() {
                        if i > 0 {
                            out.write_char(',')?;
                        }
                        indent(out, depth + 1)?;
                        fmt_json_str(key, out)?;
                        out.write_str(sep)?;
                        value.render(out, pretty, sorted, depth + 1)?;
                    }
                }
                if o.len() > 0 {
                    indent(out, depth)?;
                }
                out.write_char('}')
            }
        }
    }
}

pub fn range_obj(start: Option<V>, end: Option<V>) -> V {
    let mut m = ObjMap::with_capacity(2);
    for (k, v) in [("start", start), ("end", end)] {
        if let Some(val) = v {
            m.put(RcStr::from(k), val);
        }
    }
    Object(Rc::new(m))
}

fn position(i: isize, len: usize) -> Option<usize> {
    if i < 0 {
        len.checked_add_signed(i)
    } else {
        Some(i as usize)
    }
}

fn bounds(start: Option<&V>, end: Option<&V>, len: usize) -> Res<ops::Range<usize>> {
    let at = |i: &V| Ok::<_, String>(position(i.int()?, len).unwrap_or(0).min(len));
    let a = start.map(at).transpose()?.unwrap_or(0);
    Ok(a..end.map(at).transpose()?.unwrap_or(len).max(a))
}

impl fmt::Display for V {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.render(f, false, false, 0)
    }
}

impl Ord for V {
    fn cmp(&self, r: &Self) -> Ordering {
        match (self, r) {
            (Bool(x), Bool(y)) => x.cmp(y),
            (Wide(x), Wide(y)) => (**x).cmp(&**y),
            (Wide(x), Num(_)) => (**x).cmp(&0),
            (Num(_), Wide(y)) => 0.cmp(&**y),
            (Num(x), Num(y)) => x.partial_cmp(y).unwrap_or(Ordering::Equal),
            (Str(x), Str(y)) => x.cmp(y),
            (Array(x), Array(y)) => x.cmp(y),
            (Object(x), Object(y)) => {
                let mut a: Vec<_> = x.iter().collect();
                let mut b: Vec<_> = y.iter().collect();
                a.sort_unstable();
                b.sort_unstable();
                a.iter()
                    .map(|p| &p.0)
                    .cmp(b.iter().map(|p| &p.0))
                    .then_with(|| a.cmp(&b))
            }
            _ => self.rank().cmp(&r.rank()),
        }
    }
}

impl PartialOrd for V {
    fn partial_cmp(&self, r: &Self) -> Option<Ordering> {
        Some(self.cmp(r))
    }
}

impl PartialEq for V {
    fn eq(&self, r: &Self) -> bool {
        match (self, r) {
            (Null, Null) => true,
            (Bool(x), Bool(y)) => x == y,
            (Wide(x), Wide(y)) => **x == **y,
            (Num(x), Num(y)) => x.partial_cmp(y).unwrap_or(Ordering::Equal).is_eq(),
            (Str(x), Str(y)) => x == y,
            (Array(x), Array(y)) => Rc::ptr_eq(x, y) || x == y,
            (Object(x), Object(y)) => {
                Rc::ptr_eq(x, y)
                    || (x.len() == y.len() && x.iter().all(|(k, v)| y.get(k) == Some(v)))
            }
            _ => false,
        }
    }
}
impl Eq for V {}

impl ops::Add for V {
    type Output = Res;
    fn add(self, r: Self) -> Res {
        Ok(match (self, r) {
            (Null, x) | (x, Null) => x,
            (a @ Wide(_), b) | (a, b @ Wide(_)) => wide(a, b, i128::checked_add)?,
            (Num(x), Num(y)) if x as i128 as f64 == x && y as i128 as f64 == y => {
                integer(x as i128 + y as i128)
            }
            (Num(x), Num(y)) => number(x + y)?,
            (Str(x), Str(y)) => V::from([&*x, &*y].concat()),
            (Array(x), Array(y)) => Rc::unwrap_or_clone(x)
                .into_iter()
                .chain(Rc::unwrap_or_clone(y))
                .collect(),
            (Object(mut x), Object(y)) => {
                let x_mut = Rc::make_mut(&mut x);
                for (k, v) in Rc::unwrap_or_clone(y).into_entries() {
                    x_mut.put(k, v);
                }
                Object(x)
            }
            _ => return Err(err("incompatible addition")),
        })
    }
}

impl ops::Sub for V {
    type Output = Res;
    fn sub(self, r: Self) -> Res {
        match (self, r) {
            (a @ Wide(_), b) | (a, b @ Wide(_)) => wide(a, b, i128::checked_sub),
            (Num(x), Num(y)) if x as i128 as f64 == x && y as i128 as f64 == y => {
                Ok(integer(x as i128 - y as i128))
            }
            (Num(x), Num(y)) => number(x - y),
            (Array(mut x), Array(y)) => {
                Rc::make_mut(&mut x).retain(|i| !y.contains(i));
                Ok(Array(x))
            }
            _ => Err(err("incompatible subtraction")),
        }
    }
}

impl ops::Neg for V {
    type Output = Res;
    fn neg(self) -> Res {
        if let Wide(n) = self {
            n.checked_neg()
                .map(integer)
                .ok_or_else(|| err("negation overflow"))
        } else if let Num(n) = self {
            Ok(Num(-n))
        } else {
            Err(err("expected number"))
        }
    }
}

impl ops::Mul for V {
    type Output = Res;
    fn mul(self, r: Self) -> Res {
        match (self, r) {
            (a @ Wide(_), b) | (a, b @ Wide(_)) => wide(a, b, i128::checked_mul),
            (Num(x), Num(y)) if x as i128 as f64 == x && y as i128 as f64 == y => {
                Ok(integer(x as i128 * y as i128))
            }
            (Num(x), Num(y)) => number(x * y),
            (Str(s), Num(n)) | (Num(n), Str(s))
                if n >= 0. && n <= 16777216. && s.len().saturating_mul(n as usize) <= 16 << 20 =>
            {
                Ok(V::from(s.repeat(n as usize)))
            }
            (Object(mut x), Object(y)) => {
                let x0 = Rc::make_mut(&mut x);
                for (k, v) in Rc::unwrap_or_clone(y).into_entries() {
                    if let Some(pos) = x0.position(&k) {
                        let old = x0.get_mut_at(pos);
                        *old = if matches!((&*old, &v), (Object(_), Object(_))) {
                            (core::mem::take(old) * v)?
                        } else {
                            v
                        };
                    } else {
                        x0.put(k, v);
                    }
                }
                Ok(Object(x))
            }
            _ => Err(err("invalid product")),
        }
    }
}

impl ops::Div for V {
    type Output = Res;
    fn div(self, r: Self) -> Res {
        match (self, r) {
            (Num(x), Num(y)) if y != 0. => number(x / y),
            (Wide(x), Wide(y)) if *y != 0 => number((*x as f64) / (*y as f64)),
            (Wide(x), Num(y)) if y != 0. => number((*x as f64) / y),
            (Num(x), Wide(y)) if *y != 0 => number(x / (*y as f64)),
            (Str(s), Str(d)) if !d.is_empty() => {
                Ok(s.split(&*d).map(|p| Str(RcStr::from(p))).collect())
            }
            _ => Err(err("invalid division")),
        }
    }
}

impl ops::Rem for V {
    type Output = Res;
    fn rem(self, r: Self) -> Res {
        wide(self, r, i128::checked_rem)
    }
}
