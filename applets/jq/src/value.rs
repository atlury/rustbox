use alloc::{
    boxed::Box,
    collections::BTreeMap,
    rc::Rc,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::{borrow::Borrow, cmp::Ordering, fmt, ops};
use hifijson::{
    Expect, SliceLexer,
    num::LexWrite as _,
    str::LexAlloc as _,
    token::Lex as _,
};
use jaq_core::{Error, ValR, ValT, ValX, path::Opt, val::Range};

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

#[derive(Clone, Debug, Default)]
pub struct ObjMap {
    entries: Vec<(RcStr, V)>,
    index: Option<BTreeMap<RcStr, usize>>,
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

    fn ensure_index(&mut self) {
        if self.index.is_none() && self.entries.len() >= OBJ_INDEX_THRESHOLD {
            let mut map = BTreeMap::new();
            for (idx, (k, _)) in self.entries.iter().enumerate() {
                map.insert(k.clone(), idx);
            }
            self.index = Some(map);
        }
    }

    fn rebuild_index_if_present(&mut self) {
        if self.entries.len() < OBJ_INDEX_THRESHOLD {
            self.index = None;
        } else if let Some(map) = &mut self.index {
            map.clear();
            for (idx, (k, _)) in self.entries.iter().enumerate() {
                map.insert(k.clone(), idx);
            }
        }
    }

    pub fn get(&self, key: &str) -> Option<&V> {
        if let Some(map) = &self.index {
            map.get(key).map(|&idx| &self.entries[idx].1)
        } else {
            self.entries.iter().find(|p| &*p.0 == key).map(|p| &p.1)
        }
    }

    pub fn has(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    pub fn position(&self, key: &str) -> Option<usize> {
        if let Some(map) = &self.index {
            map.get(key).copied()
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
        self.entries.push((k.clone(), v));
        if let Some(map) = &mut self.index {
            map.insert(k, idx);
        } else {
            self.ensure_index();
        }
    }

    pub fn get_mut_at(&mut self, idx: usize) -> &mut V {
        &mut self.entries[idx].1
    }

    pub fn remove_at(&mut self, idx: usize) {
        self.entries.remove(idx);
        self.rebuild_index_if_present();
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

// Static assertion: V fits in 16 bytes on 64-bit targets (down from 32 bytes!).
const _: [(); 16 - core::mem::size_of::<V>()] = [];

type Res<T = V> = ValR<T, V>;
fn err(reason: &str) -> Error<V> {
    Error::str(reason)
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
impl From<Range<V>> for V {
    fn from(r: Range<V>) -> Self {
        let mut m = ObjMap::with_capacity(2);
        for (k, v) in [("start", r.start), ("end", r.end)] {
            if let Some(val) = v {
                m.put(RcStr::from(k), val);
            }
        }
        Object(Rc::new(m))
    }
}

fn integer(n: i128) -> V {
    if n.unsigned_abs() >= 1 << 53 {
        Wide(Box::new(n))
    } else {
        Num(n as f64)
    }
}
fn number(v: f64) -> Res {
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

enum JqParseErr {
    Msg(String),
    Bad,
}

impl From<Expect> for JqParseErr {
    fn from(_: Expect) -> Self {
        Self::Bad
    }
}

impl V {
    /// Single-pass bounded JSON parser directly from `SliceLexer` into `V` (0 intermediate AST allocations!).
    pub fn parse_lexer(depth: usize, next: u8, lexer: &mut SliceLexer<'_>) -> core::result::Result<V, String> {
        Self::parse_inner(depth, next, lexer).map_err(|e| match e {
            JqParseErr::Msg(msg) => msg,
            JqParseErr::Bad => String::from("invalid JSON or nesting exceeds 128"),
        })
    }

    fn parse_inner(depth: usize, next: u8, lexer: &mut SliceLexer<'_>) -> core::result::Result<V, JqParseErr> {
        let d = depth.checked_sub(1).ok_or(JqParseErr::Bad)?;
        match next {
            b'a'..=b'z' => {
                let o = lexer.null_or_bool().ok_or(JqParseErr::Bad)?;
                Ok(o.map(Bool).unwrap_or(Null))
            }
            b'0'..=b'9' | b'-' => {
                let (num_s, _) = lexer.num_string().validated().map_err(|_| JqParseErr::Bad)?;
                Self::from_num(&num_s).map_err(|e| JqParseErr::Msg(e.to_string()))
            }
            b'"' => {
                let s = lexer.discarded().str_string().map_err(|_| JqParseErr::Bad)?;
                Ok(Str(RcStr::from(s)))
            }
            b'[' => {
                let mut arr = Vec::new();
                lexer
                    .discarded()
                    .seq(b']', SliceLexer::ws_peek, |c, lex| {
                        arr.push(Self::parse_inner(d, c, lex)?);
                        Ok::<_, JqParseErr>(())
                    })?;
                Ok(Array(Rc::new(arr)))
            }
            b'{' => {
                let mut obj = ObjMap::default();
                lexer
                    .discarded()
                    .seq(b'}', SliceLexer::ws_peek, |c, lex| {
                        lex.expect(|_| Some(c), b'"').ok_or(JqParseErr::Bad)?;
                        let key = lex.str_string().map_err(|_| JqParseErr::Bad)?;
                        lex.expect(SliceLexer::ws_peek, b':').ok_or(JqParseErr::Bad)?;
                        let val_c = lex.ws_peek().ok_or(JqParseErr::Bad)?;
                        let val = Self::parse_inner(d, val_c, lex)?;
                        obj.put(RcStr::from(key), val);
                        Ok::<_, JqParseErr>(())
                    })?;
                Ok(Object(Rc::new(obj)))
            }
            _ => Err(JqParseErr::Bad),
        }
    }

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
            a.dedup()
        }
        Ok(Array(Rc::new(a)))
    }
    fn int(&self) -> Res<isize> {
        match self {
            Num(n) if *n == (*n as isize) as f64 => Ok(*n as isize),
            Wide(n) => Ok((**n).clamp(isize::MIN as i128, isize::MAX as i128) as isize),
            _ => Err(err("expected integer")),
        }
    }
    pub fn render(
        &self,
        out: &mut dyn fmt::Write,
        pretty: bool,
        sorted: bool,
        depth: usize,
    ) -> fmt::Result {
        let quote = hifijson::str::Display::new;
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
            Str(s) => write!(out, "{}", quote(s.as_ref())),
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
                        write!(out, "{}{sep}", quote(key))?;
                        value.render(out, pretty, sorted, depth + 1)?;
                    }
                } else {
                    for (i, (key, value)) in o.iter().enumerate() {
                        if i > 0 {
                            out.write_char(',')?;
                        }
                        indent(out, depth + 1)?;
                        write!(out, "{}{sep}", quote(key))?;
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

fn position(i: isize, len: usize) -> Option<usize> {
    if i < 0 {
        len.checked_add_signed(i)
    } else {
        Some(i as usize)
    }
}
fn bounds(r: Range<&V>, len: usize) -> Res<ops::Range<usize>> {
    let at = |i: &V| Ok::<_, Error<V>>(position(i.int()?, len).unwrap_or(0).min(len));
    let a = r.start.map(at).transpose()?.unwrap_or(0);
    Ok(a..r.end.map(at).transpose()?.unwrap_or(len).max(a))
}
impl ValT for V {
    fn from_num(n: &str) -> Res {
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
    fn from_map<I: IntoIterator<Item = (Self, Self)>>(iter: I) -> Res {
        let mut items = ObjMap::default();
        for (k, v) in iter {
            let Str(s) = k else {
                return Err(err("expected string key"));
            };
            items.put(s, v);
        }
        Ok(Object(Rc::new(items)))
    }
    fn key_values(self) -> jaq_core::box_iter::BoxIter<'static, Res<(V, V)>> {
        match self {
            Array(a) => jaq_core::box_iter::BoxIter::many(
                Rc::unwrap_or_clone(a)
                    .into_iter()
                    .enumerate()
                    .map(|(i, v)| Ok((Num(i as f64), v))),
            ),
            Object(o) => jaq_core::box_iter::BoxIter::many(
                Rc::unwrap_or_clone(o)
                    .into_entries()
                    .into_iter()
                    .map(|(k, v)| Ok((Str(k), v))),
            ),
            _ => jaq_core::box_iter::box_once(Err(err("expected array or object"))),
        }
    }
    fn values(self) -> jaq_core::box_iter::BoxIter<'static, Res> {
        match self {
            Array(a) => {
                jaq_core::box_iter::BoxIter::many(Rc::unwrap_or_clone(a).into_iter().map(Ok))
            }
            Object(o) => jaq_core::box_iter::BoxIter::many(
                Rc::unwrap_or_clone(o)
                    .into_entries()
                    .into_iter()
                    .map(|(_, v)| Ok(v)),
            ),
            _ => jaq_core::box_iter::box_once(Err(err("expected array or object"))),
        }
    }
    fn index(self, i: &Self) -> Res {
        Ok(match (&self, i) {
            (Null, _) => Null,
            (Array(a), Num(_) | Wide(_)) => position(i.int()?, a.len())
                .and_then(|j| a.get(j))
                .cloned()
                .unwrap_or_default(),
            (Object(o), Str(k)) => o.get(k).cloned().unwrap_or_default(),
            _ => return Err(err("incompatible index")),
        })
    }
    fn range(self, r: Range<&Self>) -> Res {
        Ok(match self {
            Null => Null,
            Str(s) => {
                let range = bounds(r, s.chars().count())?;
                V::from(
                    s.chars()
                        .skip(range.start)
                        .take(range.len())
                        .collect::<String>(),
                )
            }
            Array(a) => a[bounds(r, a.len())?].iter().cloned().collect(),
            _ => return Err(err("expected string or array")),
        })
    }
    fn map_values<'a, I: Iterator<Item = ValX<'a, Self>>>(
        self,
        opt: Opt,
        f: impl Fn(Self) -> I,
    ) -> ValX<'a, Self> {
        match self {
            Array(a) => Rc::unwrap_or_clone(a)
                .into_iter()
                .filter_map(|v| f(v).next())
                .collect(),
            Object(o) => {
                let entries = Rc::unwrap_or_clone(o).into_entries();
                let mut out = ObjMap::with_capacity(entries.len());
                for (k, v) in entries {
                    if let Some(x) = f(v).next() {
                        out.put(k, x?);
                    }
                }
                Ok(Object(Rc::new(out)))
            }
            x => opt.fail(x, |_| err("expected array or object").into()),
        }
    }
    fn map_index<'a, I: Iterator<Item = ValX<'a, Self>>>(
        mut self,
        i: &Self,
        opt: Opt,
        f: impl Fn(Self) -> I,
    ) -> ValX<'a, Self> {
        if self == Null {
            self = match i {
                Str(_) => Object(Default::default()),
                Num(_) => Array(Default::default()),
                _ => Null,
            }
        }
        match (&mut self, i) {
            (Object(o), Str(k)) => {
                let pairs = Rc::make_mut(o);
                if let Some(j) = pairs.position(k) {
                    let cur = core::mem::take(pairs.get_mut_at(j));
                    match f(cur).next() {
                        Some(v) => *pairs.get_mut_at(j) = v?,
                        None => pairs.remove_at(j),
                    }
                } else if let Some(v) = f(Null).next() {
                    pairs.put(k.clone(), v?);
                }
            }
            (Array(a), Num(_) | Wide(_)) => {
                let v = Rc::make_mut(a);
                let j = position(i.int()?, v.len())
                    .filter(|&j| j < 1 << 20)
                    .ok_or_else(|| err("array index out of range"))?;
                match f(v.get(j).cloned().unwrap_or_default()).next() {
                    Some(x) => {
                        if v.len() <= j {
                            v.resize(j + 1, Null)
                        }
                        v[j] = x?
                    }
                    None if j < v.len() => {
                        v.remove(j);
                    }
                    _ => {}
                }
            }
            _ => return opt.fail(self, |_| err("invalid update index").into()),
        }
        Ok(self)
    }
    fn map_range<'a, I: Iterator<Item = ValX<'a, Self>>>(
        self,
        r: Range<&Self>,
        opt: Opt,
        f: impl Fn(Self) -> I,
    ) -> ValX<'a, Self> {
        let Array(mut a) = self else {
            return opt.fail(self, |_| err("expected array").into());
        };
        let range = bounds(r, a.len())?;
        let result = f(a[range.clone()].iter().cloned().collect())
            .next()
            .transpose()?;
        let replacement = match result {
            Some(Array(x)) => Rc::unwrap_or_clone(x),
            None => vec![],
            _ => return Err(err("expected array replacement").into()),
        };
        Rc::make_mut(&mut a).splice(range, replacement);
        Ok(Array(a))
    }
    fn as_bool(&self) -> bool {
        !matches!(self, Null | Bool(false))
    }
    fn into_string(self) -> Self {
        if matches!(self, Str(_)) {
            self
        } else {
            V::from(self.to_string())
        }
    }
}
