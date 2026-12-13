use alloc::{
    borrow::Cow,
    boxed::Box,
    rc::Rc,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::{cmp::Ordering, fmt, ops};
use hifijson::value::Value;
use jaq_core::{Error, ValR, ValT, ValX, path::Opt, val::Range};

#[derive(Clone, Debug, Default)]
pub enum V {
    #[default]
    Null,
    Bool(bool),
    Num(f64),
    Wide(i128),
    Str(Rc<str>),
    Array(Rc<Vec<V>>),
    Object(Rc<Vec<(String, V)>>),
}
use V::*;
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
impl FromIterator<V> for V {
    fn from_iter<T: IntoIterator<Item = V>>(it: T) -> Self {
        Array(Rc::new(it.into_iter().collect()))
    }
}
impl From<Range<V>> for V {
    fn from(r: Range<V>) -> Self {
        Object(Rc::new(
            [("start", r.start), ("end", r.end)]
                .into_iter()
                .filter_map(|(k, v)| Some((k.into(), v?)))
                .collect(),
        ))
    }
}
// Fractions use binary64. Store integers beyond its consecutive range exactly.
fn integer(n: i128) -> V {
    if n.unsigned_abs() >= 1 << 53 {
        Wide(n)
    } else {
        Num(n as f64)
    }
}
fn number(v: f64) -> Res {
    if v.abs() < (1u64 << 53) as f64 {
        Ok(Num(v))
    } else if v >= i128::MIN as f64 && v < -(i128::MIN as f64) {
        Ok(Wide(v as i128))
    } else {
        Err(err("number outside supported range"))
    }
}
fn wide(a: V, b: V, op: fn(i128, i128) -> Option<i128>) -> Res {
    let exact = |x| match x {
        Wide(i) => Ok(i),
        Num(n) if n as i128 as f64 == n => Ok(n as i128),
        _ => Err(err("expected integer")),
    };
    op(exact(a)?, exact(b)?)
        .map(integer)
        .ok_or_else(|| err("invalid integer arithmetic"))
}
fn put(obj: &mut Vec<(String, V)>, k: String, v: V) {
    if let Some(pair) = obj.iter_mut().find(|p| p.0 == k) {
        pair.1 = v
    } else {
        obj.push((k, v))
    }
}
impl V {
    pub fn parse(v: Value<&str, Cow<str>>) -> Res {
        Ok(match v {
            Value::Null => Null,
            Value::Bool(b) => Bool(b),
            Value::Number((s, _)) => Self::from_num(s)?,
            Value::String(s) => Self::from(s.into_owned()),
            Value::Array(a) => a.into_iter().map(Self::parse).collect::<Res>()?,
            Value::Object(o) => {
                let mut items = Vec::with_capacity(o.len());
                for (k, v) in o {
                    put(&mut items, k.into_owned(), Self::parse(v)?)
                }
                Object(Rc::new(items))
            }
        })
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
        Self::from(String::from(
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
            // Preserve which end of the sequence the index lies beyond.
            Wide(n) => Ok((*n).clamp(isize::MIN as i128, isize::MAX as i128) as isize),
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
        let (open, close, count) = match self {
            Null => return out.write_str("null"),
            Bool(b) => return write!(out, "{b}"),
            Num(n) => return write!(out, "{n}"),
            Wide(n) => return write!(out, "{n}"),
            Str(s) => return write!(out, "{}", quote(s.as_ref())),
            Array(a) => ('[', ']', a.len()),
            Object(o) => ('{', '}', o.len()),
        };
        out.write_char(open)?;
        let indent = |out: &mut dyn fmt::Write, n| {
            if pretty {
                write!(out, "\n{:width$}", "", width = n * 2)
            } else {
                Ok(())
            }
        };
        let mut order: Vec<_> = if let Object(o) = self {
            o.iter().collect()
        } else {
            vec![]
        };
        if sorted {
            order.sort_unstable_by_key(|p| &p.0)
        }
        for i in 0..count {
            if i > 0 {
                out.write_char(',')?
            }
            indent(out, depth + 1)?;
            let v = if let Array(a) = self {
                &a[i]
            } else {
                let (key, value) = order[i];
                write!(out, "{}:{}", quote(key), if pretty { " " } else { "" })?;
                value
            };
            v.render(out, pretty, sorted, depth + 1)?;
        }
        if count > 0 {
            indent(out, depth)?
        }
        out.write_char(close)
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
            (Wide(x), Wide(y)) => x.cmp(y),
            (Wide(x), Num(_)) => x.cmp(&0),
            (Num(_), Wide(y)) => 0.cmp(y),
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
        self.cmp(r).is_eq()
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
                for (k, v) in Rc::unwrap_or_clone(y) {
                    put(Rc::make_mut(&mut x), k, v)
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
                for (k, v) in Rc::unwrap_or_clone(y) {
                    if let Some((_, old)) = x0.iter_mut().find(|p| p.0 == k) {
                        *old = if matches!((&*old, &v), (Object(_), Object(_))) {
                            (core::mem::take(old) * v)?
                        } else {
                            v
                        }
                    } else {
                        x0.push((k, v))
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
                Ok(s.split(&*d).map(|p| V::from(p.to_string())).collect())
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
        let mut items = vec![];
        for (k, v) in iter {
            let Str(s) = k else {
                return Err(err("expected string key"));
            };
            put(&mut items, s.to_string(), v)
        }
        Ok(Object(Rc::new(items)))
    }
    fn key_values(self) -> Box<dyn Iterator<Item = Res<(V, V)>>> {
        match self {
            Array(a) => Box::new(
                Rc::unwrap_or_clone(a)
                    .into_iter()
                    .enumerate()
                    .map(|(i, v)| Ok((Num(i as f64), v))),
            ),
            Object(o) => Box::new(
                Rc::unwrap_or_clone(o)
                    .into_iter()
                    .map(|(k, v)| Ok((V::from(k), v))),
            ),
            _ => Box::new(core::iter::once(Err(err("expected array or object")))),
        }
    }
    fn values(self) -> Box<dyn Iterator<Item = Res>> {
        Box::new(self.key_values().map(|p| p.map(|(_, v)| v)))
    }
    fn index(self, i: &Self) -> Res {
        Ok(match (&self, i) {
            (Null, _) => Null,
            (Array(a), Num(_) | Wide(_)) => position(i.int()?, a.len())
                .and_then(|j| a.get(j))
                .cloned()
                .unwrap_or_default(),
            (Object(o), Str(k)) => o
                .iter()
                .find(|p| p.0 == **k)
                .map(|p| p.1.clone())
                .unwrap_or_default(),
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
                let mut out = vec![];
                for (k, v) in Rc::unwrap_or_clone(o) {
                    if let Some(x) = f(v).next() {
                        out.push((k, x?))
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
                if let Some(j) = pairs.iter().position(|p| p.0 == **k) {
                    match f(core::mem::take(&mut pairs[j].1)).next() {
                        Some(v) => pairs[j].1 = v?,
                        None => {
                            pairs.remove(j);
                        }
                    }
                } else if let Some(v) = f(Null).next() {
                    pairs.push((k.to_string(), v?))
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
