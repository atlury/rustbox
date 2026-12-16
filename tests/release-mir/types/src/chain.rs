// Calls are numbered in source evaluation order, independently of MIR temporaries.
use syn::{Expr, Lit, Member, Pat, Stmt, UnOp};

fn test_only(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("cfg") && a.parse_args::<syn::Ident>().is_ok_and(|id| id == "test")
    })
}

fn variant(pat: &Pat) -> Option<(&'static str, usize, Option<&Pat>)> {
    match pat {
        Pat::Ident(i) if i.ident == "None" && i.subpat.is_none() => Some(("option", 0, None)),
        Pat::TupleStruct(t) if t.qself.is_none() && t.elems.len() == 1 => {
            let x = Some(&t.elems[0]);
            match t.path.get_ident()?.to_string().as_str() {
                "Some" => Some(("option", 1, x)),
                "Ok" => Some(("result", 0, x)),
                "Err" => Some(("result", 1, x)),
                _ => None,
            }
        }
        _ => None,
    }
}

#[derive(Default)]
struct Chain {
    names: Vec<(String, String)>,
    ops: Vec<String>,
    choices: Vec<usize>,
    alternatives: usize,
    at: usize,
    returned: Option<String>,
}

impl Chain {
    fn choose(&mut self, owner: &str, e: &Expr) -> Option<bool> {
        match e {
            Expr::Paren(p) => return self.choose(owner, &p.expr),
            Expr::Unary(u) if matches!(u.op, UnOp::Not(_)) => {
                return Some(!self.choose(owner, &u.expr)?);
            }
            _ => (),
        }
        let arg = self.expr(owner, e)?;
        if let Ok(fixed) = arg.parse() {
            return Some(fixed);
        }
        self.at += 1;
        self.alternatives = 2;
        let yes = *self.choices.get(self.at - 1)? == 1;
        self.call(format!("#when {yes}"), vec![arg]);
        Some(yes)
    }

    fn select(&mut self, owner: &str, init: &Expr, first: &Pat, other: Option<&Pat>) -> Option<bool> {
        let (kind, expected, yes) = variant(first)?;
        let no = match other {
            Some(p) if !matches!(p, Pat::Wild(_)) => {
                let (k, tag, payload) = variant(p)?;
                if k != kind || tag == expected { return None; }
                payload
            }
            _ => None,
        };
        let value = self.expr(owner, init)?;
        self.at += 1;
        self.alternatives = 2;
        let tag = *self.choices.get(self.at - 1)?;
        let payload = self.call(format!("#{kind} {tag}"), vec![value]);
        if let Some(pat) = if tag == expected { yes } else { no } {
            self.bind(pat, payload)?;
        }
        Some(tag == expected)
    }

    fn bind(&mut self, p: &Pat, value: String) -> Option<()> {
        match p {
            Pat::Type(t) => self.bind(&t.pat, value)?,
            Pat::Reference(r) => self.bind(&r.pat, value)?,
            Pat::Ident(i) if i.subpat.is_none() => self.names.push((i.ident.to_string(), value)),
            Pat::Tuple(t) => {
                for (n, p) in t.elems.iter().enumerate() {
                    self.bind(p, format!("{value}.{n}"))?;
                }
            }
            Pat::Wild(_) => (),
            _ => return None,
        }
        Some(())
    }

    fn call(&mut self, name: String, args: Vec<String>) -> String {
        let result = format!("%{}", self.ops.len());
        self.ops.push(format!("!{name}\t{}", args.join("\t")));
        result
    }

    fn field(&mut self, owner: &str, e: &Expr) -> Option<String> {
        let Expr::Field(f) = e else { return None };
        let x = self.expr(owner, &f.base)?;
        let label = match &f.member {
            Member::Named(n) => n.to_string(),
            Member::Unnamed(n) => n.index.to_string(),
        };
        Some(format!("{x}.{label}"))
    }

    fn local(&self, e: &Expr) -> Option<usize> {
        let Expr::Path(p) = e else { return None };
        let id = p.path.get_ident()?;
        self.names.iter().rposition(|(name, _)| id == name)
    }

    fn load(&mut self, place: String) -> String {
        if self.ops.iter().any(|op| {
            (place == "arg0.hist_end" && op.starts_with("!slide\targ0\t"))
                || (op == "!refill\targ0"
                    && matches!(place.as_str(), "arg0.container" | "arg0.bits_consumed"))
                || (op == "!build\targ0"
                    && matches!(place.as_str(), "arg0.eng" | "arg0.glushkov" | "arg0.pre_len"))
                || op.split_once('\t')
                    .is_some_and(|(key, _)| key.strip_prefix("!#store ") == Some(&place))
        }) {
            self.call(format!("#load {place}"), vec![])
        } else {
            place
        }
    }

    fn tuple_match(&mut self, owner: &str, m: &syn::ExprMatch, t: &syn::ExprTuple) -> Option<String> {
        if !(2..=4).contains(&t.elems.len()) || m.arms.len() > 128 {
            return None;
        }
        let values = t.elems.iter().map(|x| self.expr(owner, x)).collect::<Option<Vec<_>>>()?;
        let mut rows = Vec::new();
        for a in &m.arms {
            if a.guard.is_some() || !a.attrs.is_empty() { return None; }
            let pats = match &a.pat {
                Pat::Tuple(p) if p.elems.len() == values.len() => p.elems.iter().collect(),
                Pat::Wild(_) => vec![&a.pat; values.len()],
                _ => return None,
            };
            let mut row = Vec::new();
            for p in pats {
                row.push(match p {
                    Pat::Wild(_) => "_".to_owned(),
                    Pat::Lit(l) => match &l.lit {
                        Lit::Int(n) => n.base10_digits().to_owned(),
                        Lit::Byte(n) => n.value().to_string(),
                        Lit::Bool(b) => b.value.to_string(),
                        _ => return None,
                    },
                    _ => return None,
                });
            }
            rows.push((row, &a.body));
        }
        for (i, x) in values.into_iter().enumerate() {
            let mut tags = rows.iter().map(|(r, _)| r[i].as_str())
                .filter(|s| *s != "_").collect::<Vec<_>>();
            tags.sort_unstable();
            tags.dedup();
            if tags.is_empty() { continue; }
            let boolean = matches!(tags[0], "false" | "true");
            self.at += 1;
            self.alternatives = if boolean { 2 } else { tags.len() + 1 };
            let n = *self.choices.get(self.at - 1)?;
            let (tag, op) = if boolean {
                let tag = if n == 0 { "false" } else { "true" };
                (tag, format!("#when {tag}"))
            } else if n < tags.len() {
                (tags[n], format!("#case equal {}", tags[n]))
            } else if tags.len() == 1 {
                ("_", format!("#case other {}", tags[0]))
            } else {
                ("_", format!("#default {}", tags.join(" ")))
            };
            self.call(op, vec![x]);
            // Preserve the original arm order, including earlier wildcards.
            let selected = tag.to_owned();
            rows.retain(|(r, _)| r[i] == "_" || r[i] == selected);
        }
        self.expr(owner, rows.first()?.1)
    }

    fn expr(&mut self, owner: &str, e: &Expr) -> Option<String> {
        Some(match e {
            Expr::Paren(p) => self.expr(owner, &p.expr)?,
            Expr::Reference(r) => self.expr(owner, &r.expr)?,
            Expr::Unary(u) if matches!(u.op, UnOp::Deref(_)) => self.expr(owner, &u.expr)?,
            Expr::Unary(u) if matches!(u.op, UnOp::Not(_)) => {
                let x = self.expr(owner, &u.expr)?;
                self.call("Not".into(), vec![x])
            }
            Expr::Closure(c) => {
                let body = closure_expr(owner, c)?;
                if !body.is_ascii() {
                    return None;
                }
                let mut args = vec![format!("closure{}{:?}", c.inputs.len(), body)];
                let mut fields = Vec::new();
                for token in body.split('\t') {
                    let Some(place) = token.trim_start_matches('=').strip_prefix(['$', '!']) else {
                        continue;
                    };
                    let name = place.split('.').next()?;
                    if let Some((_, v)) = self.names.iter().rev().find(|(n, _)| n == name)
                        && !fields.contains(&name)
                    {
                        fields.push(name);
                        args.push(v.clone());
                    }
                }
                if fields.is_empty() {
                    args.pop()?
                } else {
                    self.call(format!("#record @closure @body {}", fields.join(" ")), args)
                }
            }
            Expr::Match(m)
                if let [a, b] = m.arms.as_slice()
                    && a.guard.is_none() && b.guard.is_none()
                    && a.attrs.is_empty() && b.attrs.is_empty()
                    && variant(&a.pat).is_some() =>
            {
                let saved = self.names.len();
                let arm = if self.select(owner, &m.expr, &a.pat, Some(&b.pat))? { a } else { b };
                let result = self.expr(owner, &arm.body)?;
                self.names.truncate(saved);
                result
            }
            Expr::Match(m) => {
                if let Expr::Tuple(t) = &*m.expr {
                    return self.tuple_match(owner, m, t);
                }
                let x = self.expr(owner, &m.expr)?;
                let mut arms = Vec::new();
                for arm in &m.arms {
                    if arm.guard.is_some() {
                        return None;
                    }
                    let pats = match &arm.pat {
                        Pat::Or(o) => o.cases.iter().collect(),
                        p => vec![p],
                    };
                    for p in pats {
                        let tag = match p {
                            Pat::Path(q) if q.qself.is_none() => super::path(owner, &q.path),
                            Pat::Lit(l) => match &l.lit {
                                Lit::Int(i) => i.base10_digits().to_owned(),
                                Lit::Byte(b) => b.value().to_string(),
                                _ => return None,
                            },
                            Pat::Wild(_) => "_".into(),
                            Pat::TupleStruct(t) if t.qself.is_none() => {
                                format!("{}/{}", super::path(owner, &t.path), t.elems.len())
                            }
                            _ => return None,
                        };
                        arms.push((tag, p, &arm.body));
                    }
                }
                if !(2..=64).contains(&arms.len()) {
                    return None;
                }
                let root = self.at == 0 && self.ops.is_empty();
                self.at += 1;
                self.alternatives = arms.len();
                let (tag, pat, body) = &arms[*self.choices.get(self.at-1)?];
                let guard = if root {
                    format!("#select {tag}")
                } else {
                    let mut labels = Vec::new();
                    for (label, p, _) in &arms[..arms.len()-1] {
                        if !matches!(p, Pat::Lit(_)) || labels.contains(&label.as_str()) {
                            return None;
                        }
                        labels.push(label.as_str());
                    }
                    if arms.last()?.0 != "_" {
                        return None;
                    }
                    if tag != "_" {
                        format!("#case equal {tag}")
                    } else if labels.len() == 1 {
                        format!("#case other {}", labels[0])
                    } else {
                        labels.sort_unstable();
                        format!("#default {}", labels.join(" "))
                    }
                };
                let saved = self.names.len();
                if let Pat::TupleStruct(t) = pat {
                    for (i, p) in t.elems.iter().enumerate() {
                        self.bind(p, format!("{x}.{i}"))?;
                    }
                }
                self.call(guard, vec![x]);
                let result = self.expr(owner, body)?;
                self.names.truncate(saved);
                result
            }
            Expr::Return(r) => {
                let value = match &r.expr {
                    Some(x) => self.expr(owner, x)?,
                    None => "()".into(),
                };
                self.returned = Some(value);
                return None;
            }
            Expr::Try(t) => {
                let value = self.expr(owner, &t.expr)?;
                self.call("#try".into(), vec![value])
            }
            Expr::If(i) if let Expr::Let(l) = &*i.cond => {
                let saved = self.names.len();
                if self.select(owner, &l.expr, &l.pat, None)? {
                    let value = self.block(owner, &i.then_branch)?;
                    self.names.truncate(saved);
                    value
                } else if let Some((_, other)) = &i.else_branch {
                    self.expr(owner, other)?
                } else {
                    "()".into()
                }
            }
            Expr::If(i) => {
                if self.choose(owner, &i.cond)? {
                    self.block(owner, &i.then_branch)?
                } else if let Some((_, other)) = &i.else_branch {
                    self.expr(owner, other)?
                } else {
                    "()".into()
                }
            }
            Expr::Binary(b) if matches!(b.op, syn::BinOp::And(_) | syn::BinOp::Or(_)) => {
                let x = self.choose(owner, &b.left)?;
                if x == matches!(b.op, syn::BinOp::And(_)) {
                    self.expr(owner, &b.right)?
                } else {
                    x.to_string()
                }
            }
            Expr::Binary(b) => {
                use syn::BinOp::*;
                let op = match b.op {
                    Add(_) => "Add",
                    Sub(_) => "Sub",
                    Mul(_) => "Mul",
                    Div(_) => "Div",
                    Rem(_) => "Rem",
                    BitXor(_) => "BitXor",
                    BitAnd(_) => "BitAnd",
                    BitOr(_) => "BitOr",
                    Eq(_) => "Eq",
                    Ne(_) => "Ne",
                    Lt(_) => "Lt",
                    Le(_) => "Le",
                    Gt(_) => "Gt",
                    Ge(_) => "Ge",
                    Shl(_) => "Shl",
                    Shr(_) => "Shr",
                    AddAssign(_) | BitOrAssign(_) | BitXorAssign(_)
                        if matches!(&*b.left, Expr::Path(_)) => {
                        let op = match b.op {
                            AddAssign(_) => "Add",
                            BitOrAssign(_) => "BitOr",
                            _ => "BitXor",
                        };
                        let right = self.expr(owner, &b.right)?;
                        let i = self.local(&b.left)?;
                        let old = self.names[i].1.clone();
                        self.names[i].1 = self.call(op.into(), vec![old, right]);
                        return Some("()".into());
                    }
                    AddAssign(_) | SubAssign(_) if matches!(&*b.left, Expr::Field(_)) => {
                        let op = if matches!(b.op, AddAssign(_)) {
                            "Add"
                        } else {
                            "Sub"
                        };
                        let x = self.expr(owner, &b.right)?;
                        let place = self.field(owner, &b.left)?;
                        let old = self.load(place.clone());
                        let result = self.call(op.into(), vec![old, x]);
                        self.call(format!("#store {place}"), vec![result]);
                        return Some("()".into());
                    }
                    _ => return None,
                };
                let lhs = self.expr(owner, &b.left)?;
                let rhs = self.expr(owner, &b.right)?;
                self.call(op.into(), vec![lhs, rhs])
            }
            Expr::Cast(c) => {
                let syn::Type::Path(t) = &*c.ty else {
                    return None;
                };
                let ty = t.path.get_ident()?;
                let x = self.expr(owner, &c.expr)?;
                self.call(format!("as_{ty}"), vec![x])
            }
            Expr::Path(p) if p.qself.is_none() => {
                let name = super::path(owner, &p.path);
                self.names
                    .iter()
                    .rev()
                    .find(|(n, _)| n == &name)
                    .map(|(_, v)| v.clone())
                    .unwrap_or_else(|| format!("${name}"))
            }
            Expr::Field(_) => {
                let place = self.field(owner, e)?;
                self.load(place)
            }
            Expr::Lit(l) => match &l.lit {
                Lit::Byte(x) => x.value().to_string(),
                Lit::Int(x) => x.base10_digits().to_owned(),
                Lit::Bool(x) => x.value.to_string(),
                Lit::Char(x) if x.value().is_ascii() => format!("{:?}", x.value()),
                Lit::Str(x) if x.value().is_ascii() => format!("{:?}", x.value()),
                Lit::ByteStr(x) if x.value().is_ascii() => {
                    format!("b{:?}", String::from_utf8(x.value()).ok()?)
                }
                _ => return None,
            },
            Expr::Block(b) if b.label.is_none() => self.block(owner, &b.block)?,
            Expr::Assign(a) if matches!(&*a.left, Expr::Path(_)) => {
                let value = self.expr(owner, &a.right)?;
                let i = self.local(&a.left)?;
                self.names[i].1 = value;
                "()".into()
            }
            Expr::Assign(a) if matches!(&*a.left, Expr::Field(_)) => {
                let value = self.expr(owner, &a.right)?;
                let place = self.field(owner, &a.left)?;
                self.call(format!("#store {place}"), vec![value]);
                "()".into()
            }
            Expr::Struct(s) if s.qself.is_none() && s.rest.is_none() => {
                let mut name = format!("#record {}", super::path(owner, &s.path));
                let mut args = Vec::new();
                for field in &s.fields {
                    if test_only(&field.attrs) {
                        continue;
                    }
                    let Member::Named(id) = &field.member else {
                        return None;
                    };
                    name.push(' ');
                    name.push_str(&id.to_string());
                    args.push(self.expr(owner, &field.expr)?);
                }
                self.call(name, args)
            }
            Expr::Index(i) => {
                let base = self.expr(owner, &i.expr)?;
                let sub = self.expr(owner, &i.index)?;
                self.call("#index".into(), vec![base, sub])
            }
            Expr::Range(r) if matches!(r.limits, syn::RangeLimits::HalfOpen(_)) => {
                let (kind, fields) = match (&r.start, &r.end) {
                    (Some(_), Some(_)) => ("Range", "start end"),
                    (Some(_), None) => ("RangeFrom", "start"),
                    (None, Some(_)) => ("RangeTo", "end"),
                    _ => return None,
                };
                let args = r
                    .start
                    .iter()
                    .chain(&r.end)
                    .map(|x| self.expr(owner, x))
                    .collect::<Option<_>>()?;
                self.call(format!("#record {kind} {fields}"), args)
            }
            Expr::Repeat(r) => {
                let Expr::Lit(n) = &*r.len else { return None };
                let Lit::Int(n) = &n.lit else { return None };
                let x = self.expr(owner, &r.expr)?;
                self.call(format!("#repeat {}", n.base10_digits()), vec![x])
            }
            Expr::Array(a) => {
                let args = a
                    .elems
                    .iter()
                    .map(|x| self.expr(owner, x))
                    .collect::<Option<_>>()?;
                self.call("#array".into(), args)
            }
            Expr::Tuple(t) if t.elems.is_empty() => "()".into(),
            Expr::Tuple(t) => {
                let args = t
                    .elems
                    .iter()
                    .map(|a| self.expr(owner, a))
                    .collect::<Option<_>>()?;
                self.call("#tuple".into(), args)
            }
            Expr::MethodCall(m)
                if m.method == "contains"
                    && m.args.len() == 1
                    && let Expr::Paren(p) = &*m.receiver
                    && let Expr::Range(r) = &*p.expr
                    && let (Some(Expr::Lit(lo)), Some(Expr::Lit(hi))) =
                        (r.start.as_deref(), r.end.as_deref()) =>
            {
                let bound = |lit: &Lit| match lit {
                    Lit::Int(i) => Some(i.base10_digits().to_owned()),
                    Lit::Byte(b) => Some(b.value().to_string()),
                    _ => None,
                };
                let closed = matches!(r.limits, syn::RangeLimits::Closed(_));
                let x = self.expr(owner, &m.args[0])?;
                self.call(
                    format!("#between {closed} {} {}", bound(&lo.lit)?, bound(&hi.lit)?),
                    vec![x],
                )
            }
            Expr::Call(_) | Expr::MethodCall(_) => {
                let (name, args, mut xs) = match e {
                    Expr::Call(c) => {
                        let Expr::Path(p) = &*c.func else { return None };
                        if p.qself.is_some() {
                            return None;
                        }
                        if self.names.iter().any(|(n, _)| p.path.is_ident(n.as_str())) {
                            let callee = self.expr(owner, &c.func)?;
                            let args = c
                                .args
                                .iter()
                                .map(|e| self.expr(owner, e))
                                .collect::<Option<_>>()?;
                            let tuple = if c.args.is_empty() {
                                "()".into()
                            } else {
                                self.call("#tuple".into(), args)
                            };
                            return Some(self.call("#apply".into(), vec![callee, tuple]));
                        }
                        (super::path(owner, &p.path), &c.args, vec![])
                    }
                    Expr::MethodCall(m) => (
                        m.method.to_string(),
                        &m.args,
                        vec![self.expr(owner, &m.receiver)?],
                    ),
                    _ => unreachable!(),
                };
                for arg in args {
                    xs.push(self.expr(owner, arg)?);
                }
                self.call(name, xs)
            }
            _ => return None,
        })
    }
    fn block(&mut self, owner: &str, b: &syn::Block) -> Option<String> {
        let saved = self.names.len();
        let mut value = "()".into();
        for stmt in &b.stmts {
            value = match stmt {
                Stmt::Expr(Expr::Call(c), _) if test_only(&c.attrs) => continue,
                Stmt::Expr(e, term) => {
                    let x = self.expr(owner, e)?;
                    if term.is_some() { "()".into() } else { x }
                }
                Stmt::Local(l) if let Some((_, other)) = &l.init.as_ref()?.diverge => {
                    if !self.select(owner, &l.init.as_ref()?.expr, &l.pat, None)? {
                        self.expr(owner, other)?;
                        return None;
                    }
                    "()".into()
                }
                Stmt::Local(l) => {
                    let x = self.expr(owner, &l.init.as_ref()?.expr)?;
                    self.bind(&l.pat, x)?;
                    "()".into()
                }
                _ => return None,
            };
        }
        self.names.truncate(saved);
        Some(value)
    }
    fn finish(mut self, value: String) -> String {
        self.ops.push(format!("={value}"));
        self.ops.join("\t")
    }
}

// Replay the syntax tree on both outcomes whenever a new guard is reached.
// One unsupported arm invalidates the entire contract.
fn paths(read: impl Fn(&mut Chain) -> Option<String>) -> Option<String> {
    let mut pending = vec![Vec::new()];
    let mut out = Vec::new();
    while let Some(choices) = pending.pop() {
        if out.len() + pending.len() >= 128 {
            return None;
        }
        let mut c = Chain {
            choices,
            ..Chain::default()
        };
        if let Some(x) = read(&mut c).or(c.returned.take()) {
            out.push(c.finish(x));
        } else if c.at > c.choices.len() && c.at <= 8 {
            for yes in (0..c.alternatives).rev() {
                let mut next = c.choices.clone();
                next.push(yes);
                pending.push(next);
            }
        } else {
            return None;
        }
    }
    Some(out.join("\t|\t"))
}

pub fn constant(expr: &Expr) -> Option<String> {
    let mut c = Chain::default();
    let value = c.expr("", expr)?;
    Some(c.finish(value))
}

pub fn function(owner: &str, sig: &syn::Signature, body: &syn::Block) -> Option<String> {
    paths(|c| {
        for (n, arg) in sig.inputs.iter().enumerate() {
            let place = format!("arg{n}");
            match arg {
                syn::FnArg::Receiver(_) => c.names.push(("self".into(), place)),
                syn::FnArg::Typed(t) => c.bind(&t.pat, place)?,
            }
        }
        c.block(owner, body)
    })
}

fn closure_expr(owner: &str, node: &syn::ExprClosure) -> Option<String> {
    paths(|c| {
        for (n, p) in node.inputs.iter().enumerate() {
            c.bind(p, format!("arg{n}"))?;
        }
        c.expr(owner, &node.body)
    })
}

#[cfg(feature = "lines")]
pub struct Closures(pub String);
#[cfg(feature = "lines")]
impl syn::visit::Visit<'_> for Closures {
    fn visit_item_impl(&mut self, node: &syn::ItemImpl) {
        use syn::spanned::Spanned;
        let start = node.impl_token.span.start();
        let end = node.self_ty.span().end();
        let outer = core::mem::take(&mut self.0);
        if let syn::Type::Path(t) = &*node.self_ty {
            let owner = t.path.segments.last().unwrap().ident.to_string();
            for item in &node.items {
                if let syn::ImplItem::Fn(m) = item {
                    println!(
                        "{}:{}: {}:{}/{}\t{owner}/{}\t{}",
                        start.line,
                        start.column + 1,
                        end.line,
                        end.column + 1,
                        m.sig.ident,
                        m.sig.inputs.len(),
                        function(&owner, &m.sig, &m.block).unwrap_or_default()
                    );
                }
            }
            self.0 = owner;
        }
        syn::visit::visit_item_impl(self, node);
        self.0 = outer;
    }

    fn visit_expr_closure(&mut self, node: &syn::ExprClosure) {
        let start = node
            .capture
            .as_ref()
            .map_or(node.or1_token.span, |m| m.span)
            .start();
        let end = node.or2_token.span.end();
        if let Some(row) = closure_expr(&self.0, node) {
            println!(
                "{}:{}: {}:{}\t{}\t{}",
                start.line,
                start.column + 1,
                end.line,
                end.column + 1,
                node.inputs.len(),
                row
            );
        }
        syn::visit::visit_expr_closure(self, node);
    }
}
