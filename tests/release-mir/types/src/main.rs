#![forbid(unsafe_code)]
mod chain;
use syn::{
    Fields, Item,
    visit::{self, Visit},
};
struct Shapes(String);
impl Visit<'_> for Shapes {
    fn visit_item_use(&mut self, item: &syn::ItemUse) {
        use syn::UseTree;
        fn aliases(scope: &str, path: &str, t: &UseTree) {
            match t {
                UseTree::Path(p) => aliases(scope, &format!("{path}{}::", p.ident), &p.tree),
                UseTree::Group(g) => g.items.iter().for_each(|child| aliases(scope, path, child)),
                UseTree::Name(x) if x.ident.to_string().starts_with(char::is_uppercase) => {
                    println!("$use\t{scope}/{}\t{path}{}", x.ident, x.ident);
                    println!("$import\t{}\t{path}{}", x.ident, x.ident)
                }
                UseTree::Rename(r) => {
                    println!("$use\t{scope}/{}\t{path}{}", r.rename, r.ident);
                    println!("$alias\t{}\t{path}{}", r.rename, r.ident)
                }
                _ => (),
            }
        }
        aliases(&self.0, "", &item.tree);
    }

    fn visit_item(&mut self, item: &Item) {
        match item {
            Item::Fn(f) => {
                println!("$scope\t{}\t{}", f.sig.ident, self.0);
                println!("$free\t/{}/{}\t{}", f.sig.ident, f.sig.inputs.len(), self.0);
                record("", &f.sig, &f.block);
                visit::visit_item(self, item);
            }
            Item::Impl(i) => {
                if let syn::Type::Path(t) = &*i.self_ty {
                    let owner = t.path.segments.last().unwrap().ident.to_string();
                    let auto = i
                        .attrs
                        .iter()
                        .any(|a| a.path().is_ident("automatically_derived"));
                    for item in &i.items {
                        if let syn::ImplItem::Fn(f) = item {
                            if auto {
                                println!("$auto\t{owner}\t{}", f.sig.ident);
                            }
                            println!("$scope\t{}\t{}", f.sig.ident, self.0);
                            record(&owner, &f.sig, &f.block);
                        }
                    }
                }
                visit::visit_item(self, item);
            }
            Item::Const(c) => {
                // Emit non-literals too, so a repeated name cannot be mistaken for a unique one.
                let lit = match (&*c.ty, &*c.expr) {
                    (syn::Type::Path(t), syn::Expr::Lit(v)) => match (t.path.get_ident(), &v.lit) {
                        (Some(ty), syn::Lit::Int(i)) => format!("{ty}\t{}", i.base10_digits()),
                        _ => String::new(),
                    },
                    (syn::Type::Path(t), syn::Expr::Unary(u))
                        if matches!(u.op, syn::UnOp::Neg(_)) =>
                    {
                        match (t.path.get_ident(), &*u.expr) {
                            (Some(ty), syn::Expr::Lit(v)) if let syn::Lit::Int(i) = &v.lit => {
                                format!("{ty}\t-{}", i.base10_digits())
                            }
                            _ => String::new(),
                        }
                    }
                    (
                        syn::Type::Path(t),
                        syn::Expr::Binary(_) | syn::Expr::Path(_) | syn::Expr::Unary(_) | syn::Expr::Cast(_),
                    ) => t
                        .path
                        .get_ident()
                        .zip(chain::constant(&c.expr))
                        .map(|(ty, expr)| format!("{ty}\t{expr}"))
                        .unwrap_or_default(),
                    _ => String::new(),
                };
                println!("$literal\t{}\t{}{}\t{lit}", c.ident, self.0, c.ident);
                visit::visit_item(self, item);
            }
            Item::Struct(s) => println!("{}\t{}\t{}", self.0, s.ident, fields(&s.fields)),
            Item::Enum(e) => {
                let mut tag = Some(0u128);
                for v in &e.variants {
                    if v.attrs.iter().any(|a| a.path().is_ident("default")) {
                        println!("{}\t{}#default\t{}", self.0, e.ident, v.ident);
                    }
                    if let Some((_, expr)) = &v.discriminant {
                        tag = match expr {
                            syn::Expr::Lit(syn::ExprLit {
                                lit: syn::Lit::Int(i),
                                ..
                            }) => i.base10_parse().ok(),
                            _ => None,
                        };
                    }
                    println!(
                        "{}\t{}\t{}\t{}\t{}",
                        self.0,
                        e.ident,
                        v.ident,
                        tag.map(|i| i.to_string()).unwrap_or_default(),
                        fields(&v.fields)
                    );
                    tag = tag.and_then(|t| t.checked_add(1));
                }
            }
            Item::Mod(m) => {
                let n = self.0.len();
                self.0.push_str(&format!("{}::", m.ident));
                visit::visit_item(self, item);
                self.0.truncate(n);
            }
            _ => visit::visit_item(self, item),
        }
    }
}
// Retain non-matching signatures as well to detect ambiguous short names.
fn record(owner: &str, sig: &syn::Signature, body: &syn::Block) {
    let name = &sig.ident;
    let n = sig.inputs.len();
    println!(
        "$chain\t{owner}/{name}/{n}\t{}",
        chain::function(owner, sig, body).unwrap_or_default()
    );
    let input = operands(owner, sig, body);
    let get = |f: fn(&str, &[String], &syn::Expr) -> Option<String>| {
        input
            .as_ref()
            .and_then(|(names, e)| f(owner, names, e))
            .unwrap_or_default()
    };
    let expr = get(delegation);
    println!("$expr\t{owner}/{name}/{n}\t{}", get(expression));
    println!("$call\t{owner}/{name}/{n}\t{expr}");
}

fn operands<'a>(
    owner: &str,
    sig: &syn::Signature,
    body: &'a syn::Block,
) -> Option<(Vec<String>, &'a syn::Expr)> {
    use syn::{FnArg, Pat, Stmt};
    if !owner.is_empty() && sig.receiver().is_none() && sig.ident != "new" && sig.ident != "default"
    {
        return None;
    }
    let [Stmt::Expr(expr, semi)] = body.stmts.as_slice() else {
        return None;
    };
    if semi.is_some() && !matches!(sig.output, syn::ReturnType::Default) {
        return None;
    }
    let mut names = Vec::new();
    for input in &sig.inputs {
        names.push(match input {
            FnArg::Receiver(_) => "self".to_string(),
            FnArg::Typed(t) => match &*t.pat {
                Pat::Ident(p) if p.by_ref.is_none() && p.subpat.is_none() => p.ident.to_string(),
                Pat::Wild(_) => String::new(),
                _ => return None,
            },
        });
    }
    Some((names, expr))
}

fn path(owner: &str, p: &syn::Path) -> String {
    p.segments
        .iter()
        .map(|s| {
            if s.ident == "Self" {
                owner.to_owned()
            } else {
                s.ident.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("::")
}

// Restrict expression contracts to operands with an unambiguous source origin.
fn expression(owner: &str, names: &[String], expr: &syn::Expr) -> Option<String> {
    use syn::{Expr, Lit, Member, UnOp};
    fn field(member: &Member) -> String {
        match member {
            Member::Named(name) => name.to_string(),
            Member::Unnamed(n) => n.index.to_string(),
        }
    }
    fn value(e: &Expr, names: &[String]) -> Option<String> {
        Some(match e {
            Expr::Path(p) => format!(
                "arg{}",
                names
                    .iter()
                    .position(|n| !n.is_empty() && p.path.is_ident(n.as_str()))?
            ),
            Expr::Reference(r) => value(&r.expr, names)?,
            Expr::Unary(u) if matches!(u.op, UnOp::Deref(_)) => value(&u.expr, names)?,
            Expr::Field(f) => format!("{}.{}", value(&f.base, names)?, field(&f.member)),
            Expr::Lit(l) => match &l.lit {
                Lit::Int(i) => i.base10_digits().to_owned(),
                Lit::Byte(b) => b.value().to_string(),
                Lit::Bool(b) => b.value.to_string(),
                Lit::Str(s) if s.value().is_ascii() => format!("{:?}", s.value()),
                _ => return None,
            },
            _ => return None,
        })
    }
    let (mut call, args) = match expr {
        Expr::Call(c) => {
            let Expr::Path(f) = &*c.func else { return None };
            if f.qself.is_some() {
                return None;
            }
            (path(owner, &f.path), &c.args)
        }
        Expr::MethodCall(m) => (
            format!("{}\t{}", m.method, value(&m.receiver, names)?),
            &m.args,
        ),
        Expr::Tuple(t) => ("#tuple".to_owned(), &t.elems),
        Expr::Struct(s) if s.rest.is_none() && s.qself.is_none() => {
            let mut record = format!("#{}", path(owner, &s.path));
            for f in &s.fields {
                record.push_str(&format!(
                    "\t{}={}",
                    field(&f.member),
                    value(&f.expr, names)?
                ));
            }
            return Some(record);
        }
        Expr::Binary(b) => {
            use syn::BinOp::*;
            let op = match b.op {
                Eq(_) => "Eq",
                Ne(_) => "Ne",
                Lt(_) => "Lt",
                Gt(_) => "Gt",
                Le(_) => "Le",
                Ge(_) => "Ge",
                _ => return None,
            };
            return Some(format!(
                "{op}\t{}\t{}",
                value(&b.left, names)?,
                value(&b.right, names)?
            ));
        }
        _ => return Some(format!("#value\t{}", value(expr, names)?)),
    };
    for a in args {
        call.push('\t');
        call.push_str(&value(a, names)?);
    }
    Some(call)
}

fn delegation(owner: &str, names: &[String], expr: &syn::Expr) -> Option<String> {
    use syn::{Expr, Lit};
    let (mut call, args) = match expr {
        Expr::Call(c) => {
            let Expr::Path(p) = &*c.func else { return None };
            if p.qself.is_some() {
                return None;
            }
            (path(owner, &p.path), &c.args)
        }
        Expr::MethodCall(c) if matches!(&*c.receiver, Expr::Path(p) if p.path.is_ident("self")) => {
            (format!("{owner}::{}\t#0", c.method), &c.args)
        }
        _ => return None,
    };
    for a in args {
        let token = match a {
            Expr::Path(p) => format!(
                "#{}",
                names
                    .iter()
                    .position(|s| !s.is_empty() && p.path.is_ident(s.as_str()))?
            ),
            Expr::Lit(x) => match &x.lit {
                Lit::Int(i) => i.base10_digits().to_owned(),
                Lit::Bool(b) => b.value.to_string(),
                _ => return None,
            },
            _ => return None,
        };
        call.push('\t');
        call.push_str(&token);
    }
    Some(call)
}

fn fields(fs: &Fields) -> String {
    let mut names = vec![
        match fs {
            Fields::Named(_) => "named",
            Fields::Unnamed(_) => "tuple",
            Fields::Unit => "unit",
        }
        .to_owned(),
    ];
    for (i, f) in fs.iter().enumerate() {
        names.push(
            f.ident
                .as_ref()
                .map(|id| id.to_string())
                .unwrap_or_else(|| i.to_string()),
        );
    }
    names.join(" ")
}
fn main() {
    let paths = std::env::args().skip(1);
    #[cfg(feature = "lines")]
    if std::env::args().nth(1).as_deref() == Some("--closures") {
        for path in paths.skip(1) {
            println!("@{path}");
            let text = std::fs::read_to_string(&path).unwrap();
            chain::Closures(String::new()).visit_file(&syn::parse_file(&text).unwrap());
        }
        return;
    }
    for path in paths {
        let text = std::fs::read_to_string(&path).unwrap();
        match syn::parse_file(&text) {
            Ok(file) => {
                println!("@{path}");
                Shapes(String::new()).visit_file(&file);
            }
            Err(e) => panic!("{path}: {e}"),
        }
    }
}
