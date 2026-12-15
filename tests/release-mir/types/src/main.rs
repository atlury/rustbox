#![forbid(unsafe_code)]
use syn::{
    Fields, Item,
    visit::{self, Visit},
};
struct Shapes(String);
impl Visit<'_> for Shapes {
    fn visit_item(&mut self, item: &Item) {
        match item {
            Item::Fn(f) => {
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
                            record(&owner, &f.sig, &f.block);
                        }
                    }
                }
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
    let expr = delegation(owner, sig, body).unwrap_or_default();
    println!("$call\t{owner}/{name}/{n}\t{expr}");
}

fn delegation(owner: &str, sig: &syn::Signature, body: &syn::Block) -> Option<String> {
    use syn::{Expr, FnArg, Lit, Pat, Stmt};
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
    let (mut call, args) = match expr {
        Expr::Call(c) => {
            let Expr::Path(p) = &*c.func else { return None };
            if p.qself.is_some() {
                return None;
            }
            let path = p
                .path
                .segments
                .iter()
                .map(|s| match s.ident.to_string().as_str() {
                    "Self" => owner.to_owned(),
                    other => other.to_owned(),
                })
                .collect::<Vec<_>>()
                .join("::");
            (path, &c.args)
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
    for path in std::env::args().skip(1) {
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
