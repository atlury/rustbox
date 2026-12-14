#![forbid(unsafe_code)]
use syn::{
    Fields, Item,
    visit::{self, Visit},
};
struct Shapes(String);
impl Visit<'_> for Shapes {
    fn visit_item(&mut self, item: &Item) {
        match item {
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
