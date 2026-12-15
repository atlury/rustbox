//! Source roles for the host-only review. Later, nested items override outer roles.
#![forbid(unsafe_code)]

use proc_macro2::{Span, TokenStream, TokenTree};
use std::{fs, io};
use syn::{
    Item, Meta, Token,
    punctuated::Punctuated,
    spanned::Spanned,
    visit::{self, Visit},
};

#[derive(Clone, Default)]
struct Line {
    kind: &'static str,
    item: String,
    first: usize,
    last: usize,
    token: bool,
    test: bool,
}

struct Source(Vec<Line>);

impl Source {
    fn mark(&mut self, span: Span, kind: &'static str, name: String) {
        for line in &mut self.0[span.start().line - 1..span.end().line] {
            line.kind = kind;
            line.first = span.start().line;
            line.last = span.end().line;
            line.item.clone_from(&name);
        }
    }

    fn tokens(&mut self, tokens: TokenStream) {
        for token in tokens {
            if let TokenTree::Group(group) = token {
                self.0[group.span_open().start().line - 1].token = true;
                self.0[group.span_close().start().line - 1].token = true;
                self.tokens(group.stream());
            } else {
                let span = token.span();
                for line in &mut self.0[span.start().line - 1..span.end().line] {
                    line.token = true;
                }
            }
        }
    }

    fn test(&mut self, span: Span, attrs: &[syn::Attribute]) {
        fn requires_test(meta: &Meta) -> bool {
            meta.path().is_ident("test")
                || match meta {
                    Meta::List(list) if list.path.is_ident("all") => list
                        .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                        .is_ok_and(|terms| terms.iter().any(requires_test)),
                    _ => false,
                }
        }
        if attrs.iter().any(|a| {
            a.path().is_ident("test")
                || a.path().is_ident("cfg")
                    && a.parse_args::<Meta>()
                        .is_ok_and(|meta| requires_test(&meta))
        }) {
            for line in &mut self.0[span.start().line - 1..span.end().line] {
                line.test = true;
            }
        }
    }
}

impl Visit<'_> for Source {
    fn visit_item(&mut self, item: &Item) {
        let (kind, name, attrs) = match item {
            Item::Fn(n) => ("function", n.sig.ident.to_string(), &n.attrs),
            Item::Mod(n) => ("module", n.ident.to_string(), &n.attrs),
            Item::Enum(n) => ("enum", n.ident.to_string(), &n.attrs),
            Item::Struct(n) => ("struct", n.ident.to_string(), &n.attrs),
            Item::Union(n) => ("union", n.ident.to_string(), &n.attrs),
            Item::Trait(n) => ("trait", n.ident.to_string(), &n.attrs),
            Item::Type(n) => ("type", n.ident.to_string(), &n.attrs),
            Item::Static(n) => ("static", n.ident.to_string(), &n.attrs),
            Item::Const(n) => ("const", n.ident.to_string(), &n.attrs),
            Item::Use(n) => ("import", String::new(), &n.attrs),
            Item::ExternCrate(n) => ("crate", n.ident.to_string(), &n.attrs),
            Item::Impl(n) => ("impl", String::new(), &n.attrs),
            Item::ForeignMod(n) => ("foreign", String::new(), &n.attrs),
            Item::Macro(n) => (
                "macro",
                n.mac.path.segments.last().unwrap().ident.to_string(),
                &n.attrs,
            ),
            _ => return visit::visit_item(self, item),
        };
        self.test(item.span(), attrs);
        self.mark(item.span(), kind, name);
        visit::visit_item(self, item);
    }

    fn visit_impl_item_fn(&mut self, f: &syn::ImplItemFn) {
        self.test(f.span(), &f.attrs);
        self.mark(f.span(), "method", f.sig.ident.to_string());
        visit::visit_impl_item_fn(self, f);
    }

    fn visit_trait_item_fn(&mut self, f: &syn::TraitItemFn) {
        let kind = if f.default.is_some() {
            "trait method"
        } else {
            "trait declaration"
        };
        self.mark(f.span(), kind, f.sig.ident.to_string());
        visit::visit_trait_item_fn(self, f);
    }
}

fn main() {
    for path in io::stdin().lines().map(Result::unwrap) {
        let text = fs::read_to_string(&path).unwrap();
        let mut src = Source(vec![
            Line {
                kind: "file",
                first: 1,
                last: text.lines().count(),
                ..Line::default()
            };
            text.lines().count()
        ]);
        let ast = syn::parse_file(&text).unwrap_or_else(|e| panic!("{path} {e}"));
        src.visit_file(&ast);
        src.tokens(text.parse().unwrap());
        for (i, (line, text)) in src.0.iter().zip(text.lines()).enumerate() {
            let text = text.trim_start();
            let role = if text.is_empty() {
                "blank"
            } else if !line.token || text.starts_with("///") || text.starts_with("//!") {
                "comment"
            } else if line.test || path.contains("/tests/") {
                "test"
            } else {
                line.kind
            };
            println!(
                "{path}\t{}\t{role}\t{}\t{}\t{}",
                i + 1,
                line.item,
                line.first,
                line.last
            );
        }
    }
}
