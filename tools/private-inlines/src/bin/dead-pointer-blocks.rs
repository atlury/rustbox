// SPDX-License-Identifier: 0BSD
//! Select pointer-bearing unit blocks guarded by the translator's literal 0 != 0.
use std::{collections::BTreeMap, error::Error, fs, io, path::PathBuf};
use syn::visit::{self, Visit};
use syn::{Attribute, BinOp, Block, Expr, ExprIf, Item, Lit, Macro, Stmt, TypePtr};

fn plain_zero(expr: &Expr) -> bool {
    matches!(expr, Expr::Lit(e) if e.attrs.is_empty() && matches!(&e.lit, Lit::Int(n) if n.to_string() == "0"))
}

fn always_false(expr: &Expr) -> bool {
    match expr {
        Expr::Paren(e) if e.attrs.is_empty() => always_false(&e.expr),
        Expr::Binary(e) if e.attrs.is_empty() => match e.op {
            BinOp::Ne(_) => plain_zero(&e.left) && plain_zero(&e.right),
            BinOp::And(_) => always_false(&e.left),
            BinOp::Or(_) => always_false(&e.left) && always_false(&e.right),
            _ => false,
        },
        _ => false,
    }
}

#[derive(Default)]
struct Contents {
    pointers: usize,
    excluded: bool,
}

impl<'ast> Visit<'ast> for Contents {
    fn visit_type_ptr(&mut self, ty: &'ast TypePtr) {
        self.pointers += 1;
        visit::visit_type_ptr(self, ty);
    }
    fn visit_item(&mut self, _: &'ast Item) {
        self.excluded = true;
    }
    fn visit_macro(&mut self, _: &'ast Macro) {
        self.excluded = true;
    }
    fn visit_attribute(&mut self, _: &'ast Attribute) {
        self.excluded = true;
    }
}

fn unused_unit_body(block: &Block) -> Option<(usize, usize, usize)> {
    // Leave the inferred value type of every arm untouched. An expression
    // without its terminating semicolon can have a non-unit result.
    if matches!(block.stmts.last(), Some(Stmt::Expr(_, None))) {
        return None;
    }
    let mut contents = Contents::default();
    contents.visit_block(block);
    if contents.excluded || contents.pointers == 0 {
        return None;
    }
    Some((
        block.brace_token.span.open().byte_range().end,
        block.brace_token.span.close().byte_range().start,
        contents.pointers,
    ))
}

#[derive(Default)]
struct Blocks(Vec<(usize, usize, usize)>);

impl<'ast> Visit<'ast> for Blocks {
    // Dead source can still determine the captures and drop behavior of a
    // closure or future. Only inspect ordinary, non-capturing function bodies.
    fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {}
    fn visit_expr_async(&mut self, _: &'ast syn::ExprAsync) {}
    fn visit_expr_const(&mut self, _: &'ast syn::ExprConst) {}
    fn visit_item(&mut self, _: &'ast Item) {}

    fn visit_expr_if(&mut self, branch: &'ast ExprIf) {
        if branch.attrs.is_empty() && always_false(&branch.cond) {
            if let Some(span) = unused_unit_body(&branch.then_branch) {
                self.0.push(span);
                if let Some((_, alternative)) = &branch.else_branch {
                    self.visit_expr(alternative);
                }
                return;
            }
        }
        visit::visit_expr_if(self, branch);
    }
}

fn scan(file: &syn::File) -> Blocks {
    let mut blocks = Blocks::default();
    for item in &file.items {
        if let Item::Fn(f) = item {
            if f.sig.asyncness.is_none() && f.sig.constness.is_none() {
                blocks.visit_block(&f.block);
            }
        }
    }
    blocks
}

fn main() -> Result<(), Box<dyn Error>> {
    let root = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("expected source directory")?,
    );
    let ids: Vec<String> = serde_json::from_reader(io::stdin().lock())?;
    let mut output = BTreeMap::new();
    for id in ids {
        if id.len() != 64 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err("expected compiler source digest".into());
        }
        let source = fs::read_to_string(root.join(&id))?;
        let file = syn::parse_file(&source)?;
        let mut blocks = scan(&file).0;
        // An ASCII-space replacement preserves byte and character columns.
        blocks.retain(|&(start, end, _)| source.as_bytes()[start..end].is_ascii());
        output.insert(id, blocks);
    }
    serde_json::to_writer(io::stdout().lock(), &output)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counts(body: &str) -> Vec<usize> {
        let file = syn::parse_file(&format!("fn check() {{ {body} }}")).unwrap();
        scan(&file).0.iter().map(|r| r.2).collect()
    }

    #[test]
    fn false_short_circuit_with_unit_body_only() {
        for cond in [
            "0 != 0",
            "0 != 0 && check()",
            "(0 != 0 && a()) || (0 != 0 && b())",
        ] {
            assert_eq!(
                counts(&format!("if {cond} {{ let a: *const u8 = x; }}")),
                [1]
            );
        }
        for cond in [
            "check() && 0 != 0",
            "0 != 0 || check()",
            "1 != 0",
            "false",
            "0u8 != 0",
        ] {
            assert!(counts(&format!("if {cond} {{ let a: *const u8 = x; }}")).is_empty());
        }
        for body in [
            "x as *const u8",
            "extern \"C\" { fn helper(p: *const u8); }",
            "let p: *mut u8 = x; effect!();",
            "#[cfg(feature=\"flag\")] let x: *mut u8 = p;",
        ] {
            assert!(counts(&format!("if 0 != 0 {{ {body} }}")).is_empty());
        }
    }

    #[test]
    fn does_not_change_capture_sets() {
        for body in [
            "let c = move || { if 0 != 0 { let _: *mut u8 = get(&x); } };",
            "let f = async move { if 0 != 0 { let _: *mut u8 = get(&x); } };",
            "async fn f(x: String) { if 0 != 0 { let _: *mut u8 = get(&x); } }",
        ] {
            assert!(counts(body).is_empty());
        }
    }

    #[test]
    fn preserves_alternatives_and_selects_disjoint_spans() {
        let body = "if 0 != 0 { if 0 != 0 { let p: *const u8 = x; }; let q: *mut u8 = y; }
                    else if 0 != 0 { let s: *mut u8 = x; }";
        assert_eq!(counts(body), [2, 1]);
    }
}
