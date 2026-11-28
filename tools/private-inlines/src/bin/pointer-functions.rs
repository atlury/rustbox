// SPDX-License-Identifier: 0BSD
use std::{collections::BTreeMap, error::Error, fs, io, path::PathBuf};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{ExprMethodCall, ExprUnary, Item, ItemFn, TypePtr, UnOp};

#[derive(Default)]
struct Counts {
    pointers: usize,
    derefs: usize,
    offsets: usize,
}

impl<'ast> Visit<'ast> for Counts {
    fn visit_type_ptr(&mut self, ty: &'ast TypePtr) {
        self.pointers += 1;
        visit::visit_type_ptr(self, ty);
    }

    fn visit_expr_unary(&mut self, expr: &'ast ExprUnary) {
        self.derefs += usize::from(matches!(expr.op, UnOp::Deref(_)));
        visit::visit_expr_unary(self, expr);
    }

    fn visit_expr_method_call(&mut self, expr: &'ast ExprMethodCall) {
        if expr.method == "offset" || expr.method == "wrapping_offset" {
            self.offsets += 1;
        }
        visit::visit_expr_method_call(self, expr);
    }

    // A nested item's declarations and operations do not belong to its caller.
    fn visit_item(&mut self, _: &'ast Item) {}
}

fn inspect(f: &ItemFn) -> Option<(String, usize, usize, usize, usize, usize)> {
    if !f
        .sig
        .abi
        .as_ref()
        .is_some_and(|abi| abi.name.as_ref().is_some_and(|name| name.value() == "C"))
    {
        return None;
    }
    let mut counts = Counts::default();
    counts.visit_signature(&f.sig);
    counts.visit_block(&f.block);
    (counts.pointers > 0).then(|| {
        let span = f.span().byte_range();
        (
            f.sig.ident.to_string(),
            span.start,
            span.end,
            counts.pointers,
            counts.derefs,
            counts.offsets,
        )
    })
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
        let rows: Vec<_> = file
            .items
            .iter()
            .filter_map(|item| {
                if let Item::Fn(f) = item {
                    inspect(f)
                } else {
                    None
                }
            })
            .collect();
        output.insert(id, rows);
    }
    serde_json::to_writer(io::stdout().lock(), &output)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_only_the_enclosing_function() {
        let item = syn::parse_str(
            r#"unsafe extern "C" fn read(p: *mut *const u8) -> u8 {
            fn local(q: *const u8) { let _ = unsafe { *q }; }
            let _ = "*const is text"; **p.offset(1)
        }"#,
        )
        .unwrap();
        let (_, _, _, pointers, derefs, offsets) = inspect(&item).unwrap();
        assert_eq!((pointers, derefs, offsets), (2, 2, 1));
    }
}
