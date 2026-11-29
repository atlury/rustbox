// SPDX-License-Identifier: 0BSD
use std::collections::BTreeMap;
use std::{error::Error, fs, io, path::PathBuf};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{BinOp, ExprBinary, ExprBlock, ForeignItem, Item, ItemFn, Visibility};

struct Sites<'a> {
    data: &'a str,
    ranges: Vec<(&'static str, usize, usize)>,
}

impl<'ast> Visit<'ast> for Sites<'_> {
    fn visit_expr_binary(&mut self, item: &'ast ExprBinary) {
        if matches!(item.op, BinOp::BitAnd(_)) {
            let range = item.span().byte_range();
            if self.data[range.clone()].contains("__ctype_b_loc") {
                self.ranges.push(("mask", range.start, range.end));
            }
        }
        visit::visit_expr_binary(self, item);
    }

    fn visit_expr_block(&mut self, item: &'ast ExprBlock) {
        let range = item.span().byte_range();
        let body = self.data[range.clone()]
            .trim_start_matches('{')
            .trim_start();
        if body.starts_with("let mut __res:") && body.contains("__ctype_to") {
            self.ranges.push(("case_block", range.start, range.end));
        }
        visit::visit_expr_block(self, item);
    }

    fn visit_item_fn(&mut self, item: &'ast ItemFn) {
        if item.sig.ident == "tolower" || item.sig.ident == "toupper" {
            let range = item.span().byte_range();
            self.ranges.push(("case_function", range.start, range.end));
        }
        visit::visit_item_fn(self, item);
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let root = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("expected source directory")?,
    );
    let names: Vec<String> = serde_json::from_reader(io::stdin().lock())?;
    let mut output = BTreeMap::new();
    for name in names {
        if name.len() != 64 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("expected a compiler module hash".into());
        }
        let data = fs::read_to_string(root.join(&name))?;
        let tree = syn::parse_file(&data)?;
        let mut sites = Sites {
            data: &data,
            ranges: Vec::new(),
        };
        // Only unadorned, top-level C bindings are eligible. Literals, macro bodies,
        // attributed imports, public reexports and nested modules cannot supply one.
        for item in &tree.items {
            match item {
                Item::Use(u) if u.attrs.is_empty() && matches!(u.vis, Visibility::Inherited) => {
                    let range = u.span().byte_range();
                    if data[range.clone()].contains("__ctype_") {
                        sites.ranges.push(("getter_import", range.start, range.end));
                    }
                }
                Item::ForeignMod(block)
                    if block.attrs.is_empty()
                        && block.abi.name.as_ref().map(|n| n.value()).as_deref() == Some("C") =>
                {
                    for member in &block.items {
                        if let ForeignItem::Fn(f) = member {
                            if f.attrs.is_empty() && f.sig.ident.to_string().starts_with("__ctype_")
                            {
                                let range = f.span().byte_range();
                                sites.ranges.push(("getter_decl", range.start, range.end));
                            }
                        }
                    }
                }
                Item::Const(c) if c.attrs.is_empty() && c.ident.to_string().starts_with("_IS") => {
                    let range = c.span().byte_range();
                    sites.ranges.push(("mask_flag", range.start, range.end));
                }
                _ => {}
            }
        }
        sites.visit_file(&tree);
        output.insert(name, sites.ranges);
    }
    serde_json::to_writer(io::stdout().lock(), &output)?;
    Ok(())
}
