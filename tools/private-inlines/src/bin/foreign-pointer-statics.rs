// SPDX-License-Identifier: 0BSD
//! Group imports of the same C object by symbol, Rust mutability and complete pointee type.
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::path::{Component, Path};
use syn::spanned::Spanned;
use syn::{ForeignItem, Item, StaticMutability, Type, Visibility};

#[allow(dead_code)]
mod types {
    use super::*;
    use syn::UseTree;
    #[allow(dead_code)]
    mod original {
        include!("scalar-ffi.rs");

        pub(super) fn canonical(ty: &Type, names: &BTreeMap<String, String>) -> Option<String> {
            ffi_type(ty, names)
        }
    }

    fn shared_item(tree: &UseTree) -> Option<(String, String)> {
        let mut components = Vec::new();
        let mut node = tree;
        while let UseTree::Path(path) = node {
            components.push(path.ident.to_string());
            node = &path.tree;
        }
        let UseTree::Name(leaf) = node else {
            return None;
        };
        if components.first().map(String::as_str) != Some("crate") || components.len() < 2 {
            return None;
        }
        let name = leaf.ident.to_string();
        components.push(name.clone());
        Some((name, components.join("::")))
    }

    fn primitive(name: &syn::Ident) -> bool {
        matches!(
            name.to_string().as_str(),
            "u8" | "u16"
                | "u32"
                | "u64"
                | "usize"
                | "i8"
                | "i16"
                | "i32"
                | "i64"
                | "isize"
                | "f32"
                | "f64"
        )
    }

    fn imports_primitive(tree: &UseTree) -> bool {
        match tree {
            UseTree::Path(p) => imports_primitive(&p.tree),
            UseTree::Name(n) => primitive(&n.ident),
            UseTree::Rename(r) => primitive(&r.rename),
            UseTree::Group(g) => g.items.iter().any(imports_primitive),
            UseTree::Glob(_) => true,
        }
    }

    pub(super) fn bindings(items: &[Item]) -> Option<BTreeMap<String, String>> {
        let mut names = BTreeMap::new();
        let mut aliases = BTreeMap::new();
        let mut seen = BTreeSet::new();
        for item in items {
            let id = match item {
                Item::Mod(_) | Item::Macro(_) => return None,
                Item::Use(u) => {
                    if imports_primitive(&u.tree) {
                        return None;
                    }
                    let Some((id, path)) = shared_item(&u.tree) else {
                        continue;
                    };
                    if u.attrs.is_empty()
                        && u.leading_colon.is_none()
                        && matches!(u.vis, Visibility::Public(_))
                    {
                        names.insert(id.clone(), path);
                    }
                    if !seen.insert(id) {
                        return None;
                    }
                    continue;
                }
                Item::Type(t) => {
                    if t.attrs.is_empty()
                        && t.generics.params.is_empty()
                        && t.generics.where_clause.is_none()
                        && matches!(t.ty.as_ref(), Type::Path(_))
                    {
                        aliases.insert(t.ident.to_string(), t.ty.as_ref());
                    }
                    &t.ident
                }
                Item::Enum(e) => &e.ident,
                Item::Struct(s) => &s.ident,
                Item::Union(u) => &u.ident,
                Item::Trait(t) => &t.ident,
                Item::TraitAlias(t) => &t.ident,
                Item::ExternCrate(c) => c.rename.as_ref().map_or(&c.ident, |(_, id)| id),
                _ => continue,
            };
            if primitive(id) || !seen.insert(id.to_string()) {
                return None;
            }
        }
        loop {
            let count = aliases.len();
            aliases.retain(|id, ty| {
                let Some(target) = original::canonical(ty, &names) else {
                    return true;
                };
                names.insert(id.clone(), target);
                false
            });
            if count == aliases.len() {
                break;
            }
        }
        Some(names)
    }

    pub(super) fn pointer(ty: &Type, names: &BTreeMap<String, String>) -> Option<String> {
        if matches!(ty, Type::Ptr(_)) {
            original::canonical(ty, names)
        } else {
            None
        }
    }
}

fn scan(source: &str) -> Result<Vec<(String, usize, usize, usize)>, syn::Error> {
    if !source.contains("static") {
        return Ok(Vec::new());
    }
    let ast = syn::parse_file(source)?;
    let Some(names) = types::bindings(&ast.items) else {
        return Ok(Vec::new());
    };
    let mut rows = Vec::new();
    for item in &ast.items {
        let Item::ForeignMod(block) = item else {
            continue;
        };
        if !block.attrs.is_empty()
            || block.abi.name.as_ref().map(|n| n.value()).as_deref() != Some("C")
        {
            continue;
        }
        for decl in &block.items {
            let ForeignItem::Static(s) = decl else {
                continue;
            };
            if !s.attrs.is_empty()
                || !matches!(s.vis, Visibility::Inherited)
                || s.span().byte_range().start != s.static_token.span.byte_range().start
            {
                continue;
            }
            let mutable = match s.mutability {
                StaticMutability::Mut(_) => "mut ",
                StaticMutability::None => "",
                _ => continue,
            };
            let Some(ty) = types::pointer(&s.ty, &names) else {
                continue;
            };
            rows.push((
                format!("static {mutable}{}: {ty};", s.ident),
                s.static_token.span.byte_range().start,
                s.semi_token.span.byte_range().end,
                block.brace_token.span.close().byte_range().end,
            ));
        }
    }
    Ok(rows)
}

fn main() -> Result<(), Box<dyn Error>> {
    let root = std::env::args_os()
        .nth(1)
        .ok_or("expected compiler source directory")?;
    let files: BTreeSet<String> = serde_json::from_reader(std::io::stdin().lock())?;
    let mut found = BTreeMap::new();
    for file in files {
        let path = Path::new(&file);
        if path.extension().is_none_or(|x| x != "rs")
            || !path.components().all(|p| matches!(p, Component::Normal(_)))
        {
            return Err("expected crate-relative Rust source".into());
        }
        let rows = scan(&std::fs::read_to_string(Path::new(&root).join(path))?)?;
        if !rows.is_empty() {
            found.insert(file, rows);
        }
    }
    serde_json::to_writer(std::io::stdout().lock(), &found)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preserves_storage_and_nominal_identity() {
        let source = r#"
pub use crate::streams::State;
type FILE = State;
type Word = ::core::ffi::c_uint;
type Uid = Word;
extern "C" {
    static mut stream: *mut FILE;
    static fixed: *const *mut Uid;
    #[link_name="other"] static mut renamed: *mut FILE;
    #[thread_local] static mut tls: *mut Uid;
    pub static mut visible: *mut Uid;
    safe static special: *const Uid;
    static unknown: *const Private;
}
"#;
        let rows = scan(source).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].0, "static mut stream: *mut crate::streams::State;");
        assert_eq!(rows[1].0, "static fixed: *const *mut ::core::ffi::c_uint;");
        assert_eq!(
            &source[rows[0].1..rows[0].2],
            "static mut stream: *mut FILE;"
        );
        assert_ne!(
            scan(&source.replace("crate::streams", "crate::other")).unwrap()[0].0,
            rows[0].0
        );
        assert_ne!(
            scan(&source.replace("static mut stream", "static stream")).unwrap()[0].0,
            rows[0].0
        );
    }
}
