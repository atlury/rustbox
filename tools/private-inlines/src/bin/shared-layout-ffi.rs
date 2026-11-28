// SPDX-License-Identifier: 0BSD
//! Share signatures only when nominal pointees resolve to the very same crate item.
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::path::{Component, Path};
use syn::{FnArg, ForeignItem, Item, ReturnType, Type, UseTree, Visibility};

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

fn scan(source: &str) -> Result<Vec<(String, usize, usize, usize)>, syn::Error> {
    let file = syn::parse_file(source)?;
    // Builtin spellings in a canonical signature must denote the same types everywhere.
    if file.items.iter().any(|item| match item {
        Item::Mod(_) | Item::Macro(_) => true,
        Item::Type(t) => primitive(&t.ident),
        Item::Struct(t) => primitive(&t.ident),
        Item::Enum(t) => primitive(&t.ident),
        Item::Union(t) => primitive(&t.ident),
        Item::Trait(t) => primitive(&t.ident),
        Item::TraitAlias(t) => primitive(&t.ident),
        Item::ExternCrate(c) => primitive(c.rename.as_ref().map_or(&c.ident, |(_, name)| name)),
        Item::Use(u) => imports_primitive(&u.tree),
        _ => false,
    }) {
        return Ok(Vec::new());
    }
    let mut names = BTreeMap::new();
    let mut aliases = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut repeated = BTreeSet::new();
    for item in &file.items {
        let name = match item {
            Item::Use(u) if u.leading_colon.is_none() => {
                let Some((name, path)) = shared_item(&u.tree) else {
                    continue;
                };
                if u.attrs.is_empty() && matches!(u.vis, Visibility::Public(_)) {
                    names.insert(name.clone(), path);
                }
                name
            }
            Item::Type(t) => {
                let name = t.ident.to_string();
                if t.attrs.is_empty()
                    && t.generics.params.is_empty()
                    && t.generics.where_clause.is_none()
                    && matches!(t.ty.as_ref(), Type::Path(_))
                {
                    aliases.insert(name.clone(), t.ty.as_ref());
                }
                name
            }
            Item::Struct(s) => s.ident.to_string(),
            Item::Union(u) => u.ident.to_string(),
            Item::Enum(e) => e.ident.to_string(),
            _ => continue,
        };
        if !seen.insert(name.clone()) {
            repeated.insert(name);
        }
    }
    for name in repeated {
        names.remove(&name);
        aliases.remove(&name);
    }
    loop {
        let count = aliases.len();
        aliases.retain(|name, ty| {
            let Some(target) = original::canonical(ty, &names) else {
                return true;
            };
            names.insert(name.clone(), target);
            false
        });
        if aliases.len() == count {
            break;
        }
    }
    let mut result = Vec::new();
    for item in &file.items {
        let Item::ForeignMod(block) = item else {
            continue;
        };
        if !block.attrs.is_empty()
            || block.abi.name.as_ref().map(|n| n.value()).as_deref() != Some("C")
        {
            continue;
        }
        for decl in &block.items {
            let ForeignItem::Fn(f) = decl else { continue };
            let s = &f.sig;
            if !f.attrs.is_empty()
                || !matches!(f.vis, Visibility::Inherited)
                || s.variadic.is_some()
                || s.unsafety.is_some()
                || s.abi.is_some()
                || !s.generics.params.is_empty()
            {
                continue;
            }
            let params: Option<Vec<_>> = s
                .inputs
                .iter()
                .enumerate()
                .map(|(index, arg)| {
                    let FnArg::Typed(arg) = arg else { return None };
                    if !arg.attrs.is_empty() {
                        return None;
                    }
                    Some(format!(
                        "a{index}: {}",
                        original::canonical(&arg.ty, &names)?
                    ))
                })
                .collect();
            let Some(params) = params else { continue };
            let ret = match &s.output {
                ReturnType::Default => String::new(),
                ReturnType::Type(_, ty) => {
                    let Some(resolved) = original::canonical(ty, &names) else {
                        continue;
                    };
                    format!(" -> {resolved}")
                }
            };
            let signature = format!("fn {}({}){ret};", s.ident, params.join(", "));
            if signature.contains("crate::") && signature.contains('*') {
                result.push((
                    signature,
                    s.fn_token.span.byte_range().start,
                    f.semi_token.span.byte_range().end,
                    block.brace_token.span.close().byte_range().end,
                ));
            }
        }
    }
    Ok(result)
}

fn main() -> Result<(), Box<dyn Error>> {
    let root = std::env::args_os()
        .nth(1)
        .ok_or("expected compiler source directory")?;
    let files: BTreeSet<String> = serde_json::from_reader(std::io::stdin().lock())?;
    let mut result = BTreeMap::new();
    for module in files {
        let path = Path::new(&module);
        if path.extension().is_none_or(|s| s != "rs")
            || !path.components().all(|c| matches!(c, Component::Normal(_)))
        {
            return Err("expected a crate-relative Rust path".into());
        }
        let rows = scan(&std::fs::read_to_string(Path::new(&root).join(path))?)?;
        if !rows.is_empty() {
            result.insert(module, rows);
        }
    }
    serde_json::to_writer(std::io::stdout().lock(), &result)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nominal_identity_and_conditional_declarations() {
        let body = r#"
pub use crate::foo::State;
type Local = State;
#[cfg(test)] pub use crate::foo::Maybe;
type Opaque = *mut State;
extern "C" {
 fn call(x: *mut Local, n: usize) -> *const State;
 fn conditional(x: *mut Maybe);
 fn unknown(x: *mut Different);
 fn hidden(x: Opaque);
 #[link_name="external"] fn renamed(x: *mut State);
}"#;
        let rows = scan(body).unwrap();
        for extra in [
            "type u8 = u16;",
            "use crate::more::*;",
            "use crate::something as usize;",
        ] {
            assert!(scan(&format!("{extra}\n{body}")).unwrap().is_empty());
        }
        assert_eq!(rows.len(), 1);
        let (sig, start, end, _) = &rows[0];
        assert_eq!(
            sig,
            "fn call(a0: *mut crate::foo::State, a1: usize) -> *const crate::foo::State;"
        );
        assert_eq!(
            &body[*start..*end],
            "fn call(x: *mut Local, n: usize) -> *const State;"
        );
        assert_ne!(
            rows[0].0,
            scan(&body.replace("crate::foo", "crate::bar")).unwrap()[0].0
        );
    }
}
