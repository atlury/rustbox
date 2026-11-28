// SPDX-License-Identifier: 0BSD
//! Compare foreign signatures through unconditional aliases ending in absolute core C scalar types.
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::path::{Component, Path};
use syn::spanned::Spanned;
use syn::{Item, Type};

#[allow(dead_code)] // The included standalone scanner has its own CLI entry point.
mod signatures {
    // Keep the original scanner and the historical compiler receipts reproducible.
    include!("scalar-ffi.rs");

    pub(super) fn rows(source: &str) -> Result<Vec<Entry>, syn::Error> {
        scan(source)
    }

    pub(super) fn absolute_scalar(ty: &Type) -> Option<String> {
        scalar(ty, &BTreeMap::new()).filter(|name| name.starts_with("::core::ffi::"))
    }
}

fn project(source: &str) -> Result<String, Box<dyn Error>> {
    let ast = syn::parse_file(source)?;
    let mut resolved = BTreeMap::new();
    let mut pending = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut repeated = BTreeSet::new();
    for item in &ast.items {
        let Item::Type(alias) = item else { continue };
        let name = alias.ident.to_string();
        if !seen.insert(name.clone()) {
            repeated.insert(name.clone());
        }
        if !alias.attrs.is_empty()
            || !alias.generics.params.is_empty()
            || alias.generics.where_clause.is_some()
        {
            continue;
        }
        if let Some(target) = signatures::absolute_scalar(&alias.ty) {
            resolved.insert(name, target);
        } else if let Type::Path(path) = alias.ty.as_ref() {
            if let Some(id) = path.path.get_ident().filter(|_| path.qself.is_none()) {
                pending.insert(name, (id.to_string(), alias.span().byte_range()));
            }
        }
    }
    for name in &repeated {
        resolved.remove(name);
        pending.remove(name);
    }
    let mut projection = source.as_bytes().to_vec();
    loop {
        let old = pending.len();
        pending.retain(|name, (dependency, range)| {
            let Some(target) = resolved.get(dependency).cloned() else {
                return true;
            };
            // Keep the original extern declaration offsets. Only this syntax view sees the appended aliases.
            for b in &mut projection[range.clone()] {
                if !b.is_ascii_whitespace() {
                    *b = b' ';
                }
            }
            projection.extend_from_slice(format!("\ntype {name} = {target};\n").as_bytes());
            resolved.insert(name.clone(), target);
            false
        });
        if pending.len() == old {
            break;
        }
    }
    Ok(String::from_utf8(projection)?)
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
            return Err("unexpected compiler input path".into());
        }
        let source = std::fs::read_to_string(Path::new(&root).join(path))?;
        let rows = signatures::rows(&project(&source)?)?;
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
    fn follows_only_unconditional_chains_and_preserves_spans() {
        let source = r#"
type Word = Basic;
type Number = Word;
type Basic = ::core::ffi::c_uint;
#[cfg(x)] type Maybe = Basic;
#[cfg(y)] type Both = Basic;
type Both = Basic;
type A = B;
type B = A;
extern "C" {
    fn good(p: *const Number);
    fn conditional(p: *const Maybe);
    fn duplicate(p: *const Both);
    fn cyclic(p: *const A);
    fn opaque(p: *const Other);
}"#;
        let rows = signatures::rows(&project(source).unwrap()).unwrap();
        assert_eq!(rows.len(), 1);
        let (signature, start, end, block) = &rows[0];
        assert_eq!(signature, "fn good(a0: *const ::core::ffi::c_uint);");
        assert_eq!(&source[*start..*end], "fn good(p: *const Number);");
        assert_eq!(&source[*block - 1..*block], "}");
    }
}
