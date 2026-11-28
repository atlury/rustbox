// SPDX-License-Identifier: 0BSD
//! Find unannotated, private C functions whose callers are all in the same unused group.
use std::collections::BTreeMap;
use std::error::Error;
use std::path::{Component, Path};
use syn::spanned::Spanned;
use syn::{Item, Visibility};

#[allow(dead_code)]
mod closed {
    include!("closed-inlines.rs");

    pub(super) fn selected(
        source: &str,
        sites: &BTreeMap<String, usize>,
    ) -> Result<Plan, Box<dyn Error>> {
        plan(source, Some(sites))
    }
}

type Sites = BTreeMap<String, usize>;
type Plan = BTreeMap<String, ([usize; 2], bool)>;

fn scan(source: &str, diagnostics: Option<&Sites>) -> Result<Plan, Box<dyn Error>> {
    // The existing closure checker reads inline functions. Add attributes only in
    // its syntax view and give it just the selected C function name offsets.
    const INLINE: &str = "#[inline] ";
    let file = syn::parse_file(source)?;
    let mut projected = String::new();
    let mut sites = Sites::new();
    let mut ranges = BTreeMap::new();
    let mut last = 0;
    for item in file.items {
        let Item::Fn(f) = item else { continue };
        let sig = &f.sig;
        if !f.attrs.is_empty()
            || !matches!(f.vis, Visibility::Inherited)
            || sig.unsafety.is_none()
            || sig
                .abi
                .as_ref()
                .and_then(|a| a.name.as_ref())
                .map(|n| n.value())
                .as_deref()
                != Some("C")
        {
            continue;
        }
        let name = sig.ident.to_string();
        let position = sig.ident.span().byte_range().start;
        if diagnostics.is_some_and(|d| d.get(&name) != Some(&position)) {
            continue;
        }
        let span = f.span().byte_range();
        if ranges.contains_key(&name) {
            return Ok(Plan::new());
        }
        projected.push_str(&source[last..span.start]);
        let start = projected.len();
        projected.push_str(INLINE);
        sites.insert(name.clone(), projected.len() + position - span.start);
        ranges.insert(name, (span.clone(), start));
        last = span.start;
    }
    if ranges.is_empty() {
        return Ok(Plan::new());
    }
    projected.push_str(&source[last..]);
    let mut result = closed::selected(&projected, &sites)?;
    for (name, (bounds, _)) in &mut result {
        let (original, start) = &ranges[name];
        if bounds != &[*start, start + INLINE.len() + original.len()] {
            return Err("unexpected projected C function span".into());
        }
        *bounds = [original.start, original.end];
    }
    Ok(result)
}

fn main() -> Result<(), Box<dyn Error>> {
    let root = std::env::args_os()
        .nth(1)
        .ok_or("expected compiler source directory")?;
    let modules: BTreeMap<String, Option<Sites>> =
        serde_json::from_reader(std::io::stdin().lock())?;
    let mut out = BTreeMap::new();
    for (name, sites) in modules {
        let path = Path::new(&name);
        if path.extension().is_none_or(|s| s != "rs")
            || !path.components().all(|p| matches!(p, Component::Normal(_)))
        {
            return Err("expected crate-relative Rust source".into());
        }
        let src = std::fs::read_to_string(Path::new(&root).join(path))?;
        let helpers = scan(&src, sites.as_ref())?;
        if !helpers.is_empty() {
            out.insert(name, helpers);
        }
    }
    serde_json::to_writer(std::io::stdout().lock(), &out)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_removes_closed_unexported_c_helpers_at_compiler_offsets() {
        let src = r#"
// π
unsafe extern "C" fn a() { b() }
unsafe extern "C" fn b() { a() }
#[inline] unsafe extern "C" fn inline() {}
#[no_mangle] unsafe extern "C" fn exported() { live() }
unsafe extern "C" fn live() {}
pub unsafe extern "C" fn public() {}
"#;
        let found = scan(src, None).unwrap();
        assert_eq!(
            found.keys().map(String::as_str).collect::<Vec<_>>(),
            ["a", "b"]
        );
        for (name, ([start, end], _)) in &found {
            assert!(src[*start..*end].starts_with(&format!("unsafe extern \"C\" fn {name}()")));
        }
        let mut sites = Sites::from([
            ("a".into(), src.find("fn a()").unwrap() + 3),
            ("b".into(), src.find("fn b()").unwrap() + 3),
        ]);
        assert_eq!(scan(src, Some(&sites)).unwrap(), found);
        sites.remove("a");
        assert!(scan(src, Some(&sites)).unwrap().is_empty());
        assert!(scan(&format!("{src}\nmod nested;"), None)
            .unwrap()
            .is_empty());
    }
}
