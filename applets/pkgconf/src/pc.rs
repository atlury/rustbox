// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::fragment::words;
use core::cmp::Ordering;
pub(super) fn vercmp(a: &str, b: &str) -> Ordering {
    let (ab, bb) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0usize, 0usize);
    while i < ab.len() || j < bb.len() {
        while i < ab.len() && !ab[i].is_ascii_alphanumeric() && ab[i] != b'~' {
            i += 1;
        }
        while j < bb.len() && !bb[j].is_ascii_alphanumeric() && bb[j] != b'~' {
            j += 1;
        }
        if ab.get(i) == Some(&b'~') || bb.get(j) == Some(&b'~') {
            if ab.get(i) != Some(&b'~') {
                return Ordering::Greater;
            }
            if bb.get(j) != Some(&b'~') {
                return Ordering::Less;
            }
            i += 1;
            j += 1;
            continue;
        }
        if i >= ab.len() || j >= bb.len() {
            break;
        }
        let is_num = ab[i].is_ascii_digit();
        if is_num != bb[j].is_ascii_digit() {
            return if is_num {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        let (si, sj) = (i, j);
        if is_num {
            while i < ab.len() && ab[i].is_ascii_digit() {
                i += 1;
            }
            while j < bb.len() && bb[j].is_ascii_digit() {
                j += 1;
            }
            let na = &ab[si..i];
            let nb = &bb[sj..j];
            let na = &na[na.iter().position(|&c| c != b'0').unwrap_or(na.len())..];
            let nb = &nb[nb.iter().position(|&c| c != b'0').unwrap_or(nb.len())..];
            let ord = na.len().cmp(&nb.len()).then_with(|| na.cmp(nb));
            if ord != Ordering::Equal {
                return ord;
            }
        } else {
            while i < ab.len() && ab[i].is_ascii_alphabetic() {
                i += 1;
            }
            while j < bb.len() && bb[j].is_ascii_alphabetic() {
                j += 1;
            }
            let ord = ab[si..i].cmp(&bb[sj..j]);
            if ord != Ordering::Equal {
                return ord;
            }
        }
    }
    (ab.len() - i).cmp(&(bb.len() - j))
}

pub(super) fn check_ver(actual: &str, op: &str, want: &str) -> bool {
    let ord = vercmp(actual.trim(), want.trim());
    match op {
        "=" | "==" => ord == Ordering::Equal,
        "!=" => ord != Ordering::Equal,
        "<" => ord == Ordering::Less,
        "<=" => ord != Ordering::Greater,
        ">" => ord == Ordering::Greater,
        ">=" => ord != Ordering::Less,
        _ => false,
    }
}

#[derive(Clone)]
pub(super) struct Dep {
    pub name: String,
    pub constraint: Option<(String, String)>,
}

impl Dep {
    pub fn accepts(&self, offer: &Dep) -> bool {
        if self.name != offer.name {
            return false;
        }
        // Both operator lists are in the order checked by proofs/PkgProvides.lean.
        const OPS: [&str; 7] = ["", "=", "!=", "<", "<=", ">", ">="];
        const TABLE: [[u8; 7]; 7] = include!("provider_table.in");
        let rule = |dep: &Dep| match &dep.constraint {
            Some((op, _)) => OPS.iter().position(|known| *known == op),
            None => Some(0),
        };
        let (Some(req), Some(given)) = (rule(self), rule(offer)) else {
            return false;
        };
        fn version(d: &Dep) -> Option<&str> {
            d.constraint.as_ref().map(|(_, v)| v.as_str())
        }
        let order = match (version(self), version(offer)) {
            (Some(a), Some(b)) => vercmp(a, b),
            _ => Ordering::Equal,
        };
        let mask = match order {
            Ordering::Less => 1,
            Ordering::Equal => 2,
            Ordering::Greater => 4,
        };
        TABLE[req][given] & mask != 0
    }
}

pub(super) fn dependencies(text: &str) -> Result<Vec<Dep>, String> {
    requirements(core::iter::once(text), false)
}

pub(super) fn requirements<'a>(
    inputs: impl Iterator<Item = &'a str>,
    explicit_files: bool,
) -> Result<Vec<Dep>, String> {
    let op = |c| matches!(c, '<' | '>' | '=' | '!');
    let mut words = inputs
        .flat_map(|mut rest| {
            let whole_path = explicit_files && rest.contains('/') && rest.ends_with(".pc");
            core::iter::from_fn(move || {
                rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace());
                if rest.is_empty() {
                    return None;
                }
                let n = if whole_path {
                    rest.len()
                } else if rest.starts_with(',') {
                    1
                } else if rest.starts_with(op) {
                    rest.find(|c| !op(c)).unwrap_or(rest.len())
                } else {
                    rest.find(|c: char| op(c) || c.is_ascii_whitespace() || c == ',')
                        .unwrap_or(rest.len())
                };
                let (word, next) = rest.split_at(n);
                rest = next;
                Some(word)
            })
        })
        .peekable();
    let mut deps = Vec::new();
    while let Some(name) = words.next() {
        if name == "," {
            continue;
        }
        let file = explicit_files
            && name.rsplit_once('/').is_some_and(|(_, file)| {
                file.ends_with(".pc") && file.len() > 3 && !name.split('/').any(|c| c == "..")
            });
        if !file && !valid_name(name) {
            return Err(format!("invalid package name: {name}"));
        }
        let constraint = if let Some(operator) = words.next_if(|w| w.starts_with(op)) {
            if !matches!(operator, "<" | ">" | "=" | "<=" | ">=" | "!=") {
                return Err("invalid version operator".into());
            }
            let version = words
                .next()
                .filter(|w| *w != "," && !w.starts_with(op))
                .ok_or("missing package version")?;
            Some((operator.into(), version.into()))
        } else {
            None
        };
        deps.push(Dep {
            name: name.into(),
            constraint,
        });
    }
    Ok(deps)
}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_+.-".contains(&c))
}

#[derive(Default)]
pub(super) struct Package {
    pub title: String,
    pub description: String,
    pub provides: Vec<Dep>,
    pub version: String,
    pub version_warning: Option<usize>,
    pub var_names: Vec<String>,
    pub vars: BTreeMap<String, String>,
    pub public: Vec<Dep>,
    pub private: Vec<(Dep, bool)>,
    pub conflicts: Vec<Dep>,
    pub cflags: Vec<String>,
    pub private_cflags: Vec<String>,
    pub libs: Vec<String>,
    pub private_libs: Vec<String>,
}

// Resolve each variable at most once. Charge every retained expansion to the
// same byte budget, including repeated field references.
fn expand(
    raw: &str,
    vars: &BTreeMap<String, String>,
    cache: &mut BTreeMap<String, String>,
    stack: &mut Vec<String>,
    budget: &mut usize,
) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = raw;
    let mut append = |s: &str, budget: &mut usize| -> Result<(), String> {
        *budget = budget.checked_sub(s.len()).ok_or_else(|| {
            *budget = 0;
            "metadata expansion limit exceeded"
        })?;
        out.push_str(s);
        Ok(())
    };
    while let Some((before, after)) = rest.split_once('$') {
        append(before, budget)?;
        if let Some(after) = after.strip_prefix('$') {
            append("$", budget)?;
            rest = after;
        } else if let Some(after) = after.strip_prefix('{') {
            let (key, next) = after.split_once('}').ok_or("unterminated variable")?;
            if !cache.contains_key(key)
                && let Some(v) = vars.get(key)
            {
                if stack.len() >= 64 || stack.iter().any(|k| k == key) {
                    return Err("recursive metadata variable".into());
                }
                stack.push(key.into());
                let value = expand(v, vars, cache, stack, budget)?;
                stack.pop();
                cache.insert(key.into(), value);
            }
            if let Some(v) = cache.get(key) {
                append(v, budget)?;
            }
            rest = next;
        } else {
            append("$", budget)?;
            rest = after;
        }
    }
    append(rest, budget)?;
    Ok(out)
}

pub(super) fn parse(
    bytes: &[u8],
    dir: &str,
    definitions: &BTreeMap<String, String>,
    prefix_var: Option<&str>,
    budget: &mut usize,
) -> Result<Package, String> {
    let source = core::str::from_utf8(bytes).map_err(|_| "non-UTF-8 .pc metadata")?;
    let mut joined = String::new();
    let mut continued = false;
    for line in source.split_inclusive('\n') {
        let line = if continued {
            line.trim_start_matches([' ', '\t'])
        } else {
            line
        };
        if let Some(prefix) = line
            .strip_suffix("\\\r\n")
            .or_else(|| line.strip_suffix("\\\n"))
        {
            joined.push_str(prefix);
            continued = true;
        } else {
            joined.push_str(line);
            continued = false;
        }
    }
    let source = joined;
    let mut vars = BTreeMap::new();
    let mut fields = Vec::new();
    let mut variable_order = BTreeMap::new();
    for (line_no, line) in source.lines().enumerate() {
        let mut escaped = false;
        let end = line
            .bytes()
            .position(|b| {
                let comment = b == b'#' && !escaped;
                escaped = b == b'\\' && !escaped;
                comment
            })
            .unwrap_or(line.len());
        let line = line[..end].trim();
        if line.is_empty() {
            continue;
        }
        let Some(i) = line.find(['=', ':']) else {
            continue;
        };
        let (key, value) = (line[..i].trim(), line[i + 1..].trim());
        if line.as_bytes()[i] == b'=' {
            variable_order.insert(key, line_no);
            vars.insert(key.into(), value.into());
        } else {
            fields.push((key, value, line_no + 1));
        }
    }
    let mut p = Package::default();
    let mut names: Vec<_> = variable_order.into_iter().collect();
    names.sort_unstable_by_key(|(_, line)| core::cmp::Reverse(*line));
    p.var_names
        .extend(names.into_iter().map(|(key, _)| key.into()));
    if !vars.contains_key("pcfiledir") {
        p.var_names.push("pcfiledir".into());
    }
    p.vars.insert("pcfiledir".into(), dir.into());
    for (key, value) in definitions {
        *budget = budget
            .checked_sub(key.len() + value.len() + core::mem::size_of::<(String, String)>())
            .ok_or_else(|| {
                *budget = 0;
                "metadata expansion limit exceeded"
            })?;
        p.vars.insert(key.clone(), value.clone());
    }
    if let Some(prefix_var) = prefix_var
        && vars.contains_key(prefix_var)
    {
        // Linux pkgconf 1.8 derives the prefix two directories above pkgconfig.
        let dir = dir.trim_end_matches('/');
        if let Some(parent) = dir.strip_suffix("/pkgconfig")
            && let Some((prefix, _)) = parent.rsplit_once('/')
        {
            p.vars.insert(
                prefix_var.into(),
                if prefix.is_empty() { "/" } else { prefix }.into(),
            );
        }
    }
    let mut stack = Vec::new();
    let mut description = false;
    for (key, raw, line) in fields {
        let val = expand(raw, &vars, &mut p.vars, &mut stack, budget)?;
        match key.to_ascii_lowercase().as_str() {
            "name" => p.title = val,
            "description" => {
                description = true;
                p.description = val
            }
            "provides" => p.provides.extend(dependencies(&val)?),
            "version" => {
                p.version = val;
                if let Some(i) = p.version.find([' ', '\t']) {
                    p.version.truncate(i);
                    p.version_warning = Some(line);
                }
            }
            "requires" => p.public.extend(dependencies(&val)?),
            "requires.internal" | "requires.private" => {
                let internal = key.eq_ignore_ascii_case("requires.internal");
                p.private
                    .extend(dependencies(&val)?.into_iter().map(|d| (d, internal)));
            }
            "conflicts" => p.conflicts.extend(dependencies(&val)?),
            "cflags" => p.cflags.extend(words(&val)?),
            "cflags.private" => p.private_cflags.extend(words(&val)?),
            "libs" => p.libs.extend(words(&val)?),
            "libs.private" => p.private_libs.extend(words(&val)?),
            _ => {}
        }
    }
    if p.title.is_empty() || !description || p.version.is_empty() {
        return Err("missing required .pc field".into());
    }
    for (key, raw) in &vars {
        if !p.vars.contains_key(key) {
            let val = expand(raw, &vars, &mut p.vars, &mut stack, budget)?;
            p.vars.insert(key.clone(), val);
        }
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_versions_and_constraints() {
        assert!(check_ver("2.10", ">", "2.9"));
        assert!(check_ver("0003", "=", "3"));
        assert!(check_ver("1~rc", "<", "1"));
        let deps = dependencies("Qt6Core >= 6, libcrypto").unwrap();
        assert_eq!(deps.len(), 2);
        assert_eq!(deps[0].constraint.as_ref().unwrap().1, "6");
        assert!(dependencies("a >=").is_err());
        assert!(dependencies("../outside").is_err());
    }

    #[test]
    fn expansions_and_flag_boundaries() {
        let vars = BTreeMap::from([("root".into(), "/override".into())]);
        let input = b"Name: pkg\nDescription: x\nVersion: 1\nroot=/old\ninc=${root}/sub dir\nCflags: -I'${inc}'\n";
        let p = parse(input, "/pc", &vars, None, &mut 2048).unwrap();
        assert_eq!(p.cflags.as_slice(), ["-I/override/sub dir"]);
        assert_eq!(p.vars["inc"], "/override/sub dir");
        assert!(parse(input, "/pc", &vars, None, &mut 8).is_err());
        let recursive = b"Name: p\nDescription: x\nVersion: 1\nx=${y}\ny=${x}\n";
        assert!(parse(recursive, "/pc", &vars, None, &mut 2048).is_err());
    }
}

impl core::fmt::Display for Dep {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.name)?;
        if let Some((op, version)) = &self.constraint {
            write!(f, " {op} {version}")?;
        }
        Ok(())
    }
}
