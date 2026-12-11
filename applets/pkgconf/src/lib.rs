// SPDX-License-Identifier: GPL-3.0-or-later
//! Read-only pkg-config queries for Linux host tools and cross builds.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
mod pc;
use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec::Vec,
};
use pc::{Dep, Package, check_ver};
use rustbox_sys::{
    metadata::{SearchDirs, setting},
    write_fd,
};

#[cfg(target_arch = "x86_64")]
const TRIPLET: &str = "x86_64-linux-gnu";
#[cfg(target_arch = "aarch64")]
const TRIPLET: &str = "aarch64-linux-gnu";
// Minimum command interface used by PKG_PROG_PKG_CONFIG and PKG_CHECK_MODULES.
const INTERFACE_VERSION: &str = "0.9.0";

#[derive(Default)]
struct Options {
    flags: u8,
    libs: u8,
    static_link: bool,
    exists: bool,
    version: bool,
    variable: Option<String>,
    constraint: Option<(String, String)>,
    errors: Option<bool>,
    dirs: Vec<String>,
    definitions: BTreeMap<String, String>,
    roots: Vec<Dep>,
    keep_i: bool,
    keep_l: bool,
}

fn parse_args(args: &[&[u8]]) -> Result<Options, String> {
    let mut o = Options::default();
    let mut names = Vec::new();
    let mut args = args.iter();
    let mut end = false;
    while let Some(arg) = args.next() {
        let arg = core::str::from_utf8(arg).map_err(|_| "non-UTF-8 package argument")?;
        if arg == "--" && !end {
            end = true;
            continue;
        }
        if end || !arg.starts_with('-') {
            names.push(arg);
            continue;
        }
        let (key, attached) = arg
            .split_once('=')
            .map_or((arg, None), |(k, v)| (k, Some(v)));
        let needs_value = matches!(
            key,
            "--variable"
                | "--define-variable"
                | "--atleast-version"
                | "--max-version"
                | "--exact-version"
                | "--with-path"
        );
        let value = if needs_value {
            Some(match attached {
                Some(v) => v,
                None => core::str::from_utf8(args.next().ok_or("missing option value")?)
                    .map_err(|_| "non-UTF-8 option value")?,
            })
        } else {
            if attached.is_some() {
                return Err(format!("unexpected value for {key}"));
            }
            None
        };
        match (key, value) {
            ("--exists", _) => o.exists = true,
            ("--static", _) => o.static_link = true,
            ("--shared", _) => o.static_link = false,
            ("--modversion", _) => o.version = true,
            ("--cflags", _) => o.flags = 3,
            ("--cflags-only-I", _) => o.flags |= 1,
            ("--cflags-only-other", _) => o.flags |= 2,
            ("--libs", _) => o.libs = 7,
            ("--libs-only-L", _) => o.libs |= 1,
            ("--libs-only-l", _) => o.libs |= 2,
            ("--libs-only-other", _) => o.libs |= 4,
            ("--keep-system-cflags", _) => o.keep_i = true,
            ("--keep-system-libs", _) => o.keep_l = true,
            ("--silence-errors", _) => o.errors = Some(false),
            ("--print-errors", _) => o.errors = Some(true),
            ("--variable", Some(v)) => o.variable = Some(v.into()),
            ("--with-path", Some(v)) => o.dirs.extend(paths(v)),
            ("--define-variable", Some(v)) => {
                let (k, v) = v.split_once('=').ok_or("expected NAME=VALUE")?;
                o.definitions.insert(k.into(), v.into());
            }
            ("--atleast-version" | "--max-version" | "--exact-version", Some(v)) => {
                let op = match key {
                    "--atleast-version" => ">=",
                    "--max-version" => "<=",
                    _ => "=",
                };
                o.constraint = Some((op.into(), v.into()));
            }
            _ => return Err(format!("unsupported pkg-config option {arg}")),
        }
    }
    o.roots = pc::dependencies(&names.join(" "))?;
    if o.roots.is_empty() {
        return Err("no packages specified".into());
    }
    for dep in &mut o.roots {
        if dep.constraint.is_none() {
            dep.constraint.clone_from(&o.constraint);
        }
    }
    Ok(o)
}

fn paths(s: &str) -> impl Iterator<Item = String> + '_ {
    s.split(':')
        .filter(|d| !d.is_empty())
        .map(ToString::to_string)
}

struct Graph<'a> {
    roots: &'a [String],
    files: SearchDirs,
    definitions: &'a BTreeMap<String, String>,
    packages: BTreeMap<String, Package>,
    budget: usize,
    uninstalled: bool,
}
impl Graph<'_> {
    fn load(&mut self, name: &str) -> Result<(), String> {
        if self.packages.contains_key(name) {
            return Ok(());
        }
        if self.packages.len() >= 1024 {
            return Err("package graph exceeds 1024 entries".into());
        }
        for (idx, dir) in self.roots.iter().enumerate() {
            for suffix in ["-uninstalled.pc", ".pc"] {
                if suffix.starts_with('-') && (!self.uninstalled || name.ends_with("-uninstalled"))
                {
                    continue;
                }
                if let Some(data) = self.files.read(idx, &format!("{name}{suffix}"))? {
                    self.budget = self
                        .budget
                        .checked_sub(data.len())
                        .ok_or("package graph byte limit exceeded")?;
                    let pkg = pc::parse(&data, dir, self.definitions, &mut self.budget)
                        .map_err(|e| format!("{name}: {e}"))?;
                    self.packages.insert(name.into(), pkg);
                    return Ok(());
                }
            }
        }
        Err(format!("package {name} was not found"))
    }

    // Reverse postorder keeps dependents before their libraries even at a diamond.
    fn visit(
        &mut self,
        dep: &Dep,
        private: bool,
        seen: &mut BTreeSet<String>,
        post: &mut Vec<String>,
        depth: usize,
    ) -> Result<(), String> {
        self.load(&dep.name)?;
        let p = &self.packages[&dep.name];
        if let Some((op, v)) = &dep.constraint
            && !check_ver(&p.version, op, v)
        {
            return Err(format!(
                "{} {} {} required, found {}",
                dep.name, op, v, p.version
            ));
        }
        if !seen.insert(dep.name.clone()) {
            return Ok(());
        }
        if depth >= 64 {
            return Err("package dependency depth exceeds 64".into());
        }
        let mut children = p.public.clone();
        if private {
            children.extend_from_slice(&p.private);
        }
        for child in children.iter().rev() {
            self.visit(child, private, seen, post, depth + 1)?;
        }
        post.push(dep.name.clone());
        Ok(())
    }
    fn order(&mut self, roots: &[Dep], private: bool) -> Result<Vec<String>, String> {
        let mut seen = BTreeSet::new();
        let mut post = Vec::new();
        for d in roots.iter().rev() {
            self.visit(d, private, &mut seen, &mut post, 0)?;
        }
        post.reverse();
        for name in &post {
            for dep in &self.packages[name].conflicts {
                if seen.contains(&dep.name)
                    && dep
                        .constraint
                        .as_ref()
                        .is_none_or(|(op, v)| check_ver(&self.packages[&dep.name].version, op, v))
                {
                    return Err(format!("{name} conflicts with {}", dep.name));
                }
            }
        }
        Ok(post)
    }
}

fn rooted(path: &str, root: &str) -> String {
    let root = root.trim_end_matches('/');
    if !path.starts_with('/')
        || root.is_empty()
        || path == root
        || path.strip_prefix(root).is_some_and(|p| p.starts_with('/'))
    {
        return path.into();
    }
    format!("{root}{path}")
}

fn fragment(f: &str, prefix: &str, system: &[String], keep: bool, root: &str) -> Option<String> {
    if let Some(path) = f.strip_prefix(prefix) {
        let p = rooted(path, root);
        if !keep
            && system
                .iter()
                .any(|s| s.trim_end_matches('/') == p.trim_end_matches('/'))
        {
            return None;
        }
        Some(format!("{prefix}{p}"))
    } else {
        Some(f.into())
    }
}
fn flags_line(flags: Vec<String>) -> String {
    let mut out = String::new();
    for f in flags {
        if !out.is_empty() {
            out.push(' ');
        }
        for c in f.chars() {
            if !c.is_ascii_alphanumeric() && !"_+-=.,/:@%".contains(c) {
                out.push('\\');
            }
            out.push(c);
        }
    }
    out.push('\n');
    out
}

fn query(o: &mut Options) -> Result<String, String> {
    let arch_lib = format!("/usr/lib/{TRIPLET}");
    let defaults = format!(
        "/usr/local/lib/{TRIPLET}/pkgconfig:/usr/local/lib/pkgconfig:/usr/local/share/pkgconfig:{arch_lib}/pkgconfig:/usr/lib/pkgconfig:/usr/share/pkgconfig"
    );
    if let Some(p) = setting(c"PKG_CONFIG_PATH")? {
        o.dirs.extend(paths(&p));
    }
    o.dirs
        .extend(paths(&setting(c"PKG_CONFIG_LIBDIR")?.unwrap_or(defaults)));
    let root = setting(c"PKG_CONFIG_SYSROOT_DIR")?.unwrap_or_default();
    o.definitions
        .entry("pc_sysrootdir".into())
        .or_insert_with(|| {
            if root.is_empty() {
                "/".into()
            } else {
                root.clone()
            }
        });
    o.keep_i |= setting(c"PKG_CONFIG_ALLOW_SYSTEM_CFLAGS")?.is_some();
    o.keep_l |= setting(c"PKG_CONFIG_ALLOW_SYSTEM_LIBS")?.is_some();
    let sys_i: Vec<_> = paths(
        &setting(c"PKG_CONFIG_SYSTEM_INCLUDE_PATH")?.unwrap_or_else(|| "/usr/include".into()),
    )
    .collect();
    let sys_l: Vec<_> = paths(
        &setting(c"PKG_CONFIG_SYSTEM_LIBRARY_PATH")?.unwrap_or_else(|| {
            format!("/usr/lib:/lib:/usr/lib64:/lib64:{arch_lib}:/lib/{TRIPLET}")
        }),
    )
    .collect();
    let uninstalled = setting(c"PKG_CONFIG_DISABLE_UNINSTALLED")?.is_none();
    let files = SearchDirs::pin(&o.dirs)?;
    let mut g = Graph {
        roots: &o.dirs,
        files,
        definitions: &o.definitions,
        packages: BTreeMap::new(),
        budget: 16 << 20,
        uninstalled,
    };
    let private = o.static_link || o.flags != 0 || o.libs == 0;
    let order = g.order(&o.roots, private)?;
    if o.exists || o.constraint.is_some() {
        return Ok(String::new());
    }
    if o.version || o.variable.is_some() {
        let vals: Vec<_> = o
            .roots
            .iter()
            .map(|d| {
                let p = &g.packages[&d.name];
                match &o.variable {
                    None => p.version.clone(),
                    Some(k) => rooted(p.vars.get(k).map_or("", String::as_str), &root),
                }
            })
            .collect();
        return Ok(format!(
            "{}\n",
            vals.join(if o.version { "\n" } else { " " })
        ));
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    if o.flags != 0 {
        for name in &order {
            let p = &g.packages[name];
            for f in p
                .cflags
                .iter()
                .chain(p.private_cflags.iter().filter(|_| o.static_link))
            {
                let kind = if f.starts_with("-I") { 1 } else { 2 };
                if kind & o.flags != 0
                    && let Some(f) = fragment(f, "-I", &sys_i, o.keep_i, &root)
                    && seen.insert(f.clone())
                {
                    out.push(f);
                }
            }
        }
    }
    if o.libs != 0 {
        let order = if private && !o.static_link {
            g.order(&o.roots, false)?
        } else {
            order
        };
        let mut libs = Vec::new();
        for name in &order {
            let p = &g.packages[name];
            for f in p
                .libs
                .iter()
                .chain(p.private_libs.iter().filter(|_| o.static_link))
            {
                let kind = if f.starts_with("-L") {
                    1
                } else if f.starts_with("-l") {
                    2
                } else {
                    4
                };
                if kind & o.libs != 0
                    && let Some(f) = fragment(f, "-L", &sys_l, o.keep_l, &root)
                {
                    libs.push(f);
                }
            }
        }
        // Keep the last copy of a shared library. Static link fragments may need repeats.
        if !o.static_link {
            let mut seen_lib = BTreeSet::new();
            libs.reverse();
            libs.retain(|f| !f.starts_with("-l") || seen_lib.insert(f.clone()));
            libs.reverse();
        }
        seen.clear();
        out.extend(
            libs.into_iter()
                .filter(|f| !f.starts_with("-L") || seen.insert(f.clone())),
        );
    }
    Ok(if o.flags | o.libs == 0 {
        String::new()
    } else {
        flags_line(out)
    })
}

pub fn run(args: &[&[u8]]) -> Result<(), String> {
    const HELP: &[u8] = b"usage: pkg-config [--exists|--modversion|--variable=NAME|--cflags|--libs] [--static] PACKAGE...\n";
    if args == [b"--version".as_slice()] {
        return write_fd(1, concat!(env!("CARGO_PKG_VERSION"), "\n").as_bytes());
    }
    if args == [b"--help".as_slice()] {
        return write_fd(1, HELP);
    }
    let minimum = match args {
        [b"--atleast-pkgconfig-version", v] => Some(*v),
        [arg] => arg.strip_prefix(b"--atleast-pkgconfig-version="),
        _ => None,
    };
    if let Some(minimum) = minimum {
        let version = core::str::from_utf8(minimum).map_err(|_| "invalid version")?;
        if version.is_empty() {
            return Err("missing version".into());
        }
        if !check_ver(INTERFACE_VERSION, ">=", version) {
            rustbox_sys::stream::exit(1);
        }
        return Ok(());
    }
    let mut opts = parse_args(args)?;
    match query(&mut opts) {
        Ok(output) => write_fd(1, output.as_bytes()),
        Err(_)
            if !opts
                .errors
                .unwrap_or(!opts.exists && opts.constraint.is_none()) =>
        {
            rustbox_sys::stream::exit(1)
        }
        Err(e) => Err(format!("pkgconf: {e}")),
    }
}
