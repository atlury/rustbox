// SPDX-License-Identifier: GPL-3.0-or-later
//! Read-only pkg-config queries for Linux host tools and cross builds.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
mod fragment;
mod pc;
use alloc::borrow::Cow;
use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec::Vec,
};
use fragment::Flags;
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
    list: bool,
    list_names: bool,
    no_provides: bool,
    pure: bool,
    internal: bool,
    msvc: bool,
    filter: Option<String>,
    print_provides: bool,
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
    define_prefix: bool,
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
                | "--fragment-filter"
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
            ("--define-prefix", _) => o.define_prefix = true,
            ("--dont-define-prefix", _) => o.define_prefix = false,
            ("--msvc-syntax", _) => o.msvc = true,
            ("--internal-cflags", _) => o.internal = true,
            ("--pure", _) => o.pure = true,
            ("--fragment-filter", Some(v)) => o.filter = Some(v.into()),
            ("--list-all", _) => o.list = true,
            ("--list-package-names", _) => o.list_names = true,
            ("--no-provides", _) => o.no_provides = true,
            ("--print-provides", _) => o.print_provides = true,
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
    o.roots = pc::requirements(names.into_iter(), true)?;
    if o.roots.is_empty() && !o.list && !o.list_names {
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

struct Entry {
    dir: usize,
    file: String,
    package: Package,
}

#[derive(Clone, Copy, Default)]
struct Visit {
    id: usize,
    private: bool,
    internal: bool,
}

#[derive(Default)]
struct Walk {
    path: Vec<usize>,
    visits: Vec<Visit>,
    steps: usize,
    private_flags: bool,
}
struct Graph<'a> {
    roots: &'a [String],
    files: SearchDirs,
    definitions: &'a BTreeMap<String, String>,
    entries: Vec<Entry>,
    catalog: Option<Vec<usize>>,
    budget: usize,
    uninstalled: bool,
    define_prefix: bool,
    no_provides: bool,
}

impl Graph<'_> {
    fn load(&mut self, dir: usize, file: &str, scanning: bool) -> Result<Option<usize>, String> {
        if let Some(id) = self
            .entries
            .iter()
            .position(|e| e.dir == dir && e.file == file)
        {
            return Ok(Some(id));
        }
        let read = self.files.read(dir, file, &mut self.budget);
        let package = match read {
            Ok(None) => return Ok(None),
            Ok(Some(bytes)) => {
                let limit = if scanning {
                    self.budget.min(1 << 20)
                } else {
                    self.budget
                };
                let mut left = limit;
                let pkg = pc::parse(
                    &bytes,
                    &self.roots[dir],
                    self.definitions,
                    self.define_prefix,
                    &mut left,
                );
                self.budget -= limit - left;
                pkg
            }
            Err(e) => Err(e),
        };
        let package = match package {
            Ok(p) => p,
            Err(_) if scanning && self.budget != 0 => return Ok(None),
            Err(e) => return Err(format!("{file}: {e}")),
        };
        let id = self.entries.len();
        if id >= 1024 {
            return Err("package graph exceeds 1024 entries".into());
        }
        self.entries.push(Entry {
            dir,
            file: file.into(),
            package,
        });
        Ok(Some(id))
    }

    fn scan(&mut self) -> Result<(), String> {
        if self.catalog.is_none() {
            let mut ids = Vec::new();
            for (dir, file) in self.files.entries()? {
                if let Some(id) = self.load(dir, &file, true)? {
                    ids.push(id);
                }
            }
            self.catalog = Some(ids);
        }
        Ok(())
    }

    fn resolve(&mut self, dep: &Dep) -> Result<usize, String> {
        let name = &dep.name;
        let explicit = name.rsplit_once('/');
        let components = |c: &&str| !c.is_empty() && *c != ".";
        for (dir, base) in self.roots.iter().enumerate() {
            if let Some((parent, _)) = explicit
                && (name.starts_with('/') != base.starts_with('/')
                    || !parent
                        .split('/')
                        .filter(components)
                        .eq(base.split('/').filter(components)))
            {
                continue;
            }
            for suffix in ["-uninstalled.pc", ".pc"] {
                if suffix.starts_with('-')
                    && (explicit.is_some() || !self.uninstalled || name.ends_with("-uninstalled"))
                {
                    continue;
                }
                let filename;
                let file = if let Some((_, f)) = explicit {
                    f
                } else {
                    filename = format!("{name}{suffix}");
                    &filename
                };
                if let Some(id) = self.load(dir, file, false)? {
                    let version = &self.entries[id].package.version;
                    if let Some((op, v)) = &dep.constraint
                        && !check_ver(version, op, v)
                    {
                        return Err(format!("{name} {op} {v} required, found {version}"));
                    }
                    return Ok(id);
                }
            }
        }
        if !self.no_provides && explicit.is_none() {
            self.scan()?;
            for &id in self.catalog.iter().flatten() {
                if self.entries[id]
                    .package
                    .provides
                    .iter()
                    .find(|offer| offer.name == dep.name)
                    .is_some_and(|offer| dep.accepts(offer))
                {
                    return Ok(id);
                }
            }
        }
        Err(format!("package {name} was not found"))
    }

    // Visit each acyclic route, since a repeated private dependency can carry
    // necessary repeated linker inputs. Cap the work of highly connected graphs.
    fn visit(
        &mut self,
        dep: &Dep,
        private: bool,
        internal: bool,
        walk: &mut Walk,
    ) -> Result<(), String> {
        walk.steps += 1;
        if walk.steps > 65536 {
            return Err("package traversal limit exceeded".into());
        }
        let id = self.resolve(dep)?;
        if walk.path.contains(&id) {
            return Ok(());
        }
        if walk.path.len() >= 64 {
            return Err("package dependency depth exceeds 64".into());
        }
        walk.visits.push(Visit {
            id,
            private: walk.private_flags,
            internal,
        });
        walk.path.push(id);
        for i in 0..self.entries[id].package.public.len() {
            let child = self.entries[id].package.public[i].clone();
            self.visit(&child, private, internal, walk)?;
        }
        if private {
            // pkgconf starts a private list in non-merging mode and returns
            // to ordinary merging after each recursive private list.
            walk.private_flags = true;
            for i in 0..self.entries[id].package.private.len() {
                let (child, hidden) = self.entries[id].package.private[i].clone();
                self.visit(&child, private, internal || hidden, walk)?;
            }
            walk.private_flags = false;
        }
        walk.path.pop();
        Ok(())
    }
    fn order(&mut self, roots: &[Dep], private: bool) -> Result<Vec<Visit>, String> {
        let mut walk = Walk::default();
        for d in roots {
            self.visit(d, private, false, &mut walk)?;
        }
        let post = walk.visits;
        let seen: BTreeSet<_> = post.iter().map(|v| v.id).collect();
        for &id in &seen {
            for conflict in &self.entries[id].package.conflicts {
                if seen.iter().any(|&other| {
                    let e = &self.entries[other];
                    (e.file.strip_suffix(".pc") == Some(&conflict.name)
                        && conflict
                            .constraint
                            .as_ref()
                            .is_none_or(|(op, v)| check_ver(&e.package.version, op, v)))
                        || (!self.no_provides
                            && e.package
                                .provides
                                .iter()
                                .any(|offer| conflict.accepts(offer)))
                }) {
                    return Err(format!(
                        "{} conflicts with {}",
                        self.entries[id].file, conflict.name
                    ));
                }
            }
        }
        Ok(post)
    }
}

fn rooted<'a>(path: &'a str, root: &str) -> Cow<'a, str> {
    let root = root.trim_end_matches('/');
    if !path.starts_with('/')
        || root.is_empty()
        || path == root
        || path.strip_prefix(root).is_some_and(|p| p.starts_with('/'))
    {
        return Cow::Borrowed(path);
    }
    Cow::Owned(format!("{root}{path}"))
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
    o.pure |= setting(c"PKG_CONFIG_PURE_DEPGRAPH")?.is_some();
    let uninstalled = setting(c"PKG_CONFIG_DISABLE_UNINSTALLED")?.is_none();
    let files = SearchDirs::pin(&o.dirs, o.list || o.list_names || !o.no_provides)?;
    let mut g = Graph {
        roots: &o.dirs,
        files,
        definitions: &o.definitions,
        entries: Vec::new(),
        catalog: None,
        no_provides: o.no_provides,
        budget: 16 << 20,
        uninstalled,
        define_prefix: o.define_prefix,
    };
    if o.list || o.list_names {
        use core::fmt::Write;
        let mut output = String::new();
        g.scan()?;
        for &id in g.catalog.iter().flatten() {
            let e = &g.entries[id];
            let name = e.file.strip_suffix(".pc").unwrap_or(&e.file);
            if o.list {
                writeln!(
                    output,
                    "{name:<30} {} - {}",
                    e.package.title, e.package.description
                )
                .unwrap();
            } else {
                writeln!(output, "{name}").unwrap();
            }
        }
        return Ok(output);
    }
    let private = o.static_link || o.flags != 0 || o.libs == 0;
    let order = g.order(&o.roots, private)?;
    if o.exists || o.constraint.is_some() {
        return Ok(String::new());
    }
    if o.print_provides || o.version || o.variable.is_some() {
        let mut vals = Vec::new();
        for dep in &o.roots {
            let id = g.resolve(dep)?;
            let e = &g.entries[id];
            let p = &e.package;
            if o.print_provides {
                for offer in &p.provides {
                    vals.push(match &offer.constraint {
                        Some((op, v)) => format!("{} {op} {v}", offer.name),
                        None => offer.name.clone(),
                    });
                }
                vals.push(format!(
                    "{} = {}",
                    e.file.strip_suffix(".pc").unwrap_or(&e.file),
                    p.version
                ));
            } else {
                vals.push(match &o.variable {
                    None => p.version.clone(),
                    Some(k) => rooted(p.vars.get(k).map_or("", String::as_str), &root).into_owned(),
                });
            }
        }
        return Ok(format!(
            "{}\n",
            vals.join(if o.version || o.print_provides {
                "\n"
            } else {
                " "
            })
        ));
    }
    let mut out = String::new();
    for (libs, mask, system) in [(false, o.flags, &sys_i), (true, o.libs, &sys_l)] {
        if mask == 0 {
            continue;
        }
        let public_order;
        let names = if libs && private && !o.static_link {
            public_order = g.order(&o.roots, false)?;
            &public_order
        } else {
            &order
        };
        let mut flags = Flags::default();
        for v in names {
            let p = &g.entries[v.id].package;
            if libs {
                flags.extend(&p.libs, v.private)?;
                if o.static_link && !o.pure {
                    flags.extend(&p.private_libs, true)?;
                }
            } else if !v.internal || o.internal {
                flags.extend(&p.cflags, false)?;
            }
        }
        if !libs && o.static_link && !o.pure {
            for v in names.iter().filter(|v| !v.internal || o.internal) {
                flags.extend(&g.entries[v.id].package.private_cflags, true)?;
            }
        }
        flags.render(&mut out, libs, o, system, &root)?;
    }
    if o.flags | o.libs != 0 {
        out.push('\n');
    }
    Ok(out)
}

pub fn run(args: &[&[u8]]) -> Result<(), String> {
    const HELP: &[u8] = b"usage: pkg-config [--exists|--modversion|--variable=NAME|--print-provides|--cflags|--libs] [--static] [--no-provides] PACKAGE...\n       pkg-config --list-all|--list-package-names\nflag output: --pure --internal-cflags --fragment-filter=TYPES --msvc-syntax\n";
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
