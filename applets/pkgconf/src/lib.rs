// SPDX-License-Identifier: GPL-3.0-or-later
//! Confined pkg-config queries for Linux host tools and cross builds.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
mod fragment;
mod inspect;
mod pc;
mod version;
use inspect::inspection;
use version::vercmp;
mod personality;
use alloc::borrow::Cow;
use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::fmt::Write;
use fragment::Flags;
use pc::{Dep, Package, check_ver};
use rustbox_sys::{
    metadata::{AuditLog, SearchDirs, setting},
    write_fd,
};

#[cfg(target_arch = "x86_64")]
const TRIPLET: &str = "x86_64-linux-gnu";
#[cfg(target_arch = "aarch64")]
const TRIPLET: &str = "aarch64-linux-gnu";
// The compatibility version used by pkgconf 1.8.1 configuration probes.
const INTERFACE_VERSION: &str = "1.8.1";

#[derive(Default)]
struct Options {
    help: bool,
    about: bool,
    tool_version: bool,
    minimum: Option<String>,
    relocate: Option<String>,
    debug: bool,
    no_cache: bool,
    short_errors: bool,
    dont_relocate: bool,
    requires: bool,
    requires_private: bool,
    variables: bool,
    path: bool,
    uninstalled: bool,
    no_uninstalled: bool,
    ignore_conflicts: bool,
    env_only: bool,
    validate: bool,
    errors_stdout: bool,
    shared: bool,
    digraph: bool,
    simulate: bool,
    env: Option<String>,
    personality: Option<String>,
    dump_personality: bool,
    log: Option<String>,
    depth: Option<usize>,
    prefix_var: Option<String>,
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
        let (spelling, attached) = arg
            .split_once('=')
            .map_or((arg, None), |(k, v)| (k, Some(v)));
        // getopt_long_only accepts a single dash and an unambiguous prefix.
        let prefix = spelling
            .strip_prefix("--")
            .or_else(|| spelling.strip_prefix('-'))
            .unwrap_or(spelling);
        let mut candidates = include_str!("help.txt")
            .split_ascii_whitespace()
            .filter_map(|w| w.strip_prefix("--"))
            .map(|w| w.split_once('=').map_or(w, |(key, _)| key))
            .filter(|w| w.starts_with(prefix));
        let first = candidates
            .next()
            .ok_or_else(|| format!("unsupported pkg-config option {spelling}"))?;
        let key = if first == prefix || candidates.clone().any(|w| w == prefix) {
            prefix
        } else if candidates.next().is_none() {
            first
        } else {
            return Err(format!("pkgconf: ambiguous option -- {prefix}"));
        };
        let needs_value = matches!(
            key,
            "variable"
                | "define-variable"
                | "atleast-version"
                | "max-version"
                | "exact-version"
                | "fragment-filter"
                | "with-path"
                | "env"
                | "personality"
                | "log-file"
                | "maximum-traverse-depth"
                | "prefix-variable"
                | "relocate"
                | "atleast-pkgconfig-version"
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
            ("help", _) => o.help = true,
            ("about", _) => o.about = true,
            ("version", _) => o.tool_version = true,
            ("relocate", Some(v)) => {
                o.relocate = Some(v.into());
                return Ok(o);
            }
            ("atleast-pkgconfig-version", Some(v)) if !v.is_empty() => o.minimum = Some(v.into()),
            ("debug", _) => o.debug = true,
            ("short-errors", _) => o.short_errors = true,
            ("no-cache", _) => o.no_cache = true,
            ("dont-relocate-paths", _) => o.dont_relocate = true,
            ("print-requires", _) => o.requires = true,
            ("print-requires-private", _) => o.requires_private = true,
            ("print-variables", _) => o.variables = true,
            ("path", _) => o.path = true,
            ("digraph", _) => o.digraph = true,
            ("simulate", _) => o.simulate = true,
            ("env-only", _) => o.env_only = true,
            ("ignore-conflicts", _) => o.ignore_conflicts = true,
            ("validate", _) => {
                o.validate = true;
                o.errors_stdout = true;
            }
            ("errors-to-stdout", _) => o.errors_stdout = true,
            ("uninstalled", _) => o.uninstalled = true,
            ("no-uninstalled", _) => o.no_uninstalled = true,
            ("dump-personality", _) => o.dump_personality = true,
            ("env", Some(v)) if v.bytes().all(|c| c.is_ascii_alphanumeric()) => {
                o.env = Some(v.into())
            }
            ("personality", Some(v)) => o.personality = Some(v.into()),
            ("prefix-variable", Some(v)) => o.prefix_var = Some(v.into()),
            ("log-file", Some(v)) => o.log = Some(v.into()),
            ("maximum-traverse-depth", Some(v)) => o.depth = depth(v)?,
            ("define-prefix", _) => o.define_prefix = true,
            ("dont-define-prefix", _) => o.define_prefix = false,
            ("msvc-syntax", _) => o.msvc = true,
            ("internal-cflags", _) => o.internal = true,
            ("pure", _) => o.pure = true,
            ("fragment-filter", Some(v)) => o.filter = Some(v.into()),
            ("list-all", _) => o.list = true,
            ("list-package-names", _) => o.list_names = true,
            ("no-provides", _) => o.no_provides = true,
            ("print-provides", _) => o.print_provides = true,
            ("exists", _) => o.exists = true,
            ("static", _) => o.static_link = true,
            ("shared", _) => o.shared = true,
            ("modversion", _) => o.version = true,
            ("cflags", _) => o.flags = 3,
            ("cflags-only-I", _) => o.flags |= 1,
            ("cflags-only-other", _) => o.flags |= 2,
            ("libs", _) => o.libs = 7,
            ("libs-only-L", _) => o.libs |= 1,
            ("libs-only-l", _) => o.libs |= 2,
            ("libs-only-other", _) => o.libs |= 4,
            ("keep-system-cflags", _) => o.keep_i = true,
            ("keep-system-libs", _) => o.keep_l = true,
            ("silence-errors", _) => o.errors = Some(false),
            ("print-errors", _) => o.errors = Some(true),
            ("variable", Some(v)) => o.variable = Some(v.into()),
            ("with-path", Some(v)) => o.dirs.push(v.into()),
            ("define-variable", Some(v)) => {
                let (k, v) = v.split_once('=').ok_or("expected NAME=VALUE")?;
                o.definitions.insert(k.into(), v.into());
            }
            ("atleast-version" | "max-version" | "exact-version", Some(v)) => {
                let op = match key {
                    "atleast-version" => ">=",
                    "max-version" => "<=",
                    _ => "=",
                };
                o.constraint = Some((op.into(), v.into()));
            }
            _ => return Err(format!("unsupported pkg-config option {arg}")),
        }
    }
    if o.help || o.about || o.tool_version || o.minimum.is_some() {
        return Ok(o);
    }
    o.roots = match pc::requirements(names.into_iter(), true) {
        Ok(names) => names,
        Err(_) if o.exists && o.errors != Some(true) => rustbox_sys::stream::exit(1),
        Err(e) => return Err(e),
    };
    if o.roots.is_empty() && !o.list && !o.list_names && !o.dump_personality {
        return Err("no packages specified".into());
    }
    Ok(o)
}

fn depth(s: &str) -> Result<Option<usize>, String> {
    let d: isize = s.parse().map_err(|_| "invalid traversal depth")?;
    Ok((d > 0).then_some(d as usize))
}

fn paths(s: &str) -> impl Iterator<Item = String> + '_ {
    s.split(':')
        .filter(|d| !d.is_empty())
        .map(ToString::to_string)
}

struct Entry {
    named_object: usize,
    dir: usize,
    file: String,
    package: Package,
}

#[derive(Clone, Copy, Default)]
struct Visit {
    id: usize,
    uninstalled: bool,
    private: bool,
    internal: bool,
}

#[derive(Default)]
struct Walk {
    path: Vec<(usize, usize)>,
    skip_internal: bool,
    visits: Vec<Visit>,
    steps: usize,
    private_flags: bool,
}
const STEP_LIMIT: usize = 65536;

struct Graph<'a> {
    matches: BTreeMap<(usize, usize), usize>,
    by_dir: Vec<BTreeMap<String, usize>>,
    misses_dir: Vec<BTreeSet<String>>,
    roots: &'a [String],
    files: SearchDirs,
    no_cache: bool,
    short_errors: bool,
    trace_fd: Option<i32>,
    warn_fd: Option<i32>,
    definitions: &'a BTreeMap<String, String>,
    entries: Vec<Entry>,
    catalog: Option<Vec<usize>>,
    budget: usize,
    uninstalled: bool,
    prefix_var: Option<&'a str>,
    depth: Option<usize>,
    ignore_conflicts: bool,
    audit: Option<AuditLog>,
    no_provides: bool,
}

impl Graph<'_> {
    fn load(&mut self, dir: usize, file: &str, scanning: bool) -> Result<Option<usize>, String> {
        if !self.no_cache {
            if let Some(&id) = self.by_dir.get(dir).and_then(|m| m.get(file)) {
                return Ok(Some(id));
            }
            if self.trace_fd.is_none()
                && self.misses_dir.get(dir).is_some_and(|s| s.contains(file))
            {
                return Ok(None);
            }
        }
        if let Some(fd) = self.trace_fd {
            write_fd(
                fd,
                format!("pkgconf: lookup {}/{file}\n", self.roots[dir]).as_bytes(),
            )?;
        }
        let read = self.files.read(dir, file, &mut self.budget);
        let package = match read {
            Ok(None) => {
                if !self.no_cache && self.trace_fd.is_none() {
                    if let Some(s) = self.misses_dir.get_mut(dir) {
                        s.insert(file.into());
                    }
                }
                return Ok(None);
            }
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
                    self.prefix_var,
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
        if let (Some(fd), Some(line)) = (self.warn_fd, package.version_warning) {
            write_fd(fd, format!("{}/{file}:{line}: warning: malformed version field with whitespace, trimming to [{}]\n",self.roots[dir],package.version).as_bytes())?;
        }
        let id = self.entries.len();
        if id >= 1024 {
            return Err("package graph exceeds 1024 entries".into());
        }
        let fname: String = file.into();
        if !self.no_cache {
            if let Some(m) = self.by_dir.get_mut(dir) {
                m.insert(fname.clone(), id);
            }
        }
        self.entries.push(Entry {
            named_object: 0,
            dir,
            file: fname,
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

    fn resolve_from(&mut self, dep: &Dep, parent: Option<usize>) -> Result<(usize, bool), String> {
        let name = &dep.name;
        if let Some(id) = self
            .entries
            .iter()
            .position(|e| e.dir == usize::MAX && e.file.eq_ignore_ascii_case(name))
        {
            if dep
                .constraint
                .as_ref()
                .is_none_or(|(op, v)| check_ver(INTERFACE_VERSION, op, v))
            {
                return Ok((id, true));
            }
            return Err(format!("incompatible {name} interface version"));
        }
        let explicit = name
            .rsplit_once('/')
            .or_else(|| name.ends_with(".pc").then_some((".", name.as_str())));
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
                if suffix.starts_with('-') && (explicit.is_some() || !self.uninstalled) {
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
                        return Err(format!(
                            "Package dependency requirement '{name} {op} {v}' could not be satisfied.\nPackage '{name}' has version '{version}', required version is '{op} {v}'"
                        ));
                    }
                    return Ok((id, explicit.is_none()));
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
                    return Ok((id, false));
                }
            }
        }
        let parent = parent.map_or("virtual:world", |i| {
            self.entries[i]
                .file
                .strip_suffix(".pc")
                .unwrap_or(&self.entries[i].file)
        });
        if let Some(log) = &mut self.audit {
            log.write(format!("{name} NOT-FOUND\n").as_bytes())?;
        }
        let mut msg = String::new();
        if !self.short_errors {
            writeln!(msg, "Package {name} was not found in the pkg-config search path.\nPerhaps you should add the directory containing `{name}.pc'\nto the PKG_CONFIG_PATH environment variable").unwrap();
        }
        write!(msg, "Package '{name}', required by '{parent}', not found").unwrap();
        Err(msg)
    }

    // Dependency edges keep their object across visits. Metadata stays shared.
    // Zero denotes the synthetic root. Named loads register under their file ID.
    fn bounded_object(
        &mut self,
        edge: (usize, usize),
        id: usize,
        named: bool,
        name: &str,
    ) -> Result<usize, String> {
        let fresh = self.matches.len() + 1;
        let object = match self.matches.entry(edge) {
            alloc::collections::btree_map::Entry::Occupied(e) => *e.get(),
            alloc::collections::btree_map::Entry::Vacant(e) => {
                if fresh > STEP_LIMIT {
                    return Err("package traversal limit exceeded".into());
                }
                let file = &mut self.entries[id];
                let object = if named {
                    if file.named_object == 0 || file.file.strip_suffix(".pc") != Some(name) {
                        file.named_object = fresh;
                    }
                    file.named_object
                } else {
                    fresh
                };
                *e.insert(object)
            }
        };
        Ok(object)
    }

    // Visit dependencies in declaration order, since repeated routes can carry
    // necessary repeated linker inputs. Cap the work of highly connected graphs.
    fn visit(
        &mut self,
        dep: &Dep,
        private: bool,
        internal: bool,
        edge: usize,
        walk: &mut Walk,
    ) -> Result<(), String> {
        walk.steps += 1;
        if walk.steps > STEP_LIMIT {
            return Err("package traversal limit exceeded".into());
        }
        let parent = walk.path.last().copied();
        let (id, named) = self.resolve_from(dep, parent.map(|p| p.0))?;
        let (object, seen) = if self.depth.is_some() {
            let object = if self.no_cache {
                walk.steps
            } else {
                self.bounded_object((parent.map_or(0, |p| p.1), edge), id, named, &dep.name)?
            };
            (
                object,
                walk.path.iter().any(|&(_, active)| active == object),
            )
        } else {
            let found = &self.entries[id];
            let explicit = usize::from(dep.name.ends_with(".pc"));
            let seen = walk.path.iter().any(|&(p, role)| {
                role == explicit
                    && (p == id
                        || (self.no_cache
                            && self.entries[p].dir == found.dir
                            && self.entries[p].file == found.file))
            });
            (explicit, seen)
        };
        if seen {
            return Ok(());
        }
        if let Some(log) = &mut self.audit {
            let e = &self.entries[id];
            let name = e.file.strip_suffix(".pc").unwrap_or(&e.file);
            let rule = dep
                .constraint
                .as_ref()
                .map_or_else(String::new, |(op, v)| format!("{op} {v} "));
            log.write(format!("{name} {rule}[{}]\n", e.package.version).as_bytes())?;
        }
        if self.depth.is_some_and(|d| walk.path.len() + 1 >= d) {
            return Ok(());
        }
        if walk.path.len() >= 64 {
            return Err("package dependency depth exceeds 64".into());
        }
        walk.visits.push(Visit {
            id,
            uninstalled: self.uninstalled
                && self.entries[id].file.strip_suffix("-uninstalled.pc") == Some(dep.name.as_str()),
            private: walk.private_flags,
            internal,
        });
        walk.path.push((id, object));
        for i in 0..self.entries[id].package.public.len() {
            let child = self.entries[id].package.public[i].clone();
            self.visit(&child, private, internal, i, walk)?;
        }
        if private {
            // pkgconf starts a private list in non-merging mode and returns
            // to ordinary merging after each recursive private list.
            walk.private_flags = true;
            for i in 0..self.entries[id].package.private.len() {
                let hidden = self.entries[id].package.private[i].1;
                if !(walk.skip_internal && hidden) {
                    let child = self.entries[id].package.private[i].0.clone();
                    self.visit(
                        &child,
                        private,
                        internal || hidden,
                        self.entries[id].package.public.len() + i,
                        walk,
                    )?;
                }
            }
            walk.private_flags = false;
        }
        walk.path.pop();
        Ok(())
    }
    fn order(
        &mut self,
        roots: &[Dep],
        private: bool,
        skip_internal: bool,
    ) -> Result<Vec<Visit>, String> {
        let mut walk = Walk {
            skip_internal,
            ..Walk::default()
        };
        for (i, d) in roots.iter().enumerate() {
            self.visit(d, private, false, i, &mut walk)?;
        }
        let post = walk.visits;
        if self.ignore_conflicts {
            return Ok(post);
        }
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

fn normalize_path(value: Cow<'_, str>) -> Cow<'_, str> {
    if !value.starts_with('/') || !value.contains("//") {
        return value;
    }
    let mut previous = false;
    Cow::Owned(
        value
            .chars()
            .filter(|&c| {
                let repeated = previous && c == '/';
                previous = c == '/';
                !repeated
            })
            .collect(),
    )
}

fn query(o: &mut Options) -> Result<String, String> {
    let mut profile = personality::Personality::load(o.personality.as_deref())?;
    profile.dirs.append(&mut o.dirs);
    if o.dump_personality {
        return Ok(profile.dump());
    }
    let system_paths = |setting: &core::ffi::CStr, defaults| -> Result<Vec<String>, String> {
        Ok(rustbox_sys::metadata::setting(setting)?.map_or(defaults, |s| paths(&s).collect()))
    };
    let native = personality::Personality::load(None)?;
    let builtins = ["pkg-config", "pkgconf"]
        .into_iter()
        .map(|name| {
            let keys = ["pc_path", "pc_system_includedirs", "pc_system_libdirs"];
            let mut vars: BTreeMap<String, String> = keys
                .into_iter()
                .zip([
                    native.dirs.join(":"),
                    native.includes.join(":"),
                    native.libraries.join(":"),
                ])
                .map(|(k, v)| (k.into(), v))
                .collect();
            vars.extend(o.definitions.clone());
            Entry {
                named_object: 0,
                dir: usize::MAX,
                file: name.into(),
                package: Package {
                    title: name.into(),
                    version: INTERFACE_VERSION.into(),
                    var_names: keys.into_iter().map(String::from).collect(),
                    vars,
                    ..Package::default()
                },
            }
        })
        .collect();
    if let Some(p) = setting(c"PKG_CONFIG_PATH")? {
        o.dirs.extend(paths(&p));
    }
    if !o.env_only {
        o.dirs
            .extend(system_paths(c"PKG_CONFIG_LIBDIR", profile.dirs)?);
    }
    o.static_link = (o.static_link || profile.static_link) && !o.shared;
    o.pure |= profile.pure;
    let root = setting(c"PKG_CONFIG_SYSROOT_DIR")?
        .or(profile.root)
        .unwrap_or_default();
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
    o.definitions.entry("pc_top_builddir".into()).or_insert(
        setting(c"PKG_CONFIG_TOP_BUILD_DIR")?.unwrap_or_else(|| "$(top_builddir)".into()),
    );
    let mut sys_i = system_paths(c"PKG_CONFIG_SYSTEM_INCLUDE_PATH", profile.includes)?;
    let mut sys_l = system_paths(c"PKG_CONFIG_SYSTEM_LIBRARY_PATH", profile.libraries)?;
    for name in [c"CPATH", c"C_INCLUDE_PATH", c"CPLUS_INCLUDE_PATH"] {
        if let Some(value) = setting(name)? {
            sys_i.extend(paths(&value));
        }
    }
    if let Some(value) = setting(c"LIBRARY_PATH")? {
        sys_l.extend(paths(&value));
    }
    let fdo = setting(c"PKG_CONFIG_FDO_SYSROOT_RULES")?.is_some()
        || (!root.is_empty() && setting(c"DESTDIR")?.as_deref() == Some(root.as_str()));
    o.pure |= setting(c"PKG_CONFIG_PURE_DEPGRAPH")?.is_some();
    o.msvc |= setting(c"PKG_CONFIG_MSVC_SYNTAX")?.is_some();
    o.ignore_conflicts |= setting(c"PKG_CONFIG_IGNORE_CONFLICTS")?.is_some();
    if let Some(value) = setting(c"PKG_CONFIG_MAXIMUM_TRAVERSE_DEPTH")? {
        o.depth = depth(&value)?;
    }
    if setting(c"PKG_CONFIG_DEBUG_SPEW")?.is_some() {
        o.errors = Some(true);
    }
    let uninstalled = !o.no_uninstalled && setting(c"PKG_CONFIG_DISABLE_UNINSTALLED")?.is_none();
    let audit = if o.list || o.list_names {
        None
    } else {
        o.log
            .take()
            .or(setting(c"PKG_CONFIG_LOG")?)
            .as_deref()
            .map(AuditLog::open)
            .transpose()?
    };
    let files = SearchDirs::pin(
        &o.dirs,
        o.list || o.list_names || !o.no_provides,
        audit.as_ref(),
    )?;
    o.dont_relocate |= setting(c"PKG_CONFIG_DONT_RELOCATE_PATHS")?.is_some();
    let ndirs = o.dirs.len();
    let mut g = Graph {
        matches: BTreeMap::new(),
        by_dir: alloc::vec![BTreeMap::new(); ndirs],
        misses_dir: alloc::vec![BTreeSet::new(); ndirs],
        no_cache: o.no_cache,
        short_errors: o.short_errors,
        warn_fd: ((o.debug || o.validate) && o.errors != Some(false))
            .then_some(if o.errors_stdout { 1 } else { 2 }),
        trace_fd: (o.debug && o.errors != Some(false)).then_some(if o.errors_stdout {
            1
        } else {
            2
        }),
        roots: &o.dirs,
        files,
        definitions: &o.definitions,
        entries: builtins,
        catalog: None,
        no_provides: o.no_provides,
        budget: 16 << 20,
        uninstalled,
        audit,
        depth: o.depth,
        ignore_conflicts: o.ignore_conflicts,
        prefix_var: (o.define_prefix && setting(c"PKG_CONFIG_DONT_DEFINE_PREFIX")?.is_none())
            .then(|| o.prefix_var.as_deref().unwrap_or("prefix")),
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
    if let Some((op, want)) = &o.constraint {
        g.no_provides = true;
        for d in &o.roots {
            let plain = Dep {
                name: d.name.clone(),
                constraint: None,
            };
            let (id, _) = g.resolve_from(&plain, None)?;
            if check_ver(&g.entries[id].package.version, op, want) {
                return Ok(String::new());
            }
        }
        return Err("package version constraint was not satisfied".into());
    }
    let info = o.version
        || o.path
        || o.variables
        || o.print_provides
        || o.requires
        || o.requires_private
        || o.variable.is_some()
        || o.digraph
        || o.simulate;
    let private = o.static_link
        || o.exists
        || (!info && o.flags | o.libs == 0 && !o.uninstalled && !o.validate && o.env.is_none());
    if o.simulate {
        // Upstream simulates the full graph before applying the query depth.
        let depth = g.depth.take();
        let simulated = g.order(&o.roots, private, false)?;
        inspect::simulation(&o.roots, &g.entries, &simulated)?;
        g.depth = depth;
        o.flags = 0;
        o.libs = 0;
    }
    let order = g.order(&o.roots, private, false)?;
    if o.validate {
        return Ok(String::new());
    }
    if o.uninstalled {
        if g.audit.is_some() {
            g.order(&o.roots, private, false)?;
            g.order(&o.roots, private, false)?;
        }
        if order.iter().any(|v| v.uninstalled) {
            return Ok(String::new());
        }
        rustbox_sys::stream::exit(1);
    }
    if info && o.env.is_none() {
        for (selected, with_private) in [
            (o.print_provides, private),
            (o.digraph, private),
            (o.version, private),
            (o.path, private),
            (o.variables, private),
            (o.variable.is_some(), private),
            (o.requires, private),
            (o.requires_private, true),
        ] {
            if selected && (g.audit.is_some() || with_private != private || g.no_cache) {
                g.order(&o.roots, with_private, false)?;
            }
        }
        return inspection(o, &mut g, &order, if fdo { "" } else { &root });
    }
    let mut out = String::new();
    for (libs, mask) in [(false, o.flags), (true, o.libs)] {
        if mask == 0 {
            continue;
        }
        let collect_private = o.static_link || (!libs && o.env.is_none());
        let changed = collect_private != private;
        let separate_passes = g.audit.is_some() || g.no_cache;
        let verified;
        let names = if changed || separate_passes {
            verified = g.order(&o.roots, collect_private, false).inspect_err(|_| {
                // Validation completed. pkgconf terminates an unsuccessful flag line.
                if o.env.is_none() {
                    let _ = write_fd(1, b"\n");
                }
            })?;
            &verified
        } else {
            &order
        };
        let collected;
        let names = if separate_passes {
            collected = g.order(&o.roots, collect_private, !libs && !o.internal)?;
            &collected
        } else {
            names
        };
        if separate_passes && !libs && o.static_link && !o.pure {
            g.order(&o.roots, collect_private, !o.internal)?;
        }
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
        if let Some(env) = &o.env {
            let mut value = String::new();
            flags.render(&mut value, libs, o, [&sys_i, &sys_l], &root)?;
            if !value.is_empty() {
                let name = if libs { "LIBS" } else { "CFLAGS" };
                let size = out.len()
                    + env.len()
                    + name.len()
                    + 6
                    + value.len()
                    + 3 * value.bytes().filter(|&b| b == b'\'').count();
                if size > 16 << 20 {
                    return Err("package output exceeds 16 MiB".into());
                }
                write!(out, "{env}_{name}='").unwrap();
                // Preserve literal quotes through the assignment's outer shell quoting.
                for part in value.split_inclusive('\'') {
                    out.push_str(part);
                    if part.ends_with('\'') {
                        out.push_str("\\''");
                    }
                }
                out.push_str(" '\n");
            }
        } else {
            flags.render(&mut out, libs, o, [&sys_i, &sys_l], &root)?;
        }
    }
    if o.env.is_none() && o.flags | o.libs != 0 {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push('\n');
    }
    if out.len() > 16 << 20 {
        return Err("package output exceeds 16 MiB".into());
    }
    Ok(out)
}

fn relocate(path: &[u8]) -> Result<(), String> {
    let mut out = Vec::with_capacity(path.len() + 1);
    for &b in path {
        if b != b'/' || out.last() != Some(&b'/') {
            out.push(b);
        }
    }
    out.push(b'\n');
    write_fd(1, &out)
}

pub fn run(args: &[&[u8]]) -> Result<(), String> {
    let mut opts = parse_args(args)?;
    if let Some(path) = &opts.relocate {
        return relocate(path.as_bytes());
    }
    if opts.about {
        return write_fd(1, concat!("Rustbox pkgconf ", env!("CARGO_PKG_VERSION"), " (GPL-3.0-or-later)\nIncludes ISC-licensed fragment parsing from oxidized-pkg-config.\n").as_bytes());
    }
    if opts.tool_version {
        return write_fd(1, format!("{INTERFACE_VERSION}\n").as_bytes());
    }
    if opts.help {
        return write_fd(1, include_bytes!("help.txt"));
    }
    if let Some(minimum) = &opts.minimum {
        if !check_ver(INTERFACE_VERSION, ">=", minimum) {
            rustbox_sys::stream::exit(1);
        }
        return Ok(());
    }
    match query(&mut opts) {
        Ok(output) => write_fd(1, output.as_bytes()),
        Err(_)
            if !opts.errors.unwrap_or(
                opts.flags != 0
                    || opts.libs != 0
                    || opts.debug
                    || opts.validate
                    || opts.variables
                    || opts.version
                    || opts.list
                    || opts.list_names,
            ) =>
        {
            rustbox_sys::stream::exit(1)
        }
        Err(e) if opts.errors_stdout => {
            write_fd(1, format!("{e}\n").as_bytes())?;
            rustbox_sys::stream::exit(1)
        }
        Err(e) => Err(e),
    }
}
