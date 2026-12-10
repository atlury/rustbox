// SPDX-License-Identifier: GPL-3.0-or-later

//! First-principles `pkgconf` / `pkg-config` `.pc` metadata parser and dependency resolver.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::limits::ResourceBudget;
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_out, emit_stderr, is_posixly_correct};

const PKGCONF_VERSION: &str = "3.0.11";

const PKGCONF_HELP: &[u8] = b"\
usage: pkgconf [OPTIONS] [LIBRARIES]

  --help                            display this help and exit
  --version                         print pkgconf version to stdout
  --about                           print pkgconf version and license
  --atleast-pkgconfig-version=VER   require pkg-config compatibility >= VER
  --modversion                      print module versions
  --exists                          test whether requested modules exist
  --atleast-version=VER             require module version >= VER
  --exact-version=VER               require module version == VER
  --max-version=VER                 require module version <= VER
  --cflags                          print all compiler flags
  --cflags-only-I                   print only -I compiler flags
  --cflags-only-other               print non -I compiler flags
  --libs                            print all linker flags
  --libs-only-L                     print only -L linker flags
  --libs-only-l                     print only -l linker flags
  --libs-only-other                 print other linker flags
  --static                          include private dependencies/libs for static linking
  --shared                          use shared linking dependency graph (default)
  --variable=NAME                   print value of variable NAME
  --define-variable=NAME=VALUE      override variable NAME globally
  --define-prefix                   relocate prefix variable from .pc file path
  --dont-define-prefix              disable prefix relocation
  --prefix-variable=NAME            set variable name used for prefix relocation
  --with-path=DIR                   prepend DIR to .pc search path
  --env-only                        search only PKG_CONFIG_PATH and --with-path
  --list-all                        list all discoverable packages with descriptions
  --list-package-names              list all discoverable package names
  --path                            print resolved .pc paths
  --print-requires                  print Requires entries
  --print-requires-private          print Requires.private entries
  --print-provides                  print Provides entries
  --print-variables                 print defined variable names
  --keep-system-cflags              preserve default system -I directories
  --keep-system-libs                preserve default system -L directories
  --uninstalled                     exit 0 if any resolved module is uninstalled
  --no-uninstalled                  ignore *-uninstalled.pc packages
  --validate                        validate requested .pc files
  --maximum-traverse-depth=DEPTH    cap dependency traversal depth
  --newlines                        separate output tokens with newlines
  --print-errors                    emit diagnostic messages on lookup failure
  --short-errors                    emit terse diagnostic messages
  --silence-errors                  suppress lookup error messages
  --errors-to-stdout                send error messages to stdout
";

const DEFAULT_SYSTEM_INCLUDEDIRS: [&str; 2] = ["/usr/include", "/usr/local/include"];
const DEFAULT_SYSTEM_LIBDIRS: [&str; 6] = [
    "/usr/local/lib",
    "/usr/lib",
    "/usr/lib64",
    "/lib",
    "/lib64",
    "/usr/lib/x86_64-linux-gnu",
];
const DEFAULT_SEARCH_PATHS: [&str; 4] = [
    "/usr/local/lib/pkgconfig",
    "/usr/lib/pkgconfig",
    "/usr/lib/x86_64-linux-gnu/pkgconfig",
    "/usr/share/pkgconfig",
];

const SPECS: &[OptSpec<'static>] = &[
    OptSpec::long_flag("help", 1),
    OptSpec::long_flag("version", 2),
    OptSpec::long_flag("about", 3),
    OptSpec::long_flag("verbose", 4),
    OptSpec::long_req("atleast-pkgconfig-version", 5),
    OptSpec::long_flag("errors-to-stdout", 6),
    OptSpec::long_flag("print-errors", 7),
    OptSpec::long_flag("short-errors", 8),
    OptSpec::long_flag("silence-errors", 9),
    OptSpec::long_flag("debug", 10),
    OptSpec::long_flag("list-all", 11),
    OptSpec::long_flag("list-package-names", 12),
    OptSpec::long_flag("no-cache", 13),
    OptSpec::long_req("with-path", 14),
    OptSpec::long_flag("define-prefix", 15),
    OptSpec::long_flag("dont-define-prefix", 16),
    OptSpec::long_req("prefix-variable", 17),
    OptSpec::long_flag("dont-relocate-paths", 18),
    OptSpec::long_req("atleast-version", 19),
    OptSpec::long_req("exact-version", 20),
    OptSpec::long_req("max-version", 21),
    OptSpec::long_flag("exists", 22),
    OptSpec::long_flag("uninstalled", 23),
    OptSpec::long_flag("no-uninstalled", 24),
    OptSpec::long_flag("no-provides", 25),
    OptSpec::long_req("maximum-traverse-depth", 26),
    OptSpec::long_flag("static", 27),
    OptSpec::long_flag("shared", 28),
    OptSpec::long_flag("pure", 29),
    OptSpec::long_flag("env-only", 30),
    OptSpec::long_flag("ignore-conflicts", 31),
    OptSpec::long_flag("validate", 32),
    OptSpec::long_req("define-variable", 33),
    OptSpec::long_req("variable", 34),
    OptSpec::long_flag("cflags", 35),
    OptSpec::long_flag("cflags-only-I", 36),
    OptSpec::long_flag("cflags-only-other", 37),
    OptSpec::long_flag("libs", 38),
    OptSpec::long_flag("libs-only-L", 39),
    OptSpec::long_flag("libs-only-l", 40),
    OptSpec::long_flag("libs-only-other", 41),
    OptSpec::long_flag("print-requires", 42),
    OptSpec::long_flag("print-requires-private", 43),
    OptSpec::long_flag("print-provides", 44),
    OptSpec::long_flag("print-variables", 45),
    OptSpec::long_flag("keep-system-cflags", 46),
    OptSpec::long_flag("keep-system-libs", 47),
    OptSpec::long_flag("path", 48),
    OptSpec::long_flag("modversion", 49),
    OptSpec::long_flag("newlines", 50),
    OptSpec::long_req("fragment-filter", 51),
];

#[derive(Clone, Debug)]
struct PcDep {
    name: String,
    op: Option<(String, String)>,
}

#[derive(Clone, Debug, Default)]
struct PcPackage {
    id: String,
    pc_file: Option<String>,
    uninstalled: bool,
    vars: Vec<(String, String)>,
    name: String,
    description: String,
    version: String,
    raw_version: String,
    has_name: bool,
    has_description: bool,
    has_version: bool,
    requires: Vec<PcDep>,
    requires_private: Vec<PcDep>,
    conflicts: Vec<PcDep>,
    provides: Vec<PcDep>,
    cflags: Vec<String>,
    cflags_private: Vec<String>,
    libs: Vec<String>,
    libs_private: Vec<String>,
}

fn vercmp(a: &str, b: &str) -> Ordering {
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
            return if is_num { Ordering::Greater } else { Ordering::Less };
        }
        let (si, sj) = (i, j);
        if is_num {
            while i < ab.len() && ab[i].is_ascii_digit() {
                i += 1;
            }
            while j < bb.len() && bb[j].is_ascii_digit() {
                j += 1;
            }
            let na = ab[si..i].iter().skip_while(|&&c| c == b'0').copied().collect::<Vec<u8>>();
            let nb = bb[sj..j].iter().skip_while(|&&c| c == b'0').copied().collect::<Vec<u8>>();
            let ord = na.len().cmp(&nb.len()).then_with(|| na.cmp(&nb));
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

fn check_ver(actual: &str, op: &str, want: &str) -> bool {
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

fn is_op_tok(t: &str) -> bool {
    matches!(t, "=" | "==" | "!=" | "<" | "<=" | ">" | ">=")
}

fn parse_dep_list(s: &str) -> Vec<PcDep> {
    let mut toks = Vec::new();
    let mut cur = String::new();
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b',' || b.is_ascii_whitespace() {
            if !cur.is_empty() {
                toks.push(core::mem::take(&mut cur));
            }
            i += 1;
        } else if matches!(b, b'<' | b'>' | b'=' | b'!') {
            if !cur.is_empty() {
                toks.push(core::mem::take(&mut cur));
            }
            let mut op = String::new();
            op.push(b as char);
            if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                op.push('=');
                i += 1;
            }
            toks.push(op);
            i += 1;
        } else {
            cur.push(b as char);
            i += 1;
        }
    }
    if !cur.is_empty() {
        toks.push(cur);
    }
    let mut deps = Vec::new();
    let mut k = 0usize;
    while k < toks.len() {
        let name = toks[k].clone();
        if k + 2 < toks.len() && is_op_tok(&toks[k + 1]) {
            deps.push(PcDep {
                name,
                op: Some((toks[k + 1].clone(), toks[k + 2].clone())),
            });
            k += 3;
        } else {
            deps.push(PcDep { name, op: None });
            k += 1;
        }
    }
    deps
}

fn shell_split_flags(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = s.chars().peekable();
    let mut in_sq = false;
    let mut in_dq = false;
    while let Some(c) = chars.next() {
        if in_sq {
            if c == '\'' {
                in_sq = false;
            } else {
                cur.push(c);
            }
        } else if in_dq {
            if c == '"' {
                in_dq = false;
            } else if c == '\\' {
                if let Some(nc) = chars.next() {
                    cur.push(nc);
                }
            } else {
                cur.push(c);
            }
        } else {
            match c {
                '\'' => in_sq = true,
                '"' => in_dq = true,
                '\\' => {
                    if let Some(nc) = chars.next() {
                        cur.push(nc);
                    }
                }
                w if w.is_ascii_whitespace() => {
                    if !cur.is_empty() {
                        out.push(core::mem::take(&mut cur));
                    }
                }
                other => cur.push(other),
            }
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn expand_vars_inner(
    raw: &str,
    local_vars: &[(String, String)],
    global_vars: &[(String, String)],
    cache: &mut BTreeMap<String, String>,
    visiting: &mut BTreeSet<String>,
    depth: usize,
    max_depth: usize,
    max_bytes: usize,
) -> Result<String, &'static str> {
    if depth > max_depth {
        return Err("variable expansion nesting limit exceeded");
    }
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'$' {
                if out.len() + 1 > max_bytes {
                    return Err("variable expansion size limit exceeded");
                }
                out.push('$');
                i += 2;
                continue;
            }
            if i + 1 < bytes.len() && (bytes[i + 1] == b'{' || bytes[i + 1] == b'(') {
                let close = if bytes[i + 1] == b'{' { b'}' } else { b')' };
                if let Some(rel_end) = bytes[i + 2..].iter().position(|&b| b == close) {
                    let key = &raw[i + 2..i + 2 + rel_end];
                    let resolved = if let Some((_, v)) = global_vars.iter().rev().find(|(k, _)| k == key) {
                        Some(v.clone())
                    } else if let Some(cached) = cache.get(key) {
                        Some(cached.clone())
                    } else if let Some((_, v)) = local_vars.iter().rev().find(|(k, _)| k == key) {
                        if !visiting.insert(key.to_string()) {
                            return Err("cyclic variable expansion in .pc file");
                        }
                        let exp = expand_vars_inner(
                            v,
                            local_vars,
                            global_vars,
                            cache,
                            visiting,
                            depth + 1,
                            max_depth,
                            max_bytes,
                        )?;
                        visiting.remove(key);
                        cache.insert(key.to_string(), exp.clone());
                        Some(exp)
                    } else {
                        None
                    };
                    if let Some(val) = resolved {
                        if out.len().saturating_add(val.len()) > max_bytes {
                            return Err("variable expansion size limit exceeded");
                        }
                        out.push_str(&val);
                    }
                    i += 3 + rel_end;
                    continue;
                }
            }
        }
        let ch = raw[i..].chars().next().unwrap_or('\0');
        if out.len().saturating_add(ch.len_utf8()) > max_bytes {
            return Err("variable expansion size limit exceeded");
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok(out)
}

fn expand_vars_bounded(
    raw: &str,
    local_vars: &[(String, String)],
    global_vars: &[(String, String)],
    cache: &mut BTreeMap<String, String>,
    max_depth: usize,
    max_bytes: usize,
) -> Result<String, &'static str> {
    let mut visiting = BTreeSet::new();
    expand_vars_inner(
        raw,
        local_vars,
        global_vars,
        cache,
        &mut visiting,
        0,
        max_depth,
        max_bytes,
    )
}

fn read_pc_file_bounded(sys: &mut dyn Sys, path: &[u8], max_bytes: usize) -> Result<Vec<u8>, i32> {
    let fd = sys.openat_flags(
        rustbox_sys::AT_FDCWD,
        path,
        0,
        rustbox_sys::DD_O_NONBLOCK,
        0,
        true,
        false,
    )?;
    let mut out = Vec::new();
    let mut chunk = [0u8; 16384];
    loop {
        match sys.read_fd(fd, &mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if out.len().saturating_add(n) > max_bytes {
                    let _ = sys.close_fd(fd);
                    return Err(27);
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(e) => {
                let _ = sys.close_fd(fd);
                return Err(e);
            }
        }
    }
    let _ = sys.close_fd(fd);
    Ok(out)
}

fn guess_relocated_prefix(pc_path: &str) -> Option<String> {
    let dir = pc_path.rsplit_once('/')?.0;
    let (parent, leaf) = dir.rsplit_once('/')?;
    if leaf != "pkgconfig" {
        return None;
    }
    let (grand, mid) = parent.rsplit_once('/').unwrap_or(("", parent));
    if matches!(mid, "lib" | "lib64" | "lib32" | "share" | "libdata") && !grand.is_empty() {
        return Some(grand.to_string());
    }
    if let Some((g2, m2)) = grand.rsplit_once('/') {
        if matches!(m2, "lib" | "lib64") && !g2.is_empty() {
            return Some(g2.to_string());
        }
    }
    None
}

fn relocate_prefix_boundary(val: &str, old_pfx: &str, new_pfx: &str) -> String {
    let old_clean = old_pfx.trim_end_matches('/');
    if old_clean.is_empty() || !val.starts_with(old_clean) {
        return val.to_string();
    }
    let rest = &val[old_clean.len()..];
    if rest.is_empty() {
        return new_pfx.to_string();
    }
    if rest.starts_with('/') {
        let mut s = new_pfx.trim_end_matches('/').to_string();
        s.push_str(rest);
        return s;
    }
    val.to_string()
}

fn parse_pc_file(
    id: &str,
    pc_path: Option<&str>,
    data: &[u8],
    global_vars: &[(String, String)],
    define_prefix: bool,
    prefix_var: &str,
    max_depth: usize,
    max_expand_bytes: usize,
) -> Result<PcPackage, &'static str> {
    let text = String::from_utf8_lossy(data);
    let mut logical_lines = Vec::new();
    let mut cur = String::new();
    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some(stripped) = line.strip_suffix('\\') {
            cur.push_str(stripped);
            cur.push(' ');
        } else {
            cur.push_str(line);
            logical_lines.push(core::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        logical_lines.push(cur);
    }

    let mut pkg = PcPackage {
        id: id.to_string(),
        pc_file: pc_path.map(ToString::to_string),
        uninstalled: id.ends_with("-uninstalled")
            || pc_path.is_some_and(|p| p.ends_with("-uninstalled.pc")),
        ..PcPackage::default()
    };
    if let Some(p) = pc_path {
        let dir = p.rsplit_once('/').map(|(d, _)| d).unwrap_or(".");
        pkg.vars.push(("pcfiledir".to_string(), dir.to_string()));
    }

    let mut raw_fields: Vec<(String, String)> = Vec::new();
    for line in logical_lines {
        let mut in_sq = false;
        let mut in_dq = false;
        let mut esc = false;
        let mut cut = line.len();
        for (idx, ch) in line.char_indices() {
            if esc {
                esc = false;
                continue;
            }
            if ch == '\\' && !in_sq {
                esc = true;
                continue;
            }
            if ch == '\'' && !in_dq {
                in_sq = !in_sq;
            } else if ch == '"' && !in_sq {
                in_dq = !in_dq;
            } else if ch == '#' && !in_sq && !in_dq {
                cut = idx;
                break;
            }
        }
        let clean = line[..cut].trim();
        if clean.is_empty() {
            continue;
        }
        let eq_pos = clean.find('=');
        let col_pos = clean.find(':');
        match (eq_pos, col_pos) {
            (Some(eq), None) => {
                pkg.vars.push((clean[..eq].trim().to_string(), clean[eq + 1..].trim().to_string()));
            }
            (Some(eq), Some(col)) if eq < col => {
                pkg.vars.push((clean[..eq].trim().to_string(), clean[eq + 1..].trim().to_string()));
            }
            (_, Some(col)) => {
                raw_fields.push((
                    clean[..col].trim().to_ascii_lowercase(),
                    clean[col + 1..].trim().to_string(),
                ));
            }
            _ => {}
        }
    }

    if define_prefix {
        if let Some(p) = pc_path {
            if let Some(new_pfx) = guess_relocated_prefix(p) {
                let old_pfx = pkg
                    .vars
                    .iter()
                    .rev()
                    .find(|(k, _)| k == prefix_var)
                    .map(|(_, v)| v.clone());
                if let Some(old) = old_pfx {
                    for (k, v) in &mut pkg.vars {
                        if k == prefix_var {
                            *v = new_pfx.clone();
                        } else {
                            *v = relocate_prefix_boundary(v, &old, &new_pfx);
                        }
                    }
                } else {
                    pkg.vars.push((prefix_var.to_string(), new_pfx));
                }
            }
        }
    }

    let mut var_cache = BTreeMap::new();
    for (key, raw_val) in raw_fields {
        let val = expand_vars_bounded(
            &raw_val,
            &pkg.vars,
            global_vars,
            &mut var_cache,
            max_depth,
            max_expand_bytes,
        )?;
        match key.as_str() {
            "name" => {
                pkg.name = val;
                pkg.has_name = true;
            }
            "description" => {
                pkg.description = val;
                pkg.has_description = true;
            }
            "version" => {
                pkg.raw_version = raw_val;
                pkg.version = val;
                pkg.has_version = true;
            }
            "requires" => pkg.requires.extend(parse_dep_list(&val)),
            "requires.private" => pkg.requires_private.extend(parse_dep_list(&val)),
            "conflicts" => pkg.conflicts.extend(parse_dep_list(&val)),
            "provides" => pkg.provides.extend(parse_dep_list(&val)),
            "cflags" => pkg.cflags.extend(shell_split_flags(&val)),
            "cflags.private" => pkg.cflags_private.extend(shell_split_flags(&val)),
            "libs" => pkg.libs.extend(shell_split_flags(&val)),
            "libs.private" => pkg.libs_private.extend(shell_split_flags(&val)),
            _ => {}
        }
    }
    if pkg.provides.iter().all(|p| p.name != pkg.id) {
        pkg.provides.insert(
            0,
            PcDep {
                name: pkg.id.clone(),
                op: if pkg.version.is_empty() {
                    None
                } else {
                    Some(("=".to_string(), pkg.version.clone()))
                },
            },
        );
    }
    Ok(pkg)
}

fn builtin_pkgconf_package(name: &str) -> PcPackage {
    PcPackage {
        id: name.to_string(),
        name: name.to_string(),
        description: "pkg-config compatible metadata query engine".to_string(),
        version: PKGCONF_VERSION.to_string(),
        raw_version: PKGCONF_VERSION.to_string(),
        has_name: true,
        has_description: true,
        has_version: true,
        ..PcPackage::default()
    }
}

struct Resolver<'a> {
    search_dirs: Vec<String>,
    global_vars: Vec<(String, String)>,
    define_prefix: bool,
    prefix_var: String,
    no_uninstalled: bool,
    max_depth: usize,
    max_file_bytes: usize,
    max_expand_bytes: usize,
    budget: &'a mut ResourceBudget,
    sys: &'a mut dyn Sys,
}

impl<'a> Resolver<'a> {
    fn load_package(&mut self, query_name: &str) -> Result<Option<PcPackage>, String> {
        if query_name.ends_with(".pc") || query_name.contains('/') {
            let Ok(data) = read_pc_file_bounded(self.sys, query_name.as_bytes(), self.max_file_bytes)
            else {
                return Ok(None);
            };
            let stem = query_name
                .rsplit('/')
                .next()
                .unwrap_or(query_name)
                .strip_suffix(".pc")
                .unwrap_or(query_name);
            let pkg = parse_pc_file(
                stem,
                Some(query_name),
                &data,
                &self.global_vars,
                self.define_prefix,
                &self.prefix_var,
                self.max_depth,
                self.max_expand_bytes,
            )
            .map_err(|e| format!("{query_name}: {e}"))?;
            return Ok(Some(pkg));
        }

        for dir in &self.search_dirs {
            let base = dir.trim_end_matches('/');
            if !self.no_uninstalled && !query_name.ends_with("-uninstalled") {
                let uninst = format!("{base}/{query_name}-uninstalled.pc");
                if let Ok(data) =
                    read_pc_file_bounded(self.sys, uninst.as_bytes(), self.max_file_bytes)
                {
                    let pkg = parse_pc_file(
                        query_name,
                        Some(&uninst),
                        &data,
                        &self.global_vars,
                        self.define_prefix,
                        &self.prefix_var,
                        self.max_depth,
                        self.max_expand_bytes,
                    )
                    .map_err(|e| format!("{uninst}: {e}"))?;
                    return Ok(Some(pkg));
                }
            }
            let cand = format!("{base}/{query_name}.pc");
            match read_pc_file_bounded(self.sys, cand.as_bytes(), self.max_file_bytes) {
                Ok(data) => {
                    let pkg = parse_pc_file(
                        query_name,
                        Some(&cand),
                        &data,
                        &self.global_vars,
                        self.define_prefix,
                        &self.prefix_var,
                        self.max_depth,
                        self.max_expand_bytes,
                    )
                    .map_err(|e| format!("{cand}: {e}"))?;
                    return Ok(Some(pkg));
                }
                Err(27) => return Err(format!("{cand}: .pc file exceeds resource budget")),
                Err(_) => {}
            }
        }

        if matches!(query_name, "pkg-config" | "pkgconf") {
            return Ok(Some(builtin_pkgconf_package(query_name)));
        }
        Ok(None)
    }

    fn resolve_graph(
        &mut self,
        roots: &[PcDep],
        include_private: bool,
        ignore_conflicts: bool,
    ) -> Result<Vec<PcPackage>, String> {
        let mut post_order: Vec<PcPackage> = Vec::new();
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut visiting: BTreeSet<String> = BTreeSet::new();
        for dep in roots {
            self.visit(
                dep,
                0,
                include_private,
                &mut visited,
                &mut visiting,
                &mut post_order,
            )?;
        }
        post_order.reverse();
        if !ignore_conflicts {
            for pkg in &post_order {
                for c in &pkg.conflicts {
                    if let Some(existing) = post_order.iter().find(|p| p.id == c.name) {
                        let hit = match c.op {
                            Some((ref op, ref v)) => check_ver(&existing.version, op, v),
                            None => true,
                        };
                        if hit {
                            return Err(format!("Package '{}' conflicts with '{}'.", pkg.id, c.name));
                        }
                    }
                }
            }
        }
        Ok(post_order)
    }

    fn visit(
        &mut self,
        dep: &PcDep,
        depth: usize,
        include_private: bool,
        visited: &mut BTreeSet<String>,
        visiting: &mut BTreeSet<String>,
        post_order: &mut Vec<PcPackage>,
    ) -> Result<(), String> {
        let pkg = self
            .load_package(&dep.name)?
            .ok_or_else(|| format!("Package '{}' was not found in the pkg-config search path.", dep.name))?;
        if let Some((ref op, ref want)) = dep.op {
            if !check_ver(&pkg.version, op, want) {
                return Err(format!(
                    "Package dependency requirement '{} {} {}' could not be satisfied (have '{}').",
                    dep.name, op, want, pkg.version
                ));
            }
        }
        if visited.contains(&pkg.id) {
            return Ok(());
        }
        if depth >= self.max_depth || !visiting.insert(pkg.id.clone()) {
            return Ok(());
        }
        self.budget
            .record_entry()
            .map_err(|_| "package resolution entry budget exceeded".to_string())?;
        let mut children = pkg.requires.clone();
        if include_private {
            children.extend(pkg.requires_private.clone());
        }
        for child in &children {
            self.visit(
                child,
                depth + 1,
                include_private,
                visited,
                visiting,
                post_order,
            )?;
        }
        visiting.remove(&pkg.id);
        visited.insert(pkg.id.clone());
        post_order.push(pkg);
        Ok(())
    }
}

fn split_colon_env(sys: &dyn Sys, name: &[u8]) -> Vec<String> {
    let Some(val) = sys.env_var(name) else {
        return Vec::new();
    };
    String::from_utf8_lossy(&val)
        .split(':')
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn parse_depth(s: &str, cap: usize) -> Option<usize> {
    let t = s.trim();
    if t == "-1" {
        return Some(cap);
    }
    t.parse::<usize>().ok().map(|d| d.min(cap))
}

fn apply_sysroot_flag(flag: &str, sysroot: Option<&str>) -> String {
    let Some(sr) = sysroot.filter(|s| !s.is_empty()) else {
        return flag.to_string();
    };
    let sr_clean = sr.trim_end_matches('/');
    for pfx in ["-I", "-L"] {
        if let Some(path) = flag.strip_prefix(pfx) {
            if path.starts_with('/') && !path.starts_with(sr_clean) {
                return format!("{pfx}{sr_clean}{path}");
            }
        }
    }
    flag.to_string()
}

pub fn run_pkgconf(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let mut budget = crate::security_gate::resource_budget_for_env(b"pkgconf", sys);
    let max_budget_depth = (budget.max_nesting as usize).max(1);
    let max_file_bytes = (budget.max_item_bytes.min(4 * 1024 * 1024)) as usize;
    let max_expand_bytes = (budget.max_item_bytes.min(1024 * 1024)) as usize;

    let posix = is_posixly_correct(sys);
    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(prog, args, SPECS, GetoptMode::Permute, posix, locale) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut verbose = false;
    let mut errors_to_stdout = false;
    let mut print_errors = false;
    let mut silence_errors = false;
    let mut list_all = false;
    let mut list_names = false;
    let mut with_paths: Vec<String> = Vec::new();
    let mut define_prefix = true;
    let mut dont_define_prefix = false;
    let mut prefix_var = "prefix".to_string();
    let mut atleast_pkgver: Option<String> = None;
    let mut atleast_ver: Option<String> = None;
    let mut exact_ver: Option<String> = None;
    let mut max_ver: Option<String> = None;
    let mut want_exists = false;
    let mut want_uninstalled = false;
    let mut no_uninstalled = sys.env_var(b"PKG_CONFIG_DISABLE_UNINSTALLED").is_some();
    let mut max_depth: Option<usize> = None;
    let mut static_mode = false;
    let mut env_only = false;
    let mut ignore_conflicts = false;
    let mut want_validate = false;
    let mut global_vars: Vec<(String, String)> = Vec::new();
    let mut query_var: Option<String> = None;
    let mut cflags_i = false;
    let mut cflags_other = false;
    let mut libs_big_l = false;
    let mut libs_small_l = false;
    let mut libs_other = false;
    let mut print_req = false;
    let mut print_req_priv = false;
    let mut print_prov = false;
    let mut print_vars = false;
    let mut keep_sys_cflags = sys.env_var(b"PKG_CONFIG_ALLOW_SYSTEM_CFLAGS").is_some();
    let mut keep_sys_libs = sys.env_var(b"PKG_CONFIG_ALLOW_SYSTEM_LIBS").is_some();
    let mut want_path = false;
    let mut want_modversion = false;
    let mut newlines = false;
    let mut frag_filter: Option<String> = None;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, prog, PKGCONF_HELP),
            OptEvent::Version => return emit_out(sys, prog, format!("{PKGCONF_VERSION}\n").as_bytes()),
            OptEvent::Option { val, arg } => match val {
                1 => return emit_out(sys, prog, PKGCONF_HELP),
                2 => return emit_out(sys, prog, format!("{PKGCONF_VERSION}\n").as_bytes()),
                3 => return emit_out(sys, prog, format!("pkgconf {PKGCONF_VERSION}\n").as_bytes()),
                4 | 10 | 13 | 25 | 29 => {
                    if val == 4 {
                        verbose = true;
                    }
                }
                5 => atleast_pkgver = Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                6 => errors_to_stdout = true,
                7 | 8 => print_errors = true,
                9 => silence_errors = true,
                11 => list_all = true,
                12 => list_names = true,
                14 => with_paths.push(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                15 => define_prefix = true,
                16 | 18 => dont_define_prefix = true,
                17 => prefix_var = String::from_utf8_lossy(arg.unwrap_or(b"prefix")).into_owned(),
                19 => atleast_ver = Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                20 => exact_ver = Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                21 => max_ver = Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                22 => want_exists = true,
                23 => want_uninstalled = true,
                24 => no_uninstalled = true,
                26 => {
                    let s = String::from_utf8_lossy(arg.unwrap_or(b""));
                    let Some(d) = parse_depth(&s, max_budget_depth) else {
                        emit_stderr(sys, format!("pkgconf: invalid maximum traverse depth: {s}\n").as_bytes());
                        return 1;
                    };
                    max_depth = Some(d);
                }
                27 => static_mode = true,
                28 => static_mode = false,
                30 => env_only = true,
                31 => ignore_conflicts = true,
                32 => want_validate = true,
                33 => {
                    let kv = String::from_utf8_lossy(arg.unwrap_or(b""));
                    let Some((k, v)) = kv.split_once('=') else {
                        emit_stderr(sys, b"pkgconf: --define-variable requires NAME=VALUE\n");
                        return 1;
                    };
                    global_vars.push((k.to_string(), v.to_string()));
                }
                34 => query_var = Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                35 => {
                    cflags_i = true;
                    cflags_other = true;
                }
                36 => cflags_i = true,
                37 => cflags_other = true,
                38 => {
                    libs_big_l = true;
                    libs_small_l = true;
                    libs_other = true;
                }
                39 => libs_big_l = true,
                40 => libs_small_l = true,
                41 => libs_other = true,
                42 => print_req = true,
                43 => print_req_priv = true,
                44 => print_prov = true,
                45 => print_vars = true,
                46 => keep_sys_cflags = true,
                47 => keep_sys_libs = true,
                48 => want_path = true,
                49 => want_modversion = true,
                50 => newlines = true,
                51 => frag_filter = Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                _ => {}
            },
        }
    }

    if let Some(ref req_ver) = atleast_pkgver {
        return if check_ver(PKGCONF_VERSION, ">=", req_ver) { 0 } else { 1 };
    }

    if sys.env_var(b"PKG_CONFIG_DONT_DEFINE_PREFIX").is_some() || dont_define_prefix {
        define_prefix = false;
    }
    if max_depth.is_none() {
        if let Some(ev) = sys.env_var(b"PKG_CONFIG_MAXIMUM_TRAVERSE_DEPTH") {
            let s = String::from_utf8_lossy(&ev);
            let Some(d) = parse_depth(&s, max_budget_depth) else {
                emit_stderr(sys, b"pkgconf: invalid PKG_CONFIG_MAXIMUM_TRAVERSE_DEPTH\n");
                return 1;
            };
            max_depth = Some(d);
        }
    }

    let mut search_dirs = with_paths;
    search_dirs.extend(split_colon_env(sys, b"PKG_CONFIG_PATH"));
    if !env_only {
        let libdir = split_colon_env(sys, b"PKG_CONFIG_LIBDIR");
        if !libdir.is_empty() {
            search_dirs.extend(libdir);
        } else {
            search_dirs.extend(DEFAULT_SEARCH_PATHS.iter().map(|s| (*s).to_string()));
        }
    }

    let mut resolver = Resolver {
        search_dirs: search_dirs.clone(),
        global_vars,
        define_prefix,
        prefix_var,
        no_uninstalled,
        max_depth: max_depth.unwrap_or(max_budget_depth),
        max_file_bytes,
        max_expand_bytes,
        budget: &mut budget,
        sys,
    };

    if list_all || list_names {
        let mut rows = BTreeMap::new();
        for dir in &search_dirs {
            let Ok(entries) = resolver.sys.read_dir(dir.as_bytes()) else {
                continue;
            };
            for (ent_name, ent_dtype) in entries {
                if ent_dtype == 4 {
                    continue;
                }
                let fname = String::from_utf8_lossy(&ent_name);
                let Some(stem) = fname.strip_suffix(".pc") else {
                    continue;
                };
                if let alloc::collections::btree_map::Entry::Vacant(entry) = rows.entry(stem.to_string()) {
                    if resolver.budget.record_entry().is_err() {
                        emit_stderr(resolver.sys, b"pkgconf: entry budget exceeded\n");
                        return 1;
                    }
                    let full = format!("{}/{fname}", dir.trim_end_matches('/'));
                    let description = if let Ok(data) =
                        read_pc_file_bounded(resolver.sys, full.as_bytes(), resolver.max_file_bytes)
                    {
                        let Ok(pkg) = parse_pc_file(
                            stem,
                            Some(&full),
                            &data,
                            &resolver.global_vars,
                            resolver.define_prefix,
                            &resolver.prefix_var,
                            resolver.max_depth,
                            resolver.max_expand_bytes,
                        ) else {
                            emit_stderr(resolver.sys, b"pkgconf: .pc expansion budget exceeded\n");
                            return 1;
                        };
                        Some(format!("{} - {}", pkg.name, pkg.description))
                    } else {
                        None
                    };
                    entry.insert(description);
                }
            }
        }
        let mut out = String::new();
        for (id, desc) in rows {
            let Some(desc) = desc else { continue };
            if list_names {
                out.push_str(&id);
                out.push('\n');
            } else {
                out.push_str(&format!("{id:<30} {desc}\n"));
            }
        }
        return emit_out(resolver.sys, prog, out.as_bytes());
    }

    let mut query_deps: Vec<PcDep> = Vec::new();
    for &op_arg in &parsed.operands {
        query_deps.extend(parse_dep_list(&String::from_utf8_lossy(op_arg)));
    }
    if query_deps.is_empty() {
        if !silence_errors {
            emit_stderr(resolver.sys, b"pkgconf: no package specified\n");
        }
        return 1;
    }

    for dep in &mut query_deps {
        if dep.op.is_none() {
            if let Some(ref v) = exact_ver {
                dep.op = Some(("=".to_string(), v.clone()));
            } else if let Some(ref v) = atleast_ver {
                dep.op = Some((">=".to_string(), v.clone()));
            } else if let Some(ref v) = max_ver {
                dep.op = Some(("<=".to_string(), v.clone()));
            }
        }
    }

    let emit_err = |sys: &mut dyn Sys, msg: &str| {
        if silence_errors {
            return;
        }
        let any_output_mode = cflags_i
            || cflags_other
            || libs_big_l
            || libs_small_l
            || libs_other
            || want_modversion
            || query_var.is_some()
            || want_validate
            || print_errors;
        if !any_output_mode && !want_path {
            return;
        }
        let line = format!("{msg}\n");
        if errors_to_stdout {
            let _ = emit_out(sys, prog, line.as_bytes());
        } else {
            emit_stderr(sys, line.as_bytes());
        }
    };

    if want_validate {
        let mut out = String::new();
        let mut rc = 0;
        for dep in &query_deps {
            let pkg = match resolver.load_package(&dep.name) {
                Ok(Some(p)) => p,
                Ok(None) => {
                    emit_err(resolver.sys, &format!("Package '{}' not found", dep.name));
                    rc = 1;
                    continue;
                }
                Err(msg) => {
                    emit_err(resolver.sys, &msg);
                    rc = 1;
                    continue;
                }
            };
            if pkg.raw_version.trim().chars().any(|c| c.is_ascii_whitespace()) {
                out.push_str(&format!(
                    "{}: warning: malformed version field with whitespace\n",
                    pkg.pc_file.as_deref().unwrap_or(&pkg.id)
                ));
            }
            if !pkg.has_name || !pkg.has_version || !pkg.has_description {
                rc = 1;
            }
        }
        if !out.is_empty() {
            let _ = emit_out(resolver.sys, prog, out.as_bytes());
        }
        return rc;
    }

    let mut direct_pkgs = Vec::with_capacity(query_deps.len());
    for dep in &query_deps {
        let pkg = match resolver.load_package(&dep.name) {
            Ok(Some(p)) => p,
            Ok(None) => {
                emit_err(resolver.sys, &format!("Package '{}' not found", dep.name));
                return 1;
            }
            Err(msg) => {
                emit_err(resolver.sys, &msg);
                return 1;
            }
        };
        if let Some((ref op, ref want)) = dep.op {
            if !check_ver(&pkg.version, op, want) {
                emit_err(
                    resolver.sys,
                    &format!("Requested '{} {} {}' but version is '{}'", dep.name, op, want, pkg.version),
                );
                return 1;
            }
        }
        direct_pkgs.push(pkg);
    }

    if want_path {
        let mut out = String::new();
        for pkg in &direct_pkgs {
            if let Some(ref p) = pkg.pc_file {
                out.push_str(p);
                out.push('\n');
            }
        }
        return emit_out(resolver.sys, prog, out.as_bytes());
    }

    if want_modversion {
        let mut out = String::new();
        for pkg in &direct_pkgs {
            if verbose {
                out.push_str(&format!("{}: {}\n", pkg.id, pkg.version));
            } else {
                out.push_str(&pkg.version);
                out.push('\n');
            }
        }
        return emit_out(resolver.sys, prog, out.as_bytes());
    }

    if let Some(ref var_name) = query_var {
        let mut vals = Vec::new();
        for pkg in &direct_pkgs {
            let raw = format!("${{{var_name}}}");
            let mut cache = BTreeMap::new();
            let Ok(v) = expand_vars_bounded(
                &raw,
                &pkg.vars,
                &resolver.global_vars,
                &mut cache,
                resolver.max_depth,
                resolver.max_expand_bytes,
            ) else {
                emit_err(resolver.sys, "variable expansion limit exceeded");
                return 1;
            };
            if !v.is_empty() {
                vals.push(v);
            }
        }
        let mut out = vals.join(if newlines { "\n" } else { " " });
        if !out.is_empty() {
            out.push('\n');
        }
        return emit_out(resolver.sys, prog, out.as_bytes());
    }

    if print_req || print_req_priv || print_prov || print_vars {
        let mut out = String::new();
        for pkg in &direct_pkgs {
            if print_req {
                for d in &pkg.requires {
                    match d.op {
                        Some((ref op, ref v)) => out.push_str(&format!("{} {op} {v}\n", d.name)),
                        None => out.push_str(&format!("{}\n", d.name)),
                    }
                }
            }
            if print_req_priv {
                for d in &pkg.requires_private {
                    match d.op {
                        Some((ref op, ref v)) => out.push_str(&format!("{} {op} {v}\n", d.name)),
                        None => out.push_str(&format!("{}\n", d.name)),
                    }
                }
            }
            if print_prov {
                for d in &pkg.provides {
                    match d.op {
                        Some((ref op, ref v)) => out.push_str(&format!("{} {op} {v}\n", d.name)),
                        None => out.push_str(&format!("{}\n", d.name)),
                    }
                }
            }
            if print_vars {
                let mut keys: Vec<&str> = pkg.vars.iter().map(|(k, _)| k.as_str()).collect();
                keys.sort_unstable();
                keys.dedup();
                for k in keys {
                    out.push_str(k);
                    out.push('\n');
                }
            }
        }
        return emit_out(resolver.sys, prog, out.as_bytes());
    }

    let any_cflags = cflags_i || cflags_other;
    let any_libs = libs_big_l || libs_small_l || libs_other;
    let need_priv_graph = static_mode || any_cflags || !any_libs || want_exists;
    let graph = match resolver.resolve_graph(&query_deps, need_priv_graph, ignore_conflicts) {
        Ok(g) => g,
        Err(msg) => {
            emit_err(resolver.sys, &msg);
            return 1;
        }
    };

    if want_uninstalled {
        return if graph.iter().any(|p| p.uninstalled) { 0 } else { 1 };
    }

    if !any_cflags && !any_libs {
        return 0;
    }

    let sys_inc = {
        let env_inc = split_colon_env(resolver.sys, b"PKG_CONFIG_SYSTEM_INCLUDE_PATH");
        if env_inc.is_empty() {
            DEFAULT_SYSTEM_INCLUDEDIRS.iter().map(|s| (*s).to_string()).collect::<Vec<_>>()
        } else {
            env_inc
        }
    };
    let sys_lib = {
        let env_lib = split_colon_env(resolver.sys, b"PKG_CONFIG_SYSTEM_LIBRARY_PATH");
        if env_lib.is_empty() {
            DEFAULT_SYSTEM_LIBDIRS.iter().map(|s| (*s).to_string()).collect::<Vec<_>>()
        } else {
            env_lib
        }
    };
    let sysroot = resolver
        .sys
        .env_var(b"PKG_CONFIG_SYSROOT_DIR")
        .map(|v| String::from_utf8_lossy(&v).into_owned());

    let mut out_frags: Vec<String> = Vec::new();

    if any_cflags {
        let mut seen = BTreeSet::new();
        for pkg in &graph {
            let iter = pkg.cflags.iter().chain(
                if static_mode { pkg.cflags_private.iter() } else { [].iter() },
            );
            for f in iter {
                let is_i = f.starts_with("-I");
                if is_i && !cflags_i {
                    continue;
                }
                if !is_i && !cflags_other {
                    continue;
                }
                if is_i && !keep_sys_cflags {
                    let dir = f[2..].trim_end_matches('/');
                    if sys_inc.iter().any(|s| s.trim_end_matches('/') == dir) {
                        continue;
                    }
                }
                let mapped = apply_sysroot_flag(f, sysroot.as_deref());
                if seen.insert(mapped.clone()) {
                    out_frags.push(mapped);
                }
            }
        }
    }

    if any_libs {
        let libs_graph = if static_mode {
            graph
        } else {
            match resolver.resolve_graph(&query_deps, false, ignore_conflicts) {
                Ok(g) => g,
                Err(msg) => {
                    emit_err(resolver.sys, &msg);
                    return 1;
                }
            }
        };

        let mut raw_libs: Vec<String> = Vec::new();
        for pkg in &libs_graph {
            raw_libs.extend(pkg.libs.iter().cloned());
            if static_mode {
                raw_libs.extend(pkg.libs_private.iter().cloned());
            }
        }

        // Deduplicate -L and non-library flags left-to-right, and -l flags right-to-left
        // so dependent libraries precede the libraries they require on the linker line.
        let mut keep = vec![true; raw_libs.len()];
        let mut seen_l_rev = BTreeSet::new();
        for idx in (0..raw_libs.len()).rev() {
            if raw_libs[idx].starts_with("-l") && !seen_l_rev.insert(raw_libs[idx].clone()) {
                keep[idx] = false;
            }
        }
        let mut seen_other = BTreeSet::new();
        for (idx, f) in raw_libs.into_iter().enumerate() {
            if !keep[idx] {
                continue;
            }
            let is_big_l = f.starts_with("-L");
            let is_small_l = f.starts_with("-l");
            if is_big_l && !libs_big_l {
                continue;
            }
            if is_small_l && !libs_small_l {
                continue;
            }
            if !is_big_l && !is_small_l && !libs_other {
                continue;
            }
            if is_big_l && !keep_sys_libs {
                let dir = f[2..].trim_end_matches('/');
                if sys_lib.iter().any(|s| s.trim_end_matches('/') == dir) {
                    continue;
                }
            }
            let mapped = apply_sysroot_flag(&f, sysroot.as_deref());
            if is_small_l || seen_other.insert(mapped.clone()) {
                out_frags.push(mapped);
            }
        }
    }

    if let Some(ref filt) = frag_filter {
        out_frags.retain(|f| {
            if let Some(rest) = f.strip_prefix('-') {
                rest.chars().next().is_some_and(|c| filt.contains(c))
            } else {
                filt.contains('O')
            }
        });
    }

    let sep = if newlines { "\n" } else { " " };
    let mut text = out_frags.join(sep);
    text.push('\n');
    emit_out(resolver.sys, prog, text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn pkgconf_resolves_dag_cflags_libs_static_and_prefix_relocation() {
        let mut sys = MockSys::default();
        sys.files.insert(
            b"/pc/zlib.pc".to_vec(),
            b"prefix=/usr\nlibdir=${prefix}/lib\nincludedir=${prefix}/include\n\
Name: zlib\nDescription: compression\nVersion: 1.3.1\n\
Libs: -L${libdir} -lz\nLibs.private: -lm\nCflags: -I${includedir} -DZLIB_CONST\n"
                .to_vec(),
        );
        sys.files.insert(
            b"/pc/libpng.pc".to_vec(),
            b"prefix=/opt/png\nlibdir=${prefix}/lib\nincludedir=${prefix}/include\n\
Name: libpng\nDescription: PNG\nVersion: 1.6.43\nRequires.private: zlib >= 1.2.11\n\
Libs: -L${libdir} -lpng16\nCflags: -I${includedir}/libpng16\n"
                .to_vec(),
        );

        // Shared --libs excludes Requires.private and system -L/usr/lib
        assert_eq!(
            run_pkgconf(b"pkgconf", &[b"--with-path=/pc", b"--libs", b"libpng >= 1.6"], &mut sys),
            0
        );
        assert_eq!(String::from_utf8_lossy(&sys.stdout), "-L/opt/png/lib -lpng16\n");

        // Static --libs --static includes Requires.private and Libs.private in topological link order
        sys.stdout.clear();
        assert_eq!(
            run_pkgconf(b"pkgconf", &[b"--with-path=/pc", b"--static", b"--libs", b"libpng"], &mut sys),
            0
        );
        assert_eq!(String::from_utf8_lossy(&sys.stdout), "-L/opt/png/lib -lpng16 -lz -lm\n");

        // --cflags strips system -I/usr/include unless --keep-system-cflags
        sys.stdout.clear();
        assert_eq!(
            run_pkgconf(b"pkgconf", &[b"--with-path=/pc", b"--cflags", b"libpng"], &mut sys),
            0
        );
        assert_eq!(String::from_utf8_lossy(&sys.stdout), "-I/opt/png/include/libpng16 -DZLIB_CONST\n");

        // Inline version overrides --atleast-version and fails when unsatisfied
        assert_eq!(
            run_pkgconf(b"pkgconf", &[b"--with-path=/pc", b"--atleast-version=99", b"zlib > 1.3"], &mut sys),
            0
        );
        assert_eq!(
            run_pkgconf(b"pkgconf", &[b"--with-path=/pc", b"--atleast-version=1.0", b"zlib >= 2.0"], &mut sys),
            1
        );

        // --define-prefix boundary relocation
        sys.files.insert(
            b"/rel/sdk/lib/pkgconfig/b.pc".to_vec(),
            b"prefix=/old/pfx\nincludedir=/old/pfx/include\nsibling=/old/pfx_extra\n\
Name: b\nDescription: b\nVersion: 1.0\n"
                .to_vec(),
        );
        sys.stdout.clear();
        assert_eq!(
            run_pkgconf(
                b"pkgconf",
                &[b"--define-prefix", b"--variable=includedir", b"/rel/sdk/lib/pkgconfig/b.pc"],
                &mut sys
            ),
            0
        );
        assert_eq!(String::from_utf8_lossy(&sys.stdout), "/rel/sdk/include\n");
        sys.stdout.clear();
        assert_eq!(
            run_pkgconf(
                b"pkgconf",
                &[b"--define-prefix", b"--variable=sibling", b"/rel/sdk/lib/pkgconfig/b.pc"],
                &mut sys
            ),
            0
        );
        assert_eq!(String::from_utf8_lossy(&sys.stdout), "/old/pfx_extra\n");
    }

    #[test]
    fn pkgconf_diamond_static_link_order_and_billion_laughs_defense() {
        let mut sys = MockSys::default();
        // Diamond DAG: A -> C, B; C -> D; B -> C.
        // Reverse-postorder topological sort must emit A, B, C, D so every static library precedes its deps!
        sys.files.insert(
            b"/pc/a.pc".to_vec(),
            b"Name: a\nDescription: a\nVersion: 1\nRequires: c b\nLibs: -la\n".to_vec(),
        );
        sys.files.insert(
            b"/pc/b.pc".to_vec(),
            b"Name: b\nDescription: b\nVersion: 1\nRequires: c\nLibs: -lb\n".to_vec(),
        );
        sys.files.insert(
            b"/pc/c.pc".to_vec(),
            b"Name: c\nDescription: c\nVersion: 1\nRequires: d\nLibs: -lc\n".to_vec(),
        );
        sys.files.insert(
            b"/pc/d.pc".to_vec(),
            b"Name: d\nDescription: d\nVersion: 1\nLibs: -ld\n".to_vec(),
        );
        assert_eq!(
            run_pkgconf(b"pkgconf", &[b"--with-path=/pc", b"--libs", b"--static", b"a"], &mut sys),
            0
        );
        assert_eq!(String::from_utf8_lossy(&sys.stdout), "-la -lb -lc -ld\n");

        // Billion-laughs .pc variable expansion must fail closed without exponential CPU/OOM
        let mut bomb = String::from("v0=XXXXXXXXXXXXXXXX\n");
        for i in 1..=16 {
            bomb.push_str(&format!("v{i}=${{v{p}}}${{v{p}}}${{v{p}}}${{v{p}}}\n", p = i - 1));
        }
        bomb.push_str("Name: bomb\nDescription: ${v16}\nVersion: 1.0\nCflags: -I/opt/${v16}\n");
        sys.files.insert(b"/pc/bomb.pc".to_vec(), bomb.into_bytes());
        sys.stdout.clear();
        sys.stderr.clear();
        assert_eq!(
            run_pkgconf(b"pkgconf", &[b"--with-path=/pc", b"--cflags", b"bomb"], &mut sys),
            1
        );
    }
}
