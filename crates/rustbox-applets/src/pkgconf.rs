// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec, parse_getopt_long};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct};

const PKGCONF_VERSION: &str = "3.0.11";

const PKGCONF_HELP: &[u8] = b"\
usage: pkgconf [OPTIONS] [LIBRARIES]

basic options:

  --help                            this message
  --about                           print pkgconf version and license to stdout
  --version                         print supported pkg-config version to stdout
  --verbose                         print additional information
  --atleast-pkgconfig-version       check whether or not pkgconf is compatible
                                    with a specified pkg-config version
  --errors-to-stdout                print all errors on stdout instead of stderr
  --print-errors                    ensure all errors are printed
  --short-errors                    be less verbose about some errors
  --silence-errors                  explicitly be silent about errors
  --debug                           print non-fatal warnings and debugging messages
  --list-all                        list all known packages
  --list-package-names              list all known package names
  --simulate                        simulate walking the calculated dependency graph
  --no-cache                        do not cache already seen packages when
                                    walking the dependency graph
  --log-file=filename               write an audit log to a specified file
  --with-path=path                  adds a directory to the search path
  --define-prefix                   override the prefix variable with one that is guessed based on
                                    the location of the .pc file
  --dont-define-prefix              do not override the prefix variable under any circumstances
  --prefix-variable=varname         sets the name of the variable that pkgconf considers
                                    to be the package prefix
  --dont-relocate-paths             disables path relocation support

cross-compilation personality support:

  --personality=triplet|filename    sets the personality to 'triplet' or a file named 'filename'
  --dump-personality                dumps details concerning selected personality

checking specific pkg-config database entries:

  --atleast-version                 require a specific version of a module
  --exact-version                   require an exact version of a module
  --max-version                     require a maximum version of a module
  --exists                          check whether or not a module exists
  --uninstalled                     check whether or not an uninstalled module will be used
  --no-uninstalled                  never use uninstalled modules when satisfying dependencies
  --no-provides                     do not use 'provides' rules to resolve dependencies
  --maximum-traverse-depth          maximum allowed depth for dependency graph (-1 for unlimited)
  --static                          be more aggressive when computing dependency graph
                                    (for static linking)
  --shared                          use a simplified dependency graph (usually default)
  --pure                            optimize a static dependency graph as if it were a normal
                                    dependency graph
  --env-only                        look only for package entries in PKG_CONFIG_PATH
  --ignore-conflicts                ignore 'conflicts' rules in modules
  --validate                        validate specific .pc files for correctness

querying specific pkg-config database fields:

  --define-variable=varname=value   define variable 'varname' as 'value'
  --variable=varname                print specified variable entry to stdout
  --cflags                          print required CFLAGS to stdout
  --cflags-only-I                   print required include-dir CFLAGS to stdout
  --cflags-only-other               print required non-include-dir CFLAGS to stdout
  --libs                            print required linker flags to stdout
  --libs-only-L                     print required LDPATH linker flags to stdout
  --libs-only-l                     print required LIBNAME linker flags to stdout
  --libs-only-other                 print required other linker flags to stdout
  --print-requires                  print required dependency frameworks to stdout
  --print-requires-private          print required dependency frameworks for static
                                    linking to stdout
  --print-provides                  print provided dependencies to stdout
  --print-variables                 print all known variables in module to stdout
  --digraph                         print entire dependency graph in graphviz 'dot' format
  --print-digraph-query-nodes       also print query nodes in 'dot' format
  --solution                        print dependency graph solution in a simple format
  --keep-system-cflags              keep -I/usr/local/include entries in cflags output
  --keep-system-libs                keep -L/usr/local/lib/x86_64-linux-gnu entries in libs output
  --path                            show the exact filenames for any matching .pc files
  --modversion                      print the specified module's version to stdout
  --internal-cflags                 do not filter 'internal' cflags from output
  --license                         print the specified module's license to stdout if known
  --license-file                    print the specified module's license file location to stdout if known
  --link-abi                        print the link ABIs (e.g. c, c++) the module must be linked against
  --source                          print the specified module's source code location to stdout if known
  --exists-cflags                   add -DHAVE_FOO fragments to cflags for each found module

filtering output:

  --msvc-syntax                     print translatable fragments in MSVC syntax
  --fragment-filter=types           filter output fragments to the specified types
  --env=prefix                      print output as shell-compatible environmental variables
  --fragment-tree                   visualize printed CFLAGS/LIBS fragments as a tree
  --newlines                        use newlines for whitespace between fragments

report bugs to <https://github.com/pkgconf/pkgconf/issues>.\n";

const PKGCONF_ABOUT: &[u8] = b"\
pkgconf 3.0.11
Copyright (c) 2011-2026 pkgconf authors (see AUTHORS in documentation directory)

Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

This software is provided 'as is' and without any warranty, express or
implied.  In no event shall the authors be liable for any damages arising
from the use of this software.

Report bugs at <https://github.com/pkgconf/pkgconf/issues>.\n";

const PKGCONF_SPECS: [OptSpec<'static>; 62] = [
    OptSpec::long_flag("about", 256),
    OptSpec::long_flag("verbose", 257),
    OptSpec::long_req("atleast-pkgconfig-version", 258),
    OptSpec::long_flag("errors-to-stdout", 259),
    OptSpec::long_flag("print-errors", 260),
    OptSpec::long_flag("short-errors", 261),
    OptSpec::long_flag("silence-errors", 262),
    OptSpec::long_flag("debug", 263),
    OptSpec::long_flag("list-all", 264),
    OptSpec::long_flag("list-package-names", 265),
    OptSpec::long_flag("simulate", 266),
    OptSpec::long_flag("no-cache", 267),
    OptSpec::long_req("log-file", 268),
    OptSpec::long_req("with-path", 269),
    OptSpec::long_flag("define-prefix", 270),
    OptSpec::long_flag("dont-define-prefix", 271),
    OptSpec::long_req("prefix-variable", 272),
    OptSpec::long_flag("dont-relocate-paths", 273),
    OptSpec::long_req("personality", 274),
    OptSpec::long_flag("dump-personality", 275),
    OptSpec::long_req("atleast-version", 276),
    OptSpec::long_req("exact-version", 277),
    OptSpec::long_req("max-version", 278),
    OptSpec::long_flag("exists", 279),
    OptSpec::long_flag("uninstalled", 280),
    OptSpec::long_flag("no-uninstalled", 281),
    OptSpec::long_flag("no-provides", 282),
    OptSpec::long_req("maximum-traverse-depth", 283),
    OptSpec::long_flag("static", 284),
    OptSpec::long_flag("shared", 285),
    OptSpec::long_flag("pure", 286),
    OptSpec::long_flag("env-only", 287),
    OptSpec::long_flag("ignore-conflicts", 288),
    OptSpec::long_flag("validate", 289),
    OptSpec::long_req("define-variable", 290),
    OptSpec::long_req("variable", 291),
    OptSpec::long_flag("cflags", 292),
    OptSpec::long_flag("cflags-only-I", 293),
    OptSpec::long_flag("cflags-only-other", 294),
    OptSpec::long_flag("libs", 295),
    OptSpec::long_flag("libs-only-L", 296),
    OptSpec::long_flag("libs-only-l", 297),
    OptSpec::long_flag("libs-only-other", 298),
    OptSpec::long_flag("print-requires", 299),
    OptSpec::long_flag("print-requires-private", 300),
    OptSpec::long_flag("print-provides", 301),
    OptSpec::long_flag("print-variables", 302),
    OptSpec::long_flag("digraph", 303),
    OptSpec::long_flag("print-digraph-query-nodes", 304),
    OptSpec::long_flag("solution", 305),
    OptSpec::long_flag("keep-system-cflags", 306),
    OptSpec::long_flag("keep-system-libs", 307),
    OptSpec::long_flag("path", 308),
    OptSpec::long_flag("modversion", 309),
    OptSpec::long_flag("internal-cflags", 310),
    OptSpec::long_flag("license", 311),
    OptSpec::long_flag("license-file", 312),
    OptSpec::long_flag("link-abi", 313),
    OptSpec::long_flag("source", 314),
    OptSpec::long_flag("exists-cflags", 315),
    OptSpec::long_req("fragment-filter", 316),
    OptSpec::long_flag("fragment-tree", 317),
];

const PKGCONF_EXTRA_SPECS: [OptSpec<'static>; 3] = [
    OptSpec::long_flag("msvc-syntax", 318),
    OptSpec::long_req("env", 319),
    OptSpec::long_flag("newlines", 320),
];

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

use crate::common::emit_out;

#[derive(Clone, Debug, PartialEq, Eq)]
enum LicenseTokenKind {
    Expression,
    And,
    Or,
    With,
    BracketOpen,
    BracketClose,
}

#[derive(Clone, Debug)]
struct PcDep {
    name: String,
    cmp: Option<(String, String)>,
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
struct PcPackage {
    id: String,
    pc_file: Option<String>,
    vars: Vec<(String, String)>,
    raw_vars: Vec<(String, String)>,
    name: String,
    description: String,
    version: String,
    has_name: bool,
    has_version: bool,
    has_description: bool,
    url: Option<String>,
    source: Option<String>,
    maintainer: Option<String>,
    license_file: Option<String>,
    license_tokens: Vec<(LicenseTokenKind, String)>,
    copyright: Vec<String>,
    link_abi: Vec<String>,
    requires: Vec<PcDep>,
    requires_private: Vec<PcDep>,
    requires_internal: Vec<PcDep>,
    libs: Vec<String>,
    libs_private: Vec<String>,
    cflags: Vec<String>,
    cflags_private: Vec<String>,
    provides: Vec<PcDep>,
    uninstalled: bool,
    warnings: Vec<String>,
}

#[derive(Clone, Debug)]
struct ParseOptions<'a> {
    global_vars: &'a BTreeMap<String, String>,
    define_prefix: bool,
    prefix_varname: &'a str,
    top_build_dir: Option<&'a str>,
}

#[derive(Clone, Debug)]
struct Personality {
    name: String,
    sysroot_dir: Option<String>,
    dir_list: Vec<String>,
    filter_includedirs: Vec<String>,
    filter_libdirs: Vec<String>,
    want_default_pure: bool,
    want_default_static: bool,
}

impl Personality {
    fn default_personality(sys: &dyn Sys) -> Self {
        let mut filter_includedirs = Vec::new();
        if let Some(p) = sys.env_var(b"PKG_CONFIG_SYSTEM_INCLUDE_PATH") {
            for part in String::from_utf8_lossy(&p).split(':') {
                if !part.is_empty() {
                    filter_includedirs.push(String::from(part));
                }
            }
        } else {
            for s in DEFAULT_SYSTEM_INCLUDEDIRS {
                filter_includedirs.push(String::from(s));
            }
        }

        let mut filter_libdirs = Vec::new();
        if let Some(p) = sys.env_var(b"PKG_CONFIG_SYSTEM_LIBRARY_PATH") {
            for part in String::from_utf8_lossy(&p).split(':') {
                if !part.is_empty() {
                    filter_libdirs.push(String::from(part));
                }
            }
        } else {
            for s in DEFAULT_SYSTEM_LIBDIRS {
                filter_libdirs.push(String::from(s));
            }
        }

        let mut dir_list = Vec::new();
        if let Some(p) = sys.env_var(b"PKG_CONFIG_LIBDIR") {
            for part in String::from_utf8_lossy(&p).split(':') {
                if !part.is_empty() {
                    dir_list.push(String::from(part));
                }
            }
        } else {
            for s in DEFAULT_SEARCH_PATHS {
                dir_list.push(String::from(s));
            }
        }

        Self {
            name: String::from("default"),
            sysroot_dir: None,
            dir_list,
            filter_includedirs,
            filter_libdirs,
            want_default_pure: false,
            want_default_static: false,
        }
    }

    fn from_file(sys: &dyn Sys, path: &[u8]) -> Option<Self> {
        let raw = sys.read_file(path).ok()?;
        let mut p = Self {
            name: String::from("default"),
            sysroot_dir: None,
            dir_list: Vec::new(),
            filter_includedirs: Vec::new(),
            filter_libdirs: Vec::new(),
            want_default_pure: false,
            want_default_static: false,
        };
        let text = String::from_utf8_lossy(&raw);
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim();
                let v = v.trim();
                match k {
                    "Triplet" => p.name = String::from(v),
                    "SysrootDir" => p.sysroot_dir = Some(String::from(v)),
                    "DefaultSearchPaths" => {
                        p.dir_list = v
                            .split(':')
                            .filter(|s| !s.is_empty())
                            .map(String::from)
                            .collect();
                    }
                    "SystemIncludePaths" => {
                        p.filter_includedirs = v
                            .split(':')
                            .filter(|s| !s.is_empty())
                            .map(String::from)
                            .collect();
                    }
                    "SystemLibraryPaths" => {
                        p.filter_libdirs = v
                            .split(':')
                            .filter(|s| !s.is_empty())
                            .map(String::from)
                            .collect();
                    }
                    "WantDefaultPure" => p.want_default_pure = v == "true" || v == "1",
                    "WantDefaultStatic" => p.want_default_static = v == "true" || v == "1",
                    _ => {}
                }
            }
        }
        Some(p)
    }
}

fn expand_vars(s: &str, vars: &[(String, String)], global_vars: &BTreeMap<String, String>) -> String {
    let mut cur = String::from(s);
    for _ in 0..8 {
        let bytes = cur.as_bytes();
        let mut out = String::new();
        let mut i = 0usize;
        let mut changed = false;
        while i < bytes.len() {
            if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'$' {
                out.push('$');
                i += 2;
            } else if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                if let Some(rel_end) = bytes[i + 2..].iter().position(|&b| b == b'}') {
                    let key = &cur[i + 2..i + 2 + rel_end];
                    if let Some(v) = global_vars.get(key) {
                        out.push_str(v);
                    } else if let Some((_, v)) = vars.iter().rfind(|(k, _)| k == key) {
                        out.push_str(v);
                    }
                    changed = true;
                    i += 3 + rel_end;
                    continue;
                }
                out.push('$');
                i += 1;
            } else {
                let ch = cur[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
        cur = out;
        if !changed {
            break;
        }
    }
    cur
}

fn normalize_path(path: &str) -> String {
    let is_abs = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(&last) = parts.last() {
                    if last != ".." {
                        parts.pop();
                    } else if !is_abs {
                        parts.push("..");
                    }
                } else if !is_abs {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    if is_abs {
        if parts.is_empty() {
            String::from("/")
        } else {
            format!("/{}", parts.join("/"))
        }
    } else if parts.is_empty() {
        String::from(".")
    } else {
        parts.join("/")
    }
}

fn split_shell_words(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut esc = false;
    for ch in s.chars() {
        if esc {
            cur.push(ch);
            esc = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            esc = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch.is_ascii_whitespace() {
            if !cur.is_empty() {
                out.push(core::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn parse_dep_list(s: &str) -> Vec<PcDep> {
    let tokens: Vec<String> = s
        .replace(',', " ")
        .split_whitespace()
        .map(String::from)
        .collect();
    let mut deps = Vec::new();
    let mut i = 0usize;
    while i < tokens.len() {
        let name = tokens[i].clone();
        if i + 2 < tokens.len()
            && matches!(
                tokens[i + 1].as_str(),
                ">=" | "<=" | "=" | "!=" | ">" | "<"
            )
        {
            deps.push(PcDep {
                name,
                cmp: Some((tokens[i + 1].clone(), tokens[i + 2].clone())),
            });
            i += 3;
        } else {
            deps.push(PcDep { name, cmp: None });
            i += 1;
        }
    }
    deps
}

fn rpm_ver_cmp(a: &str, b: &str) -> core::cmp::Ordering {
    use core::cmp::Ordering;
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let mut ia = 0usize;
    let mut ib = 0usize;
    loop {
        while ia < ab.len() && !ab[ia].is_ascii_alphanumeric() && ab[ia] != b'~' {
            ia += 1;
        }
        while ib < bb.len() && !bb[ib].is_ascii_alphanumeric() && bb[ib] != b'~' {
            ib += 1;
        }
        let tilde_a = ia < ab.len() && ab[ia] == b'~';
        let tilde_b = ib < bb.len() && bb[ib] == b'~';
        if tilde_a || tilde_b {
            if !tilde_a {
                return Ordering::Greater;
            }
            if !tilde_b {
                return Ordering::Less;
            }
            ia += 1;
            ib += 1;
            continue;
        }
        if ia >= ab.len() || ib >= bb.len() {
            break;
        }
        let is_num_a = ab[ia].is_ascii_digit();
        let is_num_b = bb[ib].is_ascii_digit();
        let ja = {
            let mut k = ia;
            while k < ab.len()
                && if is_num_a {
                    ab[k].is_ascii_digit()
                } else {
                    ab[k].is_ascii_alphabetic()
                }
            {
                k += 1;
            }
            k
        };
        let jb = {
            let mut k = ib;
            while k < bb.len()
                && if is_num_b {
                    bb[k].is_ascii_digit()
                } else {
                    bb[k].is_ascii_alphabetic()
                }
            {
                k += 1;
            }
            k
        };
        if is_num_a != is_num_b {
            return if is_num_a {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        let mut sa = &ab[ia..ja];
        let mut sb = &bb[ib..jb];
        if is_num_a {
            while let Some(rest) = sa.strip_prefix(b"0") {
                sa = rest;
            }
            while let Some(rest) = sb.strip_prefix(b"0") {
                sb = rest;
            }
            if sa.len() != sb.len() {
                return sa.len().cmp(&sb.len());
            }
        }
        match sa.cmp(sb) {
            Ordering::Equal => {}
            ord => return ord,
        }
        ia = ja;
        ib = jb;
    }
    match (ia >= ab.len(), ib >= bb.len()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        _ => Ordering::Equal,
    }
}

fn version_satisfies(actual: &str, op: &str, target: &str) -> bool {
    use core::cmp::Ordering;
    let c = rpm_ver_cmp(actual, target);
    match op {
        ">=" => c != Ordering::Less,
        "<=" => c != Ordering::Greater,
        "=" => c == Ordering::Equal,
        "!=" => c != Ordering::Equal,
        ">" => c == Ordering::Greater,
        "<" => c == Ordering::Less,
        _ => false,
    }
}

fn join_pc_lines(raw: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(raw);
    let stripped = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let mut lines = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;

    let bytes = stripped.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && !quoted {
            quoted = true;
            i += 1;
            continue;
        }
        if b == b'\n' {
            if quoted {
                quoted = false;
                i += 1;
                continue;
            }
            lines.push(core::mem::take(&mut cur));
            i += 1;
            continue;
        }
        if b == b'\r' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 1;
            }
            if quoted {
                quoted = false;
                i += 1;
                continue;
            }
            lines.push(core::mem::take(&mut cur));
            i += 1;
            continue;
        }
        if quoted {
            cur.push('\\');
            quoted = false;
        }
        let ch = stripped[i..].chars().next().unwrap();
        cur.push(ch);
        i += ch.len_utf8();
    }
    if quoted {
        cur.push('\\');
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    lines
}

fn canonicalize_pc_line(line: &str) -> String {
    let mut out = String::new();
    let mut escaped = false;
    for ch in line.chars() {
        if ch == '\\' && !escaped {
            escaped = true;
            continue;
        }
        if ch == '#' && !escaped {
            break;
        }
        if escaped {
            if ch == '#' {
                out.push('#');
                escaped = false;
                continue;
            }
            out.push('\\');
            escaped = false;
        }
        out.push(ch);
    }
    if escaped {
        out.push('\\');
    }
    out
}

fn parse_license_tokens(expr: &str, out: &mut Vec<(LicenseTokenKind, String)>) {
    let words = split_shell_words(expr);
    if words.is_empty() {
        return;
    }
    if !out.is_empty() {
        out.push((LicenseTokenKind::And, String::from("AND")));
    }
    for word in words {
        let sanitized: String = word
            .chars()
            .filter(|&c| {
                c.is_ascii_alphanumeric()
                    || matches!(c, '-' | '+' | '(' | ')' | '.' | ':')
            })
            .collect();
        if sanitized.is_empty() {
            continue;
        }
        if let Some(rest) = sanitized.strip_prefix('(') {
            out.push((LicenseTokenKind::BracketOpen, String::from("(")));
            if !rest.is_empty() {
                out.push((LicenseTokenKind::Expression, String::from(rest)));
            }
        } else if let Some(rest) = sanitized.strip_suffix(')') {
            if !rest.is_empty() {
                out.push((LicenseTokenKind::Expression, String::from(rest)));
            }
            out.push((LicenseTokenKind::BracketClose, String::from(")")));
        } else if sanitized.eq_ignore_ascii_case("and") {
            out.push((LicenseTokenKind::And, String::from("AND")));
        } else if sanitized.eq_ignore_ascii_case("or") {
            out.push((LicenseTokenKind::Or, String::from("OR")));
        } else if sanitized.eq_ignore_ascii_case("with") {
            out.push((LicenseTokenKind::With, String::from("WITH")));
        } else {
            out.push((LicenseTokenKind::Expression, sanitized));
        }
    }
}

fn render_license_tokens(tokens: &[(LicenseTokenKind, String)]) -> String {
    let mut out = String::new();
    for (idx, (kind, text)) in tokens.iter().enumerate() {
        out.push_str(text);
        let next_is_close = tokens
            .get(idx + 1)
            .is_some_and(|(nk, _)| *nk == LicenseTokenKind::BracketClose);
        if idx + 1 < tokens.len() && *kind != LicenseTokenKind::BracketOpen && !next_is_close {
            out.push(' ');
        }
    }
    out
}

fn determine_prefix(pc_path: &str) -> Option<String> {
    let norm = normalize_path(pc_path);
    let mut parts: Vec<&str> = norm.split('/').collect();
    if parts.is_empty() {
        return None;
    }
    parts.pop(); // trim filename
    if parts.last().copied() != Some("pkgconfig") {
        return None;
    }
    if parts.len() < 2 {
        return None;
    }
    parts.pop(); // trim pkgconfig
    parts.pop(); // trim lib/share
    let joined = parts.join("/");
    if norm.starts_with('/') && joined.is_empty() {
        Some(String::from("/"))
    } else if joined.is_empty() {
        Some(String::from("."))
    } else {
        Some(joined)
    }
}

fn path_starts_with_prefix(path: &str, prefix: &str) -> Option<usize> {
    let p_len = prefix.trim_end_matches('/').len().max(if prefix == "/" { 1 } else { 0 });
    if p_len == 0 || path.len() < p_len {
        return None;
    }
    let p_slice = &prefix[..p_len];
    if !path.starts_with(p_slice) {
        return None;
    }
    let rest = &path.as_bytes()[p_len..];
    if rest.is_empty() || rest[0] == b'/' || p_slice == "/" {
        Some(p_len)
    } else {
        None
    }
}

fn parse_pc_content(
    id: &str,
    pc_path: Option<&str>,
    raw: &[u8],
    opts: &ParseOptions<'_>,
) -> PcPackage {
    let dir = pc_path
        .and_then(|p| p.rfind('/').map(|idx| &p[..idx]))
        .unwrap_or(".");
    let mut vars: Vec<(String, String)> = vec![(String::from("pcfiledir"), String::from(dir))];
    if let Some(tbd) = opts.top_build_dir {
        vars.push((String::from("pc_top_builddir"), String::from(tbd)));
    }
    let mut raw_vars: Vec<(String, String)> = Vec::new();
    let mut name = String::from(id);
    let mut description = String::new();
    let mut version = String::new();
    let mut has_name = false;
    let mut has_version = false;
    let mut has_description = false;
    let mut url: Option<String> = None;
    let mut source: Option<String> = None;
    let mut maintainer: Option<String> = None;
    let mut license_file: Option<String> = None;
    let mut license_tokens: Vec<(LicenseTokenKind, String)> = Vec::new();
    let mut copyright: Vec<String> = Vec::new();
    let mut link_abi: Vec<String> = Vec::new();
    let mut requires = Vec::new();
    let mut requires_private = Vec::new();
    let mut requires_internal = Vec::new();
    let mut libs = Vec::new();
    let mut libs_private = Vec::new();
    let mut cflags = Vec::new();
    let mut cflags_private = Vec::new();
    let mut provides = Vec::new();
    let mut warnings = Vec::new();

    let mut orig_prefix: Option<String> = None;
    let mut calculated_prefix: Option<String> = None;

    for raw_line in join_pc_lines(raw) {
        let canon = canonicalize_pc_line(&raw_line);
        let line = canon.trim();
        if line.is_empty() {
            continue;
        }
        let eq_pos = line.find('=');
        let col_pos = line.find(':');
        let is_var = match (eq_pos, col_pos) {
            (Some(e), Some(c)) => e < c,
            (Some(_), None) => true,
            _ => false,
        };
        if is_var {
            let e = eq_pos.unwrap();
            let k = line[..e].trim();
            let v_raw = line[e + 1..].trim();
            if let Some((_, slot)) = raw_vars.iter_mut().find(|(ek, _)| ek == k) {
                *slot = String::from(v_raw);
            } else {
                raw_vars.push((String::from(k), String::from(v_raw)));
            }
            let mut val = expand_vars(v_raw, &vars, opts.global_vars);
            if opts.define_prefix {
                if k == opts.prefix_varname {
                    if let Some(p) = pc_path.and_then(determine_prefix) {
                        orig_prefix = Some(normalize_path(&val));
                        calculated_prefix = Some(p.clone());
                        val = p;
                    }
                } else if let (Some(op), Some(cp)) = (&orig_prefix, &calculated_prefix) {
                    let norm_val = normalize_path(&val);
                    if let Some(prefix_len) = path_starts_with_prefix(&norm_val, op) {
                        val = format!("{}{}", cp, &norm_val[prefix_len..]);
                    }
                }
            }
            if let Some((_, slot)) = vars.iter_mut().find(|(ek, _)| ek == k) {
                *slot = val;
            } else {
                vars.push((String::from(k), val));
            }
        } else if let Some(c) = col_pos {
            let k = line[..c].trim();
            let v_raw = line[c + 1..].trim();
            let val = expand_vars(v_raw, &vars, opts.global_vars);
            match k {
                "Name" => {
                    has_name = true;
                    name = val;
                }
                "Description" => {
                    has_description = true;
                    description = val;
                }
                "Version" => {
                    has_version = true;
                    if let Some(ws_idx) = val.find([' ', '\t']) {
                        let trimmed = &val[..ws_idx];
                        warnings.push(format!(
                            "warning: malformed version field with whitespace, trimming to [{trimmed}]"
                        ));
                        version = String::from(trimmed);
                    } else {
                        version = val;
                    }
                }
                "URL" => url = Some(val),
                "Source" => source = Some(val),
                "Maintainer" => maintainer = Some(val),
                "License" => parse_license_tokens(&val, &mut license_tokens),
                "License.file" => license_file = Some(val),
                "Copyright" => copyright.push(String::from(v_raw)),
                "Link.ABI" => {
                    for part in val.split([',', ' ', '\t']) {
                        if !part.is_empty() {
                            link_abi.push(part.to_ascii_lowercase());
                        }
                    }
                }
                "Requires" => requires.extend(parse_dep_list(&val)),
                "Requires.private" => requires_private.extend(parse_dep_list(&val)),
                "Requires.internal" => requires_internal.extend(parse_dep_list(&val)),
                "Requires.shared" => {}
                "Libs" => libs.extend(split_shell_words(&val)),
                "Libs.private" => libs_private.extend(split_shell_words(&val)),
                "Cflags" => cflags.extend(split_shell_words(&val)),
                "Cflags.private" => cflags_private.extend(split_shell_words(&val)),
                "Provides" => provides.extend(parse_dep_list(&val)),
                "Conflicts" => {}
                _ => {}
            }
        }
    }

    if link_abi.is_empty() {
        link_abi.push(String::from("c"));
    }

    PcPackage {
        id: String::from(id),
        pc_file: pc_path.map(String::from),
        vars,
        raw_vars,
        name,
        description,
        version,
        has_name,
        has_version,
        has_description,
        url,
        source,
        maintainer,
        license_file,
        license_tokens,
        copyright,
        link_abi,
        requires,
        requires_private,
        requires_internal,
        libs,
        libs_private,
        cflags,
        cflags_private,
        provides,
        uninstalled: pc_path.is_some_and(|p| p.ends_with("-uninstalled.pc")),
        warnings,
    }
}

fn search_dirs(
    sys: &dyn Sys,
    with_paths: &[String],
    env_only: bool,
    personality: &Personality,
) -> Vec<String> {
    let mut dirs: Vec<String> = with_paths.to_vec();
    if let Some(p) = sys.env_var(b"PKG_CONFIG_PATH") {
        for part in String::from_utf8_lossy(&p).split(':') {
            if !part.is_empty() {
                dirs.push(String::from(part));
            }
        }
    }
    if !env_only {
        dirs.extend(personality.dir_list.iter().cloned());
    }
    dirs
}

fn virtual_pkg(id: &str, personality: &Personality) -> PcPackage {
    let pc_path = personality.dir_list.join(":");
    let pc_libdirs = personality.filter_libdirs.join(":");
    let pc_incdirs = personality.filter_includedirs.join(":");
    PcPackage {
        id: String::from(id),
        pc_file: None,
        vars: vec![
            (String::from("pc_system_libdirs"), pc_libdirs),
            (String::from("pc_system_includedirs"), pc_incdirs),
            (String::from("pc_path"), pc_path),
        ],
        raw_vars: Vec::new(),
        name: String::from(id),
        description: String::from("virtual package defining pkgconf API version supported"),
        version: String::from(PKGCONF_VERSION),
        has_name: true,
        has_version: true,
        has_description: true,
        url: None,
        source: None,
        maintainer: None,
        license_file: None,
        license_tokens: Vec::new(),
        copyright: Vec::new(),
        link_abi: vec![String::from("c")],
        requires: Vec::new(),
        requires_private: Vec::new(),
        requires_internal: Vec::new(),
        libs: Vec::new(),
        libs_private: Vec::new(),
        cflags: Vec::new(),
        cflags_private: Vec::new(),
        provides: Vec::new(),
        uninstalled: false,
        warnings: Vec::new(),
    }
}

fn pkg_is_valid(pkg: &PcPackage) -> bool {
    pkg.has_name && pkg.has_version && pkg.has_description
}

#[derive(Clone, Debug)]
struct LoadOptions<'a> {
    parse: ParseOptions<'a>,
    personality: &'a Personality,
    no_uninstalled: bool,
    no_provides: bool,
    require_valid: bool,
}

fn load_pkg(
    sys: &dyn Sys,
    spec: &str,
    dirs: &[String],
    lopts: &LoadOptions<'_>,
) -> Option<PcPackage> {
    if spec == "pkg-config" || spec == "pkgconf" {
        return Some(virtual_pkg(spec, lopts.personality));
    }
    if spec.ends_with(".pc") {
        if let Ok(raw) = sys.read_file(spec.as_bytes()) {
            let stem = spec
                .rsplit('/')
                .next()
                .unwrap_or(spec)
                .strip_suffix(".pc")
                .unwrap_or(spec);
            let pkg = parse_pc_content(stem, Some(spec), &raw, &lopts.parse);
            if !lopts.require_valid || pkg_is_valid(&pkg) {
                return Some(pkg);
            }
            return None;
        }
    }
    for d in dirs {
        if !lopts.no_uninstalled {
            let u = format!("{d}/{spec}-uninstalled.pc");
            if let Ok(raw) = sys.read_file(u.as_bytes()) {
                let pkg = parse_pc_content(spec, Some(&u), &raw, &lopts.parse);
                if !lopts.require_valid || pkg_is_valid(&pkg) {
                    return Some(pkg);
                }
            }
        }
        let p = format!("{d}/{spec}.pc");
        if let Ok(raw) = sys.read_file(p.as_bytes()) {
            let pkg = parse_pc_content(spec, Some(&p), &raw, &lopts.parse);
            if !lopts.require_valid || pkg_is_valid(&pkg) {
                return Some(pkg);
            }
        }
    }
    if !lopts.no_provides {
        for d in dirs {
            if let Ok(entries) = sys.read_dir(d.as_bytes()) {
                for (fname, _) in entries {
                    let s = String::from_utf8_lossy(&fname);
                    let Some(id) = s.strip_suffix(".pc") else {
                        continue;
                    };
                    let full = format!("{d}/{s}");
                    if let Ok(raw) = sys.read_file(full.as_bytes()) {
                        let pkg = parse_pc_content(id, Some(&full), &raw, &lopts.parse);
                        if (!lopts.require_valid || pkg_is_valid(&pkg))
                            && pkg.provides.iter().any(|p| p.name == spec)
                        {
                            return Some(pkg);
                        }
                    }
                }
            }
        }
    }
    None
}

#[derive(Clone, Copy)]
struct GraphOptions {
    include_private: bool,
    include_internal: bool,
    max_depth: i32,
}

fn resolve_graph(
    sys: &dyn Sys,
    roots: &[PcDep],
    dirs: &[String],
    lopts: &LoadOptions<'_>,
    gopts: GraphOptions,
    cache: &mut BTreeMap<String, PcPackage>,
) -> Result<(Vec<String>, Vec<String>), String> {
    fn check_provides_match(pkg: &PcPackage, dep: &PcDep) -> bool {
        if pkg.id == dep.name || pkg.pc_file.as_deref() == Some(&dep.name) {
            return match &dep.cmp {
                Some((op, ver)) => version_satisfies(&pkg.version, op, ver),
                None => true,
            };
        }
        for p in &pkg.provides {
            if p.name == dep.name {
                let pver = p.cmp.as_ref().map(|(_, v)| v.as_str()).unwrap_or(&pkg.version);
                return match &dep.cmp {
                    Some((op, ver)) => version_satisfies(pver, op, ver),
                    None => true,
                };
            }
        }
        false
    }

    fn visit(
        sys: &dyn Sys,
        dep: &PcDep,
        dirs: &[String],
        lopts: &LoadOptions<'_>,
        gopts: GraphOptions,
        depth: i32,
        cache: &mut BTreeMap<String, PcPackage>,
        ancestors: &mut Vec<String>,
        seen: &mut BTreeSet<String>,
        order: &mut Vec<String>,
    ) -> Result<String, String> {
        let resolved_id = if cache.contains_key(&dep.name) {
            dep.name.clone()
        } else if let Some(p) = cache.values().find(|p| p.pc_file.as_deref() == Some(&dep.name)) {
            p.id.clone()
        } else if let Some(p) = cache.values().find(|p| p.provides.iter().any(|pr| pr.name == dep.name)) {
            p.id.clone()
        } else {
            let pkg = load_pkg(sys, &dep.name, dirs, lopts)
                .ok_or_else(|| dep.name.clone())?;
            let id = pkg.id.clone();
            cache.entry(id.clone()).or_insert(pkg);
            id
        };
        let pkg = cache.get(&resolved_id).unwrap().clone();
        if !check_provides_match(&pkg, dep) {
            return Err(dep.name.clone());
        }
        if !seen.insert(pkg.id.clone()) {
            return Ok(pkg.id);
        }
        order.push(pkg.id.clone());
        if gopts.max_depth >= 0 && depth >= gopts.max_depth {
            return Ok(pkg.id);
        }
        ancestors.push(pkg.id.clone());

        let mut kept_requires = Vec::new();
        for sub in &pkg.requires {
            if ancestors.contains(&sub.name) {
                // Break circular Requires references per libpkgconf/pkg.c
                continue;
            }
            visit(
                sys,
                sub,
                dirs,
                lopts,
                gopts,
                depth + 1,
                cache,
                ancestors,
                seen,
                order,
            )?;
            kept_requires.push(sub.clone());
        }
        if kept_requires.len() != pkg.requires.len() {
            if let Some(slot) = cache.get_mut(&pkg.id) {
                slot.requires = kept_requires;
            }
        }

        if gopts.include_private {
            for sub in &pkg.requires_private {
                if ancestors.contains(&sub.name) {
                    continue;
                }
                visit(
                    sys,
                    sub,
                    dirs,
                    lopts,
                    gopts,
                    depth + 1,
                    cache,
                    ancestors,
                    seen,
                    order,
                )?;
            }
        }
        if gopts.include_internal {
            for sub in &pkg.requires_internal {
                if ancestors.contains(&sub.name) {
                    continue;
                }
                visit(
                    sys,
                    sub,
                    dirs,
                    lopts,
                    gopts,
                    depth + 1,
                    cache,
                    ancestors,
                    seen,
                    order,
                )?;
            }
        }
        ancestors.pop();
        Ok(pkg.id)
    }

    let mut seen = BTreeSet::new();
    let mut ancestors = Vec::new();
    let mut order = Vec::new();
    let mut query_ids = Vec::new();
    for r in roots {
        let id = visit(
            sys,
            r,
            dirs,
            lopts,
            gopts,
            1,
            cache,
            &mut ancestors,
            &mut seen,
            &mut order,
        )?;
        query_ids.push(id);
    }
    Ok((order, query_ids))
}

fn fragment_type(f: &str) -> char {
    if f.starts_with("-I") || f.starts_with("-isystem") {
        'I'
    } else if f.starts_with("-D") {
        'D'
    } else if f.starts_with("-L") {
        'L'
    } else if f.starts_with("-l") {
        'l'
    } else {
        ' '
    }
}

fn fragment_is_system_dir(frag: &str, personality: &Personality) -> bool {
    if let Some(path) = frag.strip_prefix("-I") {
        return personality.filter_includedirs.iter().any(|d| d == path);
    }
    if let Some(path) = frag.strip_prefix("-L") {
        return personality.filter_libdirs.iter().any(|d| d == path);
    }
    false
}

fn msvc_render_fragment(frag: &str) -> Option<String> {
    let (prefix, body) = if let Some(rest) = frag.strip_prefix("-D") {
        ("/D", String::from(rest))
    } else if let Some(rest) = frag.strip_prefix("-I") {
        ("/I", String::from(rest))
    } else if let Some(rest) = frag.strip_prefix("-L") {
        ("/libpath:", String::from(rest))
    } else if let Some(rest) = frag.strip_prefix("-l") {
        ("", format!("{rest}.lib"))
    } else {
        return None;
    };
    let needs_quote = body.bytes().any(|b| {
        b < b' '
            || (b >= b' ' && b < b'$')
            || (b > b'$' && b < b'(')
            || (b > b')' && b < b'+')
            || (b > b':' && b < b'=')
            || (b > b'=' && b < b'@')
            || (b > b'Z' && b < b'^')
            || b == b'`'
            || (b > b'z' && b < b'~')
            || b > b'~'
    });
    if needs_quote {
        Some(format!("{prefix}\"{body}\""))
    } else {
        Some(format!("{prefix}{body}"))
    }
}

fn parse_maximum_traverse_depth(val: &str) -> Option<i32> {
    let parsed = val.parse::<i64>().ok()?;
    if parsed < -1 || parsed > i32::MAX as i64 {
        return None;
    }
    Some(parsed as i32)
}

pub fn run_pkgconf(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let mut specs = Vec::with_capacity(PKGCONF_SPECS.len() + PKGCONF_EXTRA_SPECS.len());
    specs.extend_from_slice(&PKGCONF_SPECS);
    specs.extend_from_slice(&PKGCONF_EXTRA_SPECS);

    let parsed = match parse_getopt_long(
        prog,
        args,
        &specs,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut with_paths: Vec<String> = Vec::new();
    let mut global_vars: BTreeMap<String, String> = BTreeMap::new();
    let mut list_all = false;
    let mut list_names = false;
    let mut env_only = false;
    let mut want_static = false;
    let mut want_shared = false;
    let mut want_pure = false;
    let mut want_exists = false;
    let mut want_uninstalled = false;
    let mut no_uninstalled = false;
    let mut no_provides = false;
    let mut want_validate = false;
    let mut want_dump_personality = false;
    let mut personality_arg: Option<Vec<u8>> = None;
    let mut define_prefix = false;
    let mut dont_define_prefix = false;
    let mut prefix_varname = String::from("prefix");
    let mut errors_to_stdout = false;
    let mut print_errors = false;
    let mut short_errors = false;
    let mut silence_errors = false;
    let mut debug = false;
    let mut verbosity = 0usize;
    let mut max_depth: Option<i32> = None;
    let mut logfile_arg: Option<Vec<u8>> = None;
    let mut keep_system_cflags = false;
    let mut keep_system_libs = false;
    let mut internal_cflags = false;
    let mut msvc_syntax = false;
    let mut fragment_filter: Option<String> = None;
    let mut atleast_ver: Option<String> = None;
    let mut exact_ver: Option<String> = None;
    let mut max_ver: Option<String> = None;
    let mut atleast_pc_ver: Option<String> = None;
    let mut want_var: Option<String> = None;
    let mut want_modversion = false;
    let mut want_cflags = false;
    let mut want_cflags_i = false;
    let mut want_cflags_other = false;
    let mut want_libs = false;
    let mut want_libs_l_upper = false;
    let mut want_libs_l_lower = false;
    let mut want_libs_other = false;
    let mut want_requires = false;
    let mut want_requires_private = false;
    let mut want_provides = false;
    let mut want_variables = false;
    let mut want_path = false;
    let mut want_fragment_tree = false;
    let mut want_simulate = false;
    let mut want_solution = false;
    let mut want_license = false;
    let mut want_license_file = false;
    let mut want_link_abi = false;
    let mut want_source = false;
    let mut exists_cflags = false;
    let mut env_prefix: Option<String> = None;
    let mut newlines = false;

    if sys.env_var(b"PKG_CONFIG_EARLY_TRACE").is_some() {
        emit_stderr(sys, b"installing custom unveil handler\n");
    }

    for ev in parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, prog, PKGCONF_HELP),
            OptEvent::Version => {
                return emit_out(sys, prog, b"3.0.11\n");
            }
            OptEvent::Option { val, arg } => match val {
                256 => return emit_out(sys, prog, PKGCONF_ABOUT),
                257 => verbosity += 1,
                258 => atleast_pc_ver = Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                259 => errors_to_stdout = true,
                260 => print_errors = true,
                261 => short_errors = true,
                262 => silence_errors = true,
                263 => {
                    debug = true;
                    print_errors = true;
                }
                264 => {
                    list_all = true;
                    print_errors = true;
                }
                265 => {
                    list_names = true;
                    print_errors = true;
                }
                266 => want_simulate = true,
                267 => {} // --no-cache
                268 => logfile_arg = arg.map(|a| a.to_vec()),
                269 => with_paths.push(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                270 => define_prefix = true,
                271 => dont_define_prefix = true,
                272 => prefix_varname = String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned(),
                273 => {} // --dont-relocate-paths
                274 => personality_arg = arg.map(|a| a.to_vec()),
                275 => want_dump_personality = true,
                276 => atleast_ver = Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                277 => exact_ver = Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                278 => max_ver = Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                279 => want_exists = true,
                280 => want_uninstalled = true,
                281 => no_uninstalled = true,
                282 => no_provides = true,
                283 => {
                    let s = String::from_utf8_lossy(arg.unwrap_or(b""));
                    match parse_maximum_traverse_depth(&s) {
                        Some(d) => max_depth = Some(d),
                        None => {
                            emit_stderr(sys, format!("pkgconf: invalid maximum traverse depth: {s}\n").as_bytes());
                            return 1;
                        }
                    }
                }
                284 => {
                    want_static = true;
                    want_shared = false;
                }
                285 => {
                    want_shared = true;
                    want_static = false;
                }
                286 => want_pure = true,
                287 => env_only = true,
                288 => {} // --ignore-conflicts
                289 => {
                    want_validate = true;
                    print_errors = true;
                    errors_to_stdout = true;
                }
                290 => {
                    let kv = String::from_utf8_lossy(arg.unwrap_or(b""));
                    if let Some((k, v)) = kv.split_once('=') {
                        global_vars.insert(String::from(k), String::from(v));
                    }
                }
                291 => want_var = Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                292 => {
                    want_cflags = true;
                    print_errors = true;
                }
                293 => {
                    want_cflags_i = true;
                    print_errors = true;
                }
                294 => {
                    want_cflags_other = true;
                    print_errors = true;
                }
                295 => {
                    want_libs = true;
                    print_errors = true;
                }
                296 => {
                    want_libs_l_upper = true;
                    print_errors = true;
                }
                297 => {
                    want_libs_l_lower = true;
                    print_errors = true;
                }
                298 => {
                    want_libs_other = true;
                    print_errors = true;
                }
                299 => want_requires = true,
                300 => want_requires_private = true,
                301 => want_provides = true,
                302 => {
                    want_variables = true;
                    print_errors = true;
                }
                305 => want_solution = true,
                306 => keep_system_cflags = true,
                307 => keep_system_libs = true,
                308 => want_path = true,
                309 => {
                    want_modversion = true;
                    print_errors = true;
                }
                310 => internal_cflags = true,
                311 => want_license = true,
                312 => want_license_file = true,
                313 => want_link_abi = true,
                314 => want_source = true,
                315 => exists_cflags = true,
                316 => fragment_filter = Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                317 => want_fragment_tree = true,
                318 => msvc_syntax = true,
                319 => env_prefix = Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                320 => newlines = true,
                _ => {}
            },
        }
    }

    let personality = match personality_arg {
        Some(ref p) => Personality::from_file(sys, p)
            .unwrap_or_else(|| Personality::default_personality(sys)),
        None => Personality::default_personality(sys),
    };

    if want_dump_personality {
        let mut out = String::new();
        out.push_str(&format!("Triplet: {}\n", personality.name));
        if let Some(ref sr) = personality.sysroot_dir {
            out.push_str(&format!("SysrootDir: {sr}\n"));
        }
        out.push_str(&format!("DefaultSearchPaths: {}\n", personality.dir_list.join(":")));
        out.push_str(&format!(
            "SystemIncludePaths: {}\n",
            personality.filter_includedirs.join(":")
        ));
        out.push_str(&format!(
            "SystemLibraryPaths: {}\n",
            personality.filter_libdirs.join(":")
        ));
        if personality.want_default_pure {
            out.push_str("WantDefaultPure: true\n");
        }
        if personality.want_default_static {
            out.push_str("WantDefaultStatic: true\n");
        }
        return emit_out(sys, prog, out.as_bytes());
    }

    if max_depth.is_none() {
        if let Some(ev) = sys.env_var(b"PKG_CONFIG_MAXIMUM_TRAVERSE_DEPTH") {
            let s = String::from_utf8_lossy(&ev);
            match parse_maximum_traverse_depth(s.trim()) {
                Some(d) => max_depth = Some(d),
                None => {
                    emit_stderr(sys, format!("pkgconf: invalid maximum traverse depth: {}\n", s.trim()).as_bytes());
                    return 1;
                }
            }
        }
    }
    let traverse_depth = max_depth.unwrap_or(256);

    if sys.env_var(b"PKG_CONFIG_ALLOW_SYSTEM_CFLAGS").is_some() {
        keep_system_cflags = true;
    }
    if sys.env_var(b"PKG_CONFIG_ALLOW_SYSTEM_LIBS").is_some() {
        keep_system_libs = true;
    }
    if sys.env_var(b"PKG_CONFIG_MSVC_SYNTAX").is_some() {
        msvc_syntax = true;
    }
    if sys.env_var(b"PKG_CONFIG_DISABLE_UNINSTALLED").is_some() {
        no_uninstalled = true;
    }
    if sys.env_var(b"PKG_CONFIG_RELOCATE_PATHS").is_some() {
        define_prefix = true;
    }
    if sys.env_var(b"PKG_CONFIG_DONT_DEFINE_PREFIX").is_some() {
        dont_define_prefix = true;
    }
    if dont_define_prefix {
        define_prefix = false;
    }
    let top_build_dir = sys
        .env_var(b"PKG_CONFIG_TOP_BUILD_DIR")
        .map(|v| String::from_utf8_lossy(&v).into_owned());

    if debug {
        emit_stderr(sys, b"preloading pkg pkg-config\n");
        emit_stderr(sys, b"preloading pkg pkgconf\n");
    }

    let emit_err = |sys: &mut dyn Sys, msg: &[u8]| {
        let debug_spew = sys.env_var(b"PKG_CONFIG_DEBUG_SPEW").is_some();
        let active = (print_errors && !silence_errors) || debug_spew;
        if !active {
            return;
        }
        if errors_to_stdout {
            let _ = sys.write_stdout(msg);
            let _ = sys.flush_stdout();
        } else {
            emit_stderr(sys, msg);
        }
    };

    if let Some(req) = atleast_pc_ver {
        return if version_satisfies(PKGCONF_VERSION, ">=", &req) {
            0
        } else {
            1
        };
    }

    let dirs = search_dirs(sys, &with_paths, env_only, &personality);
    let parse_opts = ParseOptions {
        global_vars: &global_vars,
        define_prefix,
        prefix_varname: &prefix_varname,
        top_build_dir: top_build_dir.as_deref(),
    };

    if list_all || list_names {
        let mut out = String::new();
        for vp in [
            virtual_pkg("pkg-config", &personality),
            virtual_pkg("pkgconf", &personality),
        ] {
            if list_names {
                out.push_str(&format!("{}\n", vp.id));
            } else {
                out.push_str(&format!("{:<30} {} - {}\n", vp.id, vp.name, vp.description));
            }
        }
        for d in &dirs {
            if let Ok(entries) = sys.read_dir(d.as_bytes()) {
                for (fname, _) in entries {
                    let s = String::from_utf8_lossy(&fname);
                    let Some(id) = s.strip_suffix(".pc") else {
                        continue;
                    };
                    let full = format!("{d}/{s}");
                    if let Ok(raw) = sys.read_file(full.as_bytes()) {
                        let pkg = parse_pc_content(id, Some(&full), &raw, &parse_opts);
                        if pkg.uninstalled {
                            continue;
                        }
                        if list_names {
                            out.push_str(&format!("{}\n", pkg.id));
                            for p in &pkg.provides {
                                if p.name != pkg.id {
                                    out.push_str(&format!("{}\n", p.name));
                                }
                            }
                        } else {
                            out.push_str(&format!(
                                "{:<30} {} - {}\n",
                                pkg.id, pkg.name, pkg.description
                            ));
                        }
                    }
                }
            }
        }
        return emit_out(sys, prog, out.as_bytes());
    }

    let query_str: Vec<String> = parsed
        .operands
        .iter()
        .map(|o| String::from_utf8_lossy(o).into_owned())
        .collect();
    let mut root_deps = parse_dep_list(&query_str.join(" "));

    if want_variables || want_path {
        root_deps.truncate(1);
    }

    if root_deps.is_empty() {
        emit_stderr(
            sys,
            b"Please specify at least one package name on the command line.\n",
        );
        return 1;
    }

    // Apply global --atleast-version / --exact-version / --max-version only to
    // dependencies without an explicit inline version constraint (matching cli/core.c).
    if atleast_ver.is_some() || exact_ver.is_some() || max_ver.is_some() {
        let global_cmp = if let Some(ref req) = atleast_ver {
            Some((String::from(">="), req.clone()))
        } else if let Some(ref req) = exact_ver {
            Some((String::from("="), req.clone()))
        } else {
            max_ver.as_ref().map(|req| (String::from("<="), req.clone()))
        };
        if let Some(cmp) = global_cmp {
            for r in &mut root_deps {
                if r.cmp.is_none() {
                    r.cmp = Some(cmp.clone());
                }
            }
        }
    }

    let eff_static = (want_static || personality.want_default_static) && !want_shared;
    let eff_pure = want_pure || personality.want_default_pure;
    let include_private_libs = eff_static && !eff_pure;

    let lopts = LoadOptions {
        parse: parse_opts,
        personality: &personality,
        no_uninstalled,
        no_provides,
        require_valid: false,
    };

    let mut cache: BTreeMap<String, PcPackage> = BTreeMap::new();
    let (cflag_order, query_ids) = match resolve_graph(
        sys,
        &root_deps,
        &dirs,
        &lopts,
        GraphOptions {
            include_private: true,
            include_internal: internal_cflags,
            max_depth: traverse_depth,
        },
        &mut cache,
    ) {
        Ok(res) => res,
        Err(missing) => {
            let msg = if short_errors {
                format!("Package '{missing}' not found\n")
            } else {
                format!(
                    "Package {missing} was not found in the pkg-config search path.\n\
                     Perhaps you should add the directory containing `{missing}.pc'\n\
                     to the PKG_CONFIG_PATH environment variable\n\
                     Package '{missing}' not found\n"
                )
            };
            emit_err(sys, msg.as_bytes());
            return 1;
        }
    };

    let (lib_order, _) = match resolve_graph(
        sys,
        &root_deps,
        &dirs,
        &lopts,
        GraphOptions {
            include_private: eff_static,
            include_internal: false,
            max_depth: traverse_depth,
        },
        &mut cache,
    ) {
        Ok(res) => res,
        Err(missing) => {
            let msg = format!("Package '{missing}' not found\n");
            emit_err(sys, msg.as_bytes());
            return 1;
        }
    };

    if logfile_arg.is_none() {
        logfile_arg = sys.env_var(b"PKG_CONFIG_LOG");
    }
    if let Some(ref lp) = logfile_arg {
        if let Ok(fd) = sys.open_write_target(lp, true) {
            let mut log_buf = String::new();
            for id in &cflag_order {
                let pkg = &cache[id];
                log_buf.push_str(&format!("{} [{}]\n", pkg.id, pkg.version));
            }
            let _ = sys.write_fd(fd, log_buf.as_bytes());
            let _ = sys.close_fd(fd);
        }
    }

    if want_validate {
        for id in &cflag_order {
            for w in &cache[id].warnings {
                let line = format!("{w}\n");
                emit_err(sys, line.as_bytes());
            }
        }
        return 0;
    }

    if want_simulate {
        let mut out = String::new();
        out.push_str("node 'virtual:world' {\n");
        for qid in &query_ids {
            out.push_str(&format!("    dependency '{qid}';\n"));
        }
        out.push_str("};\n");
        for id in &cflag_order {
            let pkg = &cache[id];
            out.push_str(&format!("node '{}' {{\n", pkg.id));
            if !pkg.version.is_empty() {
                out.push_str(&format!("    version = '{}';\n", pkg.version));
            }
            for dep in &pkg.requires {
                if let Some((ref op, ref ver)) = dep.cmp {
                    out.push_str(&format!(
                        "    dependency '{}' {{\n        comparator = '{}';\n        version = '{}';\n    }};\n",
                        dep.name, op, ver
                    ));
                } else {
                    out.push_str(&format!("    dependency '{}';\n", dep.name));
                }
            }
            out.push_str("};\n");
        }
        return emit_out(sys, prog, out.as_bytes());
    }

    if want_solution {
        let mut out = String::from("virtual:world (1)\n");
        for (idx, id) in cflag_order.iter().enumerate() {
            out.push_str(&format!("{id} ({})\n", idx + 2));
        }
        return emit_out(sys, prog, out.as_bytes());
    }

    if want_license {
        let mut out = String::new();
        for id in &cflag_order {
            let pkg = &cache[id];
            if pkg.license_tokens.is_empty() {
                out.push_str(&format!("{}: NOASSERTION\n", pkg.id));
            } else {
                out.push_str(&format!("{}: {}\n", pkg.id, render_license_tokens(&pkg.license_tokens)));
            }
        }
        return emit_out(sys, prog, out.as_bytes());
    }

    if want_license_file {
        let mut out = String::new();
        for id in &cflag_order {
            let pkg = &cache[id];
            out.push_str(&format!(
                "{}: {}\n",
                pkg.id,
                pkg.license_file.as_deref().unwrap_or("")
            ));
        }
        return emit_out(sys, prog, out.as_bytes());
    }

    if want_source {
        let mut out = String::new();
        for id in &cflag_order {
            let pkg = &cache[id];
            out.push_str(&format!(
                "{}: {}\n",
                pkg.id,
                pkg.source.as_deref().unwrap_or("")
            ));
        }
        return emit_out(sys, prog, out.as_bytes());
    }

    if want_link_abi {
        let mut seen = BTreeSet::new();
        let mut abis = Vec::new();
        for id in &lib_order {
            for tag in &cache[id].link_abi {
                if seen.insert(tag.clone()) {
                    abis.push(tag.clone());
                }
            }
        }
        let mut out = abis.join(" ");
        out.push('\n');
        return emit_out(sys, prog, out.as_bytes());
    }

    if want_uninstalled {
        return if cflag_order.iter().any(|id| cache[id].uninstalled) {
            0
        } else {
            1
        };
    }

    if want_exists
        && !want_modversion
        && !want_cflags
        && !want_cflags_i
        && !want_cflags_other
        && !want_libs
        && !want_libs_l_upper
        && !want_libs_l_lower
        && !want_libs_other
        && want_var.is_none()
        && !want_variables
        && !want_requires
        && !want_requires_private
        && !want_provides
        && !want_path
        && !want_fragment_tree
        && env_prefix.is_none()
    {
        return 0;
    }

    let mut out = String::new();
    if want_modversion {
        for qid in &query_ids {
            if verbosity > 0 {
                out.push_str(&format!("{}: {}\n", cache[qid].id, cache[qid].version));
            } else {
                out.push_str(&format!("{}\n", cache[qid].version));
            }
        }
    }
    if want_path {
        for qid in &query_ids {
            if let Some(ref pf) = cache[qid].pc_file {
                out.push_str(&format!("{pf}\n"));
            }
        }
    }
    if let Some(ref vname) = want_var {
        let mut vals = Vec::new();
        for qid in &query_ids {
            if let Some(gv) = global_vars.get(vname) {
                vals.push(gv.clone());
            } else if let Some((_, v)) = cache[qid].vars.iter().rfind(|(k, _)| k == vname) {
                vals.push(v.clone());
            }
        }
        out.push_str(&vals.join(" "));
        out.push('\n');
    }
    if want_variables {
        for qid in &query_ids {
            for (k, _) in &cache[qid].vars {
                out.push_str(&format!("{k}\n"));
            }
        }
    }
    if want_requires {
        for qid in &query_ids {
            for dep in &cache[qid].requires {
                if let Some((ref op, ref ver)) = dep.cmp {
                    out.push_str(&format!("{} {} {}\n", dep.name, op, ver));
                } else {
                    out.push_str(&format!("{}\n", dep.name));
                }
            }
        }
    }
    if want_requires_private {
        for qid in &query_ids {
            for dep in &cache[qid].requires_private {
                if let Some((ref op, ref ver)) = dep.cmp {
                    out.push_str(&format!("{} {} {}\n", dep.name, op, ver));
                } else {
                    out.push_str(&format!("{}\n", dep.name));
                }
            }
        }
    }
    if want_provides {
        for qid in &query_ids {
            for dep in &cache[qid].provides {
                if let Some((ref op, ref ver)) = dep.cmp {
                    out.push_str(&format!("{} {} {}\n", dep.name, op, ver));
                } else {
                    out.push_str(&format!("{}\n", dep.name));
                }
            }
        }
    }

    let collect_cflags = |filter_i: Option<bool>| -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut frags = Vec::new();
        for id in &cflag_order {
            let pkg = &cache[id];
            let mut combined = pkg.cflags.clone();
            if eff_static {
                combined.extend(pkg.cflags_private.clone());
            }
            for f in combined {
                if !keep_system_cflags && fragment_is_system_dir(&f, &personality) {
                    continue;
                }
                let t = fragment_type(&f);
                if let Some(ref ff) = fragment_filter {
                    if !ff.contains(t) || t == ' ' {
                        continue;
                    }
                }
                let is_i = t == 'I';
                if let Some(want_i) = filter_i {
                    if want_i != is_i {
                        continue;
                    }
                }
                if seen.insert(f.clone()) {
                    frags.push(f);
                }
            }
        }
        if exists_cflags {
            for qid in &query_ids {
                let sym: String = cache[qid]
                    .id
                    .chars()
                    .map(|c| {
                        if c == ' ' || c == '-' {
                            '_'
                        } else {
                            c.to_ascii_uppercase()
                        }
                    })
                    .collect();
                let frag = format!("-DHAVE_{sym}");
                if seen.insert(frag.clone()) {
                    frags.push(frag);
                }
            }
        }
        if msvc_syntax {
            frags
                .into_iter()
                .filter_map(|f| msvc_render_fragment(&f))
                .collect()
        } else {
            frags
        }
    };

    let collect_libs = |mode: u8| -> Vec<String> {
        // mode: 0 = all, 1 = -L only, 2 = -l only, 3 = other only
        let mut seen = BTreeSet::new();
        let mut frags = Vec::new();
        for id in &lib_order {
            let pkg = &cache[id];
            let mut combined = pkg.libs.clone();
            if include_private_libs {
                combined.extend(pkg.libs_private.clone());
            }
            for f in combined {
                if !keep_system_libs && fragment_is_system_dir(&f, &personality) {
                    continue;
                }
                let t = fragment_type(&f);
                if let Some(ref ff) = fragment_filter {
                    if !ff.contains(t) || t == ' ' {
                        continue;
                    }
                }
                let keep = match mode {
                    1 => t == 'L',
                    2 => t == 'l',
                    3 => t != 'L' && t != 'l',
                    _ => true,
                };
                if keep && seen.insert(f.clone()) {
                    frags.push(f);
                }
            }
        }
        if msvc_syntax {
            frags
                .into_iter()
                .filter_map(|f| msvc_render_fragment(&f))
                .collect()
        } else {
            frags
        }
    };

    if want_fragment_tree {
        let mut frags = collect_cflags(None);
        frags.extend(collect_libs(0));
        if !frags.is_empty() {
            for f in frags {
                let t = fragment_type(&f);
                out.push_str(&format!("'{f}' [type {t}, 0 children]\n"));
            }
            out.push('\n');
        }
        return emit_out(sys, prog, out.as_bytes());
    }

    let any_cflags = want_cflags || want_cflags_i || want_cflags_other;
    let any_libs = want_libs || want_libs_l_upper || want_libs_l_lower || want_libs_other;

    let mut flag_parts: Vec<String> = Vec::new();
    if want_cflags {
        flag_parts.extend(collect_cflags(None));
    } else {
        if want_cflags_i {
            flag_parts.extend(collect_cflags(Some(true)));
        }
        if want_cflags_other {
            flag_parts.extend(collect_cflags(Some(false)));
        }
    }
    if want_libs {
        flag_parts.extend(collect_libs(0));
    } else {
        if want_libs_l_upper {
            flag_parts.extend(collect_libs(1));
        }
        if want_libs_l_lower {
            flag_parts.extend(collect_libs(2));
        }
        if want_libs_other {
            flag_parts.extend(collect_libs(3));
        }
    }

    if let Some(ref prefix) = env_prefix {
        if any_cflags {
            let cf_vec = collect_cflags(None);
            if !cf_vec.is_empty() {
                let cf = cf_vec.join(if newlines { "\n" } else { " " });
                out.push_str(&format!("{prefix}_CFLAGS='{cf}'\n"));
            }
        }
        if any_libs {
            let lf_vec = collect_libs(0);
            if !lf_vec.is_empty() {
                let lf = lf_vec.join(if newlines { "\n" } else { " " });
                out.push_str(&format!("{prefix}_LIBS='{lf}'\n"));
            }
        }
        return emit_out(sys, prog, out.as_bytes());
    }

    if any_cflags || any_libs {
        let sep = if newlines { "\n" } else { " " };
        if !flag_parts.is_empty() {
            out.push_str(&flag_parts.join(sep));
            out.push('\n');
        } else {
            out.push('\n');
        }
    }

    emit_out(sys, prog, out.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    #[derive(Default)]
    struct FailDirSys {
        inner: MockSys,
    }

    impl rustbox_sys::SysOverride for FailDirSys {
        fn inner_sys(&self) -> &dyn Sys { &self.inner }
        fn inner_sys_mut(&mut self) -> &mut dyn Sys { &mut self.inner }
        fn open_write_target(&mut self, path: &[u8], append: bool) -> Result<i32, i32> {
            if path.starts_with(b"/nonexistent-dir/") {
                return Err(2);
            }
            self.inner.open_write_target(path, append)
        }
    }

    #[test]
    fn pkgconf_cli_inline_version_overrides_and_edge_cases() {
        let mut sys = FailDirSys::default();
        sys.inner.files.insert(
            b"/lib1/foo.pc".to_vec(),
            b"prefix=/test\nlibdir=${prefix}/lib\nincludedir=${prefix}/include\n\
Name: foo\nDescription: Test\nVersion: 1.2.3\nLibs: -L${libdir} -lfoo\nCflags: -fPIC -I${includedir}/foo\n"
                .to_vec(),
        );
        sys.inner.files.insert(
            b"/lib1/maxpkg-first.pc".to_vec(),
            b"qux=first-value\nName: maxpkg-first\nDescription: test\nVersion: 1.0.0\n".to_vec(),
        );
        sys.inner.files.insert(
            b"/lib1/maxpkg-second.pc".to_vec(),
            b"qux=second-value\nName: maxpkg-second\nDescription: test\nVersion: 1.0.0\n".to_vec(),
        );
        sys.inner.files.insert(
            b"/rel/abs-boundary/lib/pkgconfig/boundary.pc".to_vec(),
            b"prefix=/nonexistent/hardcoded/\nincludedir=/nonexistent/hardcoded/include\nsiblingdir=/nonexistent/hardcodedX\n\
Name: boundary\nDescription: boundary\nVersion: 1\n"
                .to_vec(),
        );
        sys.inner.files.insert(
            b"/lib1/malformed-version.pc".to_vec(),
            b"Name: malformed-version\nVersion: 3.922 2018-03-17\nDescription: None.\n".to_vec(),
        );

        // Inline constraint overrides --atleast-version
        assert_eq!(
            run_pkgconf(
                b"pkgconf",
                &[b"--with-path=/lib1", b"--atleast-version=3", b"foo > 1"],
                &mut sys
            ),
            0
        );
        // Inline constraint fails when not satisfied even if --atleast-version passes
        assert_eq!(
            run_pkgconf(
                b"pkgconf",
                &[b"--with-path=/lib1", b"--atleast-version=1", b"foo > 2"],
                &mut sys
            ),
            1
        );
        // Inline constraint overrides --exact-version and --max-version
        assert_eq!(
            run_pkgconf(
                b"pkgconf",
                &[b"--with-path=/lib1", b"--exact-version=9", b"foo > 1"],
                &mut sys
            ),
            0
        );
        assert_eq!(
            run_pkgconf(
                b"pkgconf",
                &[b"--with-path=/lib1", b"--max-version=0", b"foo > 1"],
                &mut sys
            ),
            0
        );

        // No arguments returns 1
        assert_eq!(run_pkgconf(b"pkgconf", &[], &mut sys), 1);

        // --variable with multiple packages emits space-separated values on one line
        sys.inner.stdout.clear();
        assert_eq!(
            run_pkgconf(
                b"pkgconf",
                &[b"--with-path=/lib1", b"--variable=qux", b"maxpkg-first", b"maxpkg-second"],
                &mut sys
            ),
            0
        );
        assert_eq!(String::from_utf8_lossy(&sys.inner.stdout), "first-value second-value\n");

        // --verbose --modversion
        sys.inner.stdout.clear();
        assert_eq!(
            run_pkgconf(
                b"pkgconf",
                &[b"--with-path=/lib1", b"--verbose", b"--modversion", b"foo"],
                &mut sys
            ),
            0
        );
        assert_eq!(String::from_utf8_lossy(&sys.inner.stdout), "foo: 1.2.3\n");

        // --define-prefix boundary check
        sys.inner.stdout.clear();
        assert_eq!(
            run_pkgconf(
                b"pkgconf",
                &[b"--define-prefix", b"--variable=includedir", b"/rel/abs-boundary/lib/pkgconfig/boundary.pc"],
                &mut sys
            ),
            0
        );
        assert_eq!(String::from_utf8_lossy(&sys.inner.stdout), "/rel/abs-boundary/include\n");

        sys.inner.stdout.clear();
        assert_eq!(
            run_pkgconf(
                b"pkgconf",
                &[b"--define-prefix", b"--variable=siblingdir", b"/rel/abs-boundary/lib/pkgconfig/boundary.pc"],
                &mut sys
            ),
            0
        );
        assert_eq!(String::from_utf8_lossy(&sys.inner.stdout), "/nonexistent/hardcodedX\n");

        // --validate warning
        sys.inner.stdout.clear();
        assert_eq!(
            run_pkgconf(
                b"pkgconf",
                &[b"--with-path=/lib1", b"--validate", b"malformed-version"],
                &mut sys
            ),
            0
        );
        assert!(String::from_utf8_lossy(&sys.inner.stdout).contains("warning: malformed version field with whitespace"));

        // --fragment-filter=L
        sys.inner.stdout.clear();
        assert_eq!(
            run_pkgconf(
                b"pkgconf",
                &[b"--with-path=/lib1", b"--fragment-filter=L", b"--libs", b"foo"],
                &mut sys
            ),
            0
        );
        assert_eq!(String::from_utf8_lossy(&sys.inner.stdout), "-L/test/lib\n");

        // --dump-personality
        sys.inner.stdout.clear();
        assert_eq!(run_pkgconf(b"pkgconf", &[b"--dump-personality"], &mut sys), 0);
        assert!(String::from_utf8_lossy(&sys.inner.stdout).contains("Triplet: default"));

        // --maximum-traverse-depth=invalid
        assert_eq!(
            run_pkgconf(b"pkgconf", &[b"--maximum-traverse-depth=invalid", b"foo"], &mut sys),
            1
        );

        // --simulate and --solution
        sys.inner.stdout.clear();
        assert_eq!(
            run_pkgconf(b"pkgconf", &[b"--with-path=/lib1", b"--simulate", b"foo"], &mut sys),
            0
        );
        assert!(String::from_utf8_lossy(&sys.inner.stdout).contains("node 'virtual:world' {"));

        sys.inner.stdout.clear();
        assert_eq!(
            run_pkgconf(b"pkgconf", &[b"--with-path=/lib1", b"--solution", b"foo"], &mut sys),
            0
        );
        assert!(String::from_utf8_lossy(&sys.inner.stdout).contains("virtual:world (1)"));

        // PKG_CONFIG_MSVC_SYNTAX=1
        let mut msvc_sys = FailDirSys::default();
        msvc_sys.inner.env.push((b"PKG_CONFIG_MSVC_SYNTAX".to_vec(), b"1".to_vec()));
        msvc_sys.inner.files.insert(
            b"/lib1/foo.pc".to_vec(),
            b"prefix=/test\nlibdir=${prefix}/lib\nName: foo\nDescription: Test\nVersion: 1.2.3\nLibs: -L${libdir} -lfoo\n".to_vec(),
        );
        assert_eq!(
            run_pkgconf(b"pkgconf", &[b"--with-path=/lib1", b"--libs", b"foo"], &mut msvc_sys),
            0
        );
        assert_eq!(String::from_utf8_lossy(&msvc_sys.inner.stdout), "/libpath:/test/lib foo.lib\n");
    }
}
