// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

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

const BOMTOOL_HELP: &[u8] = b"\
usage: bomtool [--flags] [modules]

basic options:

  --help                            this message
  --about                           print bomtool version and license to stdout
  --version                         print bomtool version to stdout
  --output FILE                     output SBOM text to FILE
  --define-variable=varname=value   define variable 'varname' as 'value'
  --creation-time                   Use string as creation time (Should be in ISO8601 format) [default: current time]\n";

const BOMTOOL_ABOUT: &[u8] = b"\
bomtool (pkgconf 3.0.11)
Copyright (c) 2011-2026 pkgconf authors (see AUTHORS in documentation directory)

Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

This software is provided 'as is' and without any warranty, express or
implied.  In no event shall the authors be liable for any damages arising
from the use of this software.

Report bugs at <https://github.com/pkgconf/pkgconf/issues>.\n";

const PCCRITIC_HELP: &[u8] = b"\
usage: pccritic [--flags] [module-or-file ...]

pccritic scores the quality of pkg-config (pc(5)) files.  Each argument
is either a module name resolved from the search path, or a path to a
.pc file.  Findings are reported and the file is graded from A to F.

basic options:

  --help                            this message
  --about                           print pccritic version and license to stdout
  --version                         print pccritic version to stdout
  --quiet                           print only the score and grade per target
  --min-score N                     exit non-zero if any target scores below N
  --color[=WHEN]                    colorize output; WHEN is 'auto', 'always' or 'never'
  --define-variable=varname=value   define variable 'varname' as 'value'\n";

const PCCRITIC_ABOUT: &[u8] = b"\
pccritic (pkgconf 3.0.11)
Copyright (c) 2011-2026 pkgconf authors (see AUTHORS in documentation directory)

Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

This software is provided 'as is' and without any warranty, express or
implied.  In no event shall the authors be liable for any damages arising
from the use of this software.

Report bugs at <https://github.com/pkgconf/pkgconf/issues>.\n";

const SPDXTOOL_HELP: &[u8] = b"\
usage: spdxtool [modules]

Options:
  --agent-name                      Set agent name [default: 'Default']
  --creation-time                   Use string as creation time (Should be in ISO8601 format) [default: current time]
  --creation-id                     Use string as creation id [default: '_:creationinfo_1']
  --help                            this message
  --about                           print spdxtool version and license to stdout
  --version                         print spdxtool version to stdout
  --output FILE                     output SBOM data to file
  --spdx-base-id URL                Uset string as base of SPDX ids [default: github.com:pkgconf:pkgconf]
  --use-uri                         Use URIs not URLs as SPDX id  --define-variable=varname=value   define variable global 'varname' as 'value'\n";

const SPDXTOOL_ABOUT: &[u8] = b"\
spdxtool (pkgconf 3.0.11)

SPDX-License-Identifier: BSD-2-Clause

Copyright (c) 2025 The FreeBSD Foundation

Portions of this software were developed by
Tuukka Pasanen <tuukka.pasanen@ilmi.fi> under sponsorship from
the FreeBSD Foundation

Report bugs at <https://github.com/pkgconf/pkgconf/issues>.\n";

const PKGCONF_SPECS: [OptSpec<'static>; 62] = [
    OptSpec { long: "about", short: None, arg_kind: OptArgKind::None, val: 256 },
    OptSpec { long: "verbose", short: None, arg_kind: OptArgKind::None, val: 257 },
    OptSpec { long: "atleast-pkgconfig-version", short: None, arg_kind: OptArgKind::Required, val: 258 },
    OptSpec { long: "errors-to-stdout", short: None, arg_kind: OptArgKind::None, val: 259 },
    OptSpec { long: "print-errors", short: None, arg_kind: OptArgKind::None, val: 260 },
    OptSpec { long: "short-errors", short: None, arg_kind: OptArgKind::None, val: 261 },
    OptSpec { long: "silence-errors", short: None, arg_kind: OptArgKind::None, val: 262 },
    OptSpec { long: "debug", short: None, arg_kind: OptArgKind::None, val: 263 },
    OptSpec { long: "list-all", short: None, arg_kind: OptArgKind::None, val: 264 },
    OptSpec { long: "list-package-names", short: None, arg_kind: OptArgKind::None, val: 265 },
    OptSpec { long: "simulate", short: None, arg_kind: OptArgKind::None, val: 266 },
    OptSpec { long: "no-cache", short: None, arg_kind: OptArgKind::None, val: 267 },
    OptSpec { long: "log-file", short: None, arg_kind: OptArgKind::Required, val: 268 },
    OptSpec { long: "with-path", short: None, arg_kind: OptArgKind::Required, val: 269 },
    OptSpec { long: "define-prefix", short: None, arg_kind: OptArgKind::None, val: 270 },
    OptSpec { long: "dont-define-prefix", short: None, arg_kind: OptArgKind::None, val: 271 },
    OptSpec { long: "prefix-variable", short: None, arg_kind: OptArgKind::Required, val: 272 },
    OptSpec { long: "dont-relocate-paths", short: None, arg_kind: OptArgKind::None, val: 273 },
    OptSpec { long: "personality", short: None, arg_kind: OptArgKind::Required, val: 274 },
    OptSpec { long: "dump-personality", short: None, arg_kind: OptArgKind::None, val: 275 },
    OptSpec { long: "atleast-version", short: None, arg_kind: OptArgKind::Required, val: 276 },
    OptSpec { long: "exact-version", short: None, arg_kind: OptArgKind::Required, val: 277 },
    OptSpec { long: "max-version", short: None, arg_kind: OptArgKind::Required, val: 278 },
    OptSpec { long: "exists", short: None, arg_kind: OptArgKind::None, val: 279 },
    OptSpec { long: "uninstalled", short: None, arg_kind: OptArgKind::None, val: 280 },
    OptSpec { long: "no-uninstalled", short: None, arg_kind: OptArgKind::None, val: 281 },
    OptSpec { long: "no-provides", short: None, arg_kind: OptArgKind::None, val: 282 },
    OptSpec { long: "maximum-traverse-depth", short: None, arg_kind: OptArgKind::Required, val: 283 },
    OptSpec { long: "static", short: None, arg_kind: OptArgKind::None, val: 284 },
    OptSpec { long: "shared", short: None, arg_kind: OptArgKind::None, val: 285 },
    OptSpec { long: "pure", short: None, arg_kind: OptArgKind::None, val: 286 },
    OptSpec { long: "env-only", short: None, arg_kind: OptArgKind::None, val: 287 },
    OptSpec { long: "ignore-conflicts", short: None, arg_kind: OptArgKind::None, val: 288 },
    OptSpec { long: "validate", short: None, arg_kind: OptArgKind::None, val: 289 },
    OptSpec { long: "define-variable", short: None, arg_kind: OptArgKind::Required, val: 290 },
    OptSpec { long: "variable", short: None, arg_kind: OptArgKind::Required, val: 291 },
    OptSpec { long: "cflags", short: None, arg_kind: OptArgKind::None, val: 292 },
    OptSpec { long: "cflags-only-I", short: None, arg_kind: OptArgKind::None, val: 293 },
    OptSpec { long: "cflags-only-other", short: None, arg_kind: OptArgKind::None, val: 294 },
    OptSpec { long: "libs", short: None, arg_kind: OptArgKind::None, val: 295 },
    OptSpec { long: "libs-only-L", short: None, arg_kind: OptArgKind::None, val: 296 },
    OptSpec { long: "libs-only-l", short: None, arg_kind: OptArgKind::None, val: 297 },
    OptSpec { long: "libs-only-other", short: None, arg_kind: OptArgKind::None, val: 298 },
    OptSpec { long: "print-requires", short: None, arg_kind: OptArgKind::None, val: 299 },
    OptSpec { long: "print-requires-private", short: None, arg_kind: OptArgKind::None, val: 300 },
    OptSpec { long: "print-provides", short: None, arg_kind: OptArgKind::None, val: 301 },
    OptSpec { long: "print-variables", short: None, arg_kind: OptArgKind::None, val: 302 },
    OptSpec { long: "digraph", short: None, arg_kind: OptArgKind::None, val: 303 },
    OptSpec { long: "print-digraph-query-nodes", short: None, arg_kind: OptArgKind::None, val: 304 },
    OptSpec { long: "solution", short: None, arg_kind: OptArgKind::None, val: 305 },
    OptSpec { long: "keep-system-cflags", short: None, arg_kind: OptArgKind::None, val: 306 },
    OptSpec { long: "keep-system-libs", short: None, arg_kind: OptArgKind::None, val: 307 },
    OptSpec { long: "path", short: None, arg_kind: OptArgKind::None, val: 308 },
    OptSpec { long: "modversion", short: None, arg_kind: OptArgKind::None, val: 309 },
    OptSpec { long: "internal-cflags", short: None, arg_kind: OptArgKind::None, val: 310 },
    OptSpec { long: "license", short: None, arg_kind: OptArgKind::None, val: 311 },
    OptSpec { long: "license-file", short: None, arg_kind: OptArgKind::None, val: 312 },
    OptSpec { long: "link-abi", short: None, arg_kind: OptArgKind::None, val: 313 },
    OptSpec { long: "source", short: None, arg_kind: OptArgKind::None, val: 314 },
    OptSpec { long: "exists-cflags", short: None, arg_kind: OptArgKind::None, val: 315 },
    OptSpec { long: "fragment-filter", short: None, arg_kind: OptArgKind::Required, val: 316 },
    OptSpec { long: "fragment-tree", short: None, arg_kind: OptArgKind::None, val: 317 },
];

const PKGCONF_EXTRA_SPECS: [OptSpec<'static>; 3] = [
    OptSpec { long: "msvc-syntax", short: None, arg_kind: OptArgKind::None, val: 318 },
    OptSpec { long: "env", short: None, arg_kind: OptArgKind::Required, val: 319 },
    OptSpec { long: "newlines", short: None, arg_kind: OptArgKind::None, val: 320 },
];

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(c) => c,
    }
}

#[derive(Clone, Debug)]
struct PcDep {
    name: String,
    cmp: Option<(String, String)>,
}

#[derive(Clone, Debug)]
struct PcPackage {
    id: String,
    pc_file: Option<String>,
    vars: Vec<(String, String)>,
    name: String,
    description: String,
    version: String,
    requires: Vec<PcDep>,
    requires_private: Vec<PcDep>,
    libs: Vec<String>,
    libs_private: Vec<String>,
    cflags: Vec<String>,
    provides: Vec<PcDep>,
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

fn parse_pc_content(
    id: &str,
    pc_path: Option<&str>,
    raw: &[u8],
    global_vars: &BTreeMap<String, String>,
) -> PcPackage {
    let dir = pc_path
        .and_then(|p| p.rfind('/').map(|idx| &p[..idx]))
        .unwrap_or(".");
    let mut vars: Vec<(String, String)> = alloc::vec![(String::from("pcfiledir"), String::from(dir))];
    let mut name = String::from(id);
    let mut description = String::new();
    let mut version = String::new();
    let mut requires = Vec::new();
    let mut requires_private = Vec::new();
    let mut libs = Vec::new();
    let mut libs_private = Vec::new();
    let mut cflags = Vec::new();
    let mut provides = Vec::new();

    let text = String::from_utf8_lossy(raw);
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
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
            let val = expand_vars(v_raw, &vars, global_vars);
            if let Some((_, slot)) = vars.iter_mut().find(|(ek, _)| ek == k) {
                *slot = val;
            } else {
                vars.push((String::from(k), val));
            }
        } else if let Some(c) = col_pos {
            let k = line[..c].trim();
            let v_raw = line[c + 1..].trim();
            let val = expand_vars(v_raw, &vars, global_vars);
            match k {
                "Name" => name = val,
                "Description" => description = val,
                "Version" => version = val,
                "Requires" => requires.extend(parse_dep_list(&val)),
                "Requires.private" => requires_private.extend(parse_dep_list(&val)),
                "Libs" => libs.extend(split_shell_words(&val)),
                "Libs.private" => libs_private.extend(split_shell_words(&val)),
                "Cflags" | "Cflags.private" => cflags.extend(split_shell_words(&val)),
                "Provides" => provides.extend(parse_dep_list(&val)),
                _ => {}
            }
        }
    }

    PcPackage {
        id: String::from(id),
        pc_file: pc_path.map(String::from),
        vars,
        name,
        description,
        version,
        requires,
        requires_private,
        libs,
        libs_private,
        cflags,
        provides,
    }
}

fn search_dirs(sys: &dyn Sys, with_paths: &[String], env_only: bool) -> Vec<String> {
    let mut dirs: Vec<String> = with_paths.to_vec();
    if let Some(p) = sys.env_var(b"PKG_CONFIG_PATH") {
        for part in String::from_utf8_lossy(&p).split(':') {
            if !part.is_empty() {
                dirs.push(String::from(part));
            }
        }
    }
    if !env_only {
        if let Some(p) = sys.env_var(b"PKG_CONFIG_LIBDIR") {
            for part in String::from_utf8_lossy(&p).split(':') {
                if !part.is_empty() {
                    dirs.push(String::from(part));
                }
            }
        } else {
            dirs.push(String::from("/usr/local/lib/pkgconfig"));
            dirs.push(String::from("/usr/lib/pkgconfig"));
            dirs.push(String::from("/usr/lib/x86_64-linux-gnu/pkgconfig"));
            dirs.push(String::from("/usr/share/pkgconfig"));
        }
    }
    dirs
}

fn virtual_pkg(id: &str) -> PcPackage {
    PcPackage {
        id: String::from(id),
        pc_file: None,
        vars: Vec::new(),
        name: String::from(id),
        description: String::from("virtual package defining pkgconf API version supported"),
        version: String::from(PKGCONF_VERSION),
        requires: Vec::new(),
        requires_private: Vec::new(),
        libs: Vec::new(),
        libs_private: Vec::new(),
        cflags: Vec::new(),
        provides: Vec::new(),
    }
}

fn load_pkg(
    sys: &dyn Sys,
    spec: &str,
    dirs: &[String],
    global_vars: &BTreeMap<String, String>,
) -> Option<PcPackage> {
    if spec == "pkg-config" || spec == "pkgconf" {
        return Some(virtual_pkg(spec));
    }
    if spec.ends_with(".pc") {
        if let Ok(raw) = sys.read_file(spec.as_bytes()) {
            let stem = spec
                .rsplit('/')
                .next()
                .unwrap_or(spec)
                .strip_suffix(".pc")
                .unwrap_or(spec);
            return Some(parse_pc_content(stem, Some(spec), &raw, global_vars));
        }
    }
    for d in dirs {
        let p = format!("{d}/{spec}.pc");
        if let Ok(raw) = sys.read_file(p.as_bytes()) {
            return Some(parse_pc_content(spec, Some(&p), &raw, global_vars));
        }
    }
    None
}

fn resolve_graph(
    sys: &dyn Sys,
    roots: &[PcDep],
    dirs: &[String],
    global_vars: &BTreeMap<String, String>,
    include_private: bool,
    cache: &mut BTreeMap<String, PcPackage>,
) -> Result<Vec<String>, ()> {
    fn visit(
        sys: &dyn Sys,
        dep: &PcDep,
        dirs: &[String],
        global_vars: &BTreeMap<String, String>,
        include_private: bool,
        cache: &mut BTreeMap<String, PcPackage>,
        seen: &mut BTreeSet<String>,
        order: &mut Vec<String>,
    ) -> Result<(), ()> {
        if !cache.contains_key(&dep.name) {
            let pkg = load_pkg(sys, &dep.name, dirs, global_vars).ok_or(())?;
            cache.insert(pkg.id.clone(), pkg);
        }
        let pkg = cache.get(&dep.name).unwrap().clone();
        if let Some((ref op, ref ver)) = dep.cmp {
            if !version_satisfies(&pkg.version, op, ver) {
                return Err(());
            }
        }
        if !seen.insert(pkg.id.clone()) {
            return Ok(());
        }
        order.push(pkg.id.clone());
        for sub in &pkg.requires {
            visit(sys, sub, dirs, global_vars, include_private, cache, seen, order)?;
        }
        if include_private {
            for sub in &pkg.requires_private {
                visit(sys, sub, dirs, global_vars, include_private, cache, seen, order)?;
            }
        }
        let _ = &pkg.provides;
        Ok(())
    }

    let mut seen = BTreeSet::new();
    let mut order = Vec::new();
    for r in roots {
        visit(
            sys,
            r,
            dirs,
            global_vars,
            include_private,
            cache,
            &mut seen,
            &mut order,
        )?;
    }
    Ok(order)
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
    let mut want_exists = false;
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
    let mut env_prefix: Option<String> = None;
    let mut newlines = false;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, prog, PKGCONF_HELP),
            OptEvent::Version => return emit_out(sys, prog, b"3.0.11\n"),
            OptEvent::Option { val, arg } => match val {
                256 => return emit_out(sys, prog, PKGCONF_ABOUT),
                258 => atleast_pc_ver = Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                264 => list_all = true,
                265 => list_names = true,
                269 => with_paths.push(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                276 => atleast_ver = Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                277 => exact_ver = Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                278 => max_ver = Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                279 => want_exists = true,
                284 => want_static = true,
                285 => want_static = false,
                287 => env_only = true,
                290 => {
                    let kv = String::from_utf8_lossy(arg.unwrap_or(b""));
                    if let Some((k, v)) = kv.split_once('=') {
                        global_vars.insert(String::from(k), String::from(v));
                    }
                }
                291 => want_var = Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                292 => want_cflags = true,
                293 => want_cflags_i = true,
                294 => want_cflags_other = true,
                295 => want_libs = true,
                296 => want_libs_l_upper = true,
                297 => want_libs_l_lower = true,
                298 => want_libs_other = true,
                299 => want_requires = true,
                300 => want_requires_private = true,
                301 => want_provides = true,
                302 => want_variables = true,
                308 => want_path = true,
                309 => want_modversion = true,
                317 => want_fragment_tree = true,
                319 => env_prefix = Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned()),
                320 => newlines = true,
                _ => {}
            },
        }
    }

    if let Some(req) = atleast_pc_ver {
        return if version_satisfies(PKGCONF_VERSION, ">=", &req) {
            0
        } else {
            1
        };
    }

    let dirs = search_dirs(sys, &with_paths, env_only);

    if list_all || list_names {
        let mut out = String::new();
        for vp in [virtual_pkg("pkg-config"), virtual_pkg("pkgconf")] {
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
                        let pkg = parse_pc_content(id, Some(&full), &raw, &global_vars);
                        if list_names {
                            out.push_str(&format!("{}\n", pkg.id));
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
    if query_str.is_empty() {
        return 0;
    }
    let root_deps = parse_dep_list(&query_str.join(" "));

    let mut cache: BTreeMap<String, PcPackage> = BTreeMap::new();
    let cflag_order = match resolve_graph(sys, &root_deps, &dirs, &global_vars, true, &mut cache) {
        Ok(o) => o,
        Err(()) => return 1,
    };
    let lib_order = match resolve_graph(
        sys,
        &root_deps,
        &dirs,
        &global_vars,
        want_static,
        &mut cache,
    ) {
        Ok(o) => o,
        Err(()) => return 1,
    };

    if let Some(ref req) = atleast_ver {
        for r in &root_deps {
            let pkg = &cache[&r.name];
            if !version_satisfies(&pkg.version, ">=", req) {
                return 1;
            }
        }
    }
    if let Some(ref req) = exact_ver {
        for r in &root_deps {
            let pkg = &cache[&r.name];
            if !version_satisfies(&pkg.version, "=", req) {
                return 1;
            }
        }
    }
    if let Some(ref req) = max_ver {
        for r in &root_deps {
            let pkg = &cache[&r.name];
            if !version_satisfies(&pkg.version, "<=", req) {
                return 1;
            }
        }
    }
    if want_exists
        && !want_modversion
        && !want_cflags
        && !want_libs
        && want_var.is_none()
        && !want_variables
        && !want_requires
        && !want_requires_private
    {
        return 0;
    }

    let mut out = String::new();
    if want_modversion {
        for r in &root_deps {
            out.push_str(&format!("{}\n", cache[&r.name].version));
        }
    }
    if want_path {
        for r in &root_deps {
            if let Some(ref pf) = cache[&r.name].pc_file {
                out.push_str(&format!("{pf}\n"));
            }
        }
    }
    if let Some(ref vname) = want_var {
        for r in &root_deps {
            if let Some(gv) = global_vars.get(vname) {
                out.push_str(&format!("{gv}\n"));
            } else if let Some((_, v)) = cache[&r.name].vars.iter().rfind(|(k, _)| k == vname) {
                out.push_str(&format!("{v}\n"));
            } else {
                out.push('\n');
            }
        }
    }
    if want_variables {
        for r in &root_deps {
            for (k, _) in &cache[&r.name].vars {
                out.push_str(&format!("{k}\n"));
            }
        }
    }
    if want_requires {
        for r in &root_deps {
            for dep in &cache[&r.name].requires {
                if let Some((ref op, ref ver)) = dep.cmp {
                    out.push_str(&format!("{} {} {}\n", dep.name, op, ver));
                } else {
                    out.push_str(&format!("{}\n", dep.name));
                }
            }
        }
    }
    if want_requires_private {
        for r in &root_deps {
            for dep in &cache[&r.name].requires_private {
                if let Some((ref op, ref ver)) = dep.cmp {
                    out.push_str(&format!("{} {} {}\n", dep.name, op, ver));
                } else {
                    out.push_str(&format!("{}\n", dep.name));
                }
            }
        }
    }
    if want_provides {
        for r in &root_deps {
            for dep in &cache[&r.name].provides {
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
            for f in &cache[id].cflags {
                let is_i = fragment_type(f) == 'I';
                if let Some(want_i) = filter_i {
                    if want_i != is_i {
                        continue;
                    }
                }
                if seen.insert(f.clone()) {
                    frags.push(f.clone());
                }
            }
        }
        frags
    };

    let collect_libs = |mode: u8| -> Vec<String> {
        // mode: 0 = all, 1 = -L only, 2 = -l only, 3 = other only
        let mut seen = BTreeSet::new();
        let mut frags = Vec::new();
        for id in &lib_order {
            let pkg = &cache[id];
            let mut combined = pkg.libs.clone();
            if want_static {
                combined.extend(pkg.libs_private.clone());
            }
            for f in combined {
                let t = fragment_type(&f);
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
        frags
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
            let cf = collect_cflags(None).join(" ");
            out.push_str(&format!("{prefix}_CFLAGS='{cf}'\n"));
        }
        if any_libs {
            let lf = collect_libs(0).join(" ");
            out.push_str(&format!("{prefix}_LIBS='{lf}'\n"));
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

pub fn run_bomtool(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    const SPECS: [OptSpec<'static>; 4] = [
        OptSpec { long: "about", short: None, arg_kind: OptArgKind::None, val: 256 },
        OptSpec { long: "output", short: None, arg_kind: OptArgKind::Required, val: 257 },
        OptSpec { long: "define-variable", short: None, arg_kind: OptArgKind::Required, val: 258 },
        OptSpec { long: "creation-time", short: None, arg_kind: OptArgKind::Required, val: 259 },
    ];
    let parsed = match parse_getopt_long(
        prog,
        args,
        &SPECS,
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
    for ev in parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, prog, BOMTOOL_HELP),
            OptEvent::Version => return emit_out(sys, prog, b"bomtool 3.0.11\n"),
            OptEvent::Option { val: 256, .. } => return emit_out(sys, prog, BOMTOOL_ABOUT),
            _ => {}
        }
    }
    emit_out(sys, prog, BOMTOOL_HELP)
}

pub fn run_pccritic(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    const SPECS: [OptSpec<'static>; 5] = [
        OptSpec { long: "about", short: None, arg_kind: OptArgKind::None, val: 256 },
        OptSpec { long: "quiet", short: None, arg_kind: OptArgKind::None, val: 257 },
        OptSpec { long: "min-score", short: None, arg_kind: OptArgKind::Required, val: 258 },
        OptSpec { long: "color", short: None, arg_kind: OptArgKind::Optional, val: 259 },
        OptSpec { long: "define-variable", short: None, arg_kind: OptArgKind::Required, val: 260 },
    ];
    let parsed = match parse_getopt_long(
        prog,
        args,
        &SPECS,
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
    for ev in parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, prog, PCCRITIC_HELP),
            OptEvent::Version => return emit_out(sys, prog, b"pccritic 3.0.11\n"),
            OptEvent::Option { val: 256, .. } => return emit_out(sys, prog, PCCRITIC_ABOUT),
            _ => {}
        }
    }
    emit_out(sys, prog, PCCRITIC_HELP)
}

pub fn run_spdxtool(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    const SPECS: [OptSpec<'static>; 8] = [
        OptSpec { long: "about", short: None, arg_kind: OptArgKind::None, val: 256 },
        OptSpec { long: "agent-name", short: None, arg_kind: OptArgKind::Required, val: 257 },
        OptSpec { long: "creation-time", short: None, arg_kind: OptArgKind::Required, val: 258 },
        OptSpec { long: "creation-id", short: None, arg_kind: OptArgKind::Required, val: 259 },
        OptSpec { long: "output", short: None, arg_kind: OptArgKind::Required, val: 260 },
        OptSpec { long: "spdx-base-id", short: None, arg_kind: OptArgKind::Required, val: 261 },
        OptSpec { long: "use-uri", short: None, arg_kind: OptArgKind::None, val: 262 },
        OptSpec { long: "define-variable", short: None, arg_kind: OptArgKind::Required, val: 263 },
    ];
    let parsed = match parse_getopt_long(
        prog,
        args,
        &SPECS,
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
    for ev in parsed.events {
        match ev {
            OptEvent::Help => return emit_out(sys, prog, SPDXTOOL_HELP),
            OptEvent::Version => return emit_out(sys, prog, b"spdxtool 3.0.11\n"),
            OptEvent::Option { val: 256, .. } => return emit_out(sys, prog, SPDXTOOL_ABOUT),
            _ => {}
        }
    }
    emit_out(sys, prog, SPDXTOOL_HELP)
}
