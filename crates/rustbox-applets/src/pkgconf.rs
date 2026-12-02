// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::utmp::unix_to_ymd_hms_utc;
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

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(c) => c,
    }
}

fn open_output_file(sys: &mut dyn Sys, path: &[u8]) -> Result<i32, i32> {
    match sys.open_write_target(path, false) {
        Ok(fd) => Ok(fd),
        Err(errno) => {
            let path_str = String::from_utf8_lossy(path);
            let msg = format!("unable to open {path_str}: error {errno}\n");
            emit_stderr(sys, msg.as_bytes());
            Err(1)
        }
    }
}

fn write_all_fd(sys: &mut dyn Sys, fd: i32, data: &[u8]) -> Result<(), i32> {
    sys.write_fd(fd, data)
}

fn finish_output(sys: &mut dyn Sys, prog: &[u8], out_fd: Option<i32>, data: &[u8]) -> i32 {
    match out_fd {
        None => emit_out(sys, prog, data),
        Some(fd) => {
            let res = write_all_fd(sys, fd, data);
            let _ = sys.close_fd(fd);
            match res {
                Ok(()) => 0,
                Err(errno) => {
                    let msg = format!("{}: write error: {errno}\n", String::from_utf8_lossy(prog));
                    emit_stderr(sys, msg.as_bytes());
                    1
                }
            }
        }
    }
}

fn current_iso8601_time(sys: &dyn Sys) -> String {
    let secs = if let Some(val) = sys.env_var(b"SOURCE_DATE_EPOCH") {
        let s = String::from_utf8_lossy(&val);
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            trimmed.parse::<i64>().unwrap_or(0)
        } else {
            sys.clock_realtime_sec().unwrap_or(0)
        }
    } else {
        sys.clock_realtime_sec().unwrap_or(0)
    };
    let (year, month, day, hour, min, sec) = unix_to_ymd_hms_utc(secs);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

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

impl<'a> ParseOptions<'a> {
    fn simple(global_vars: &'a BTreeMap<String, String>) -> Self {
        Self {
            global_vars,
            define_prefix: false,
            prefix_varname: "prefix",
            top_build_dir: None,
        }
    }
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
                            let msg = format!("pkgconf: invalid maximum traverse depth: {s}\n");
                            emit_stderr(sys, msg.as_bytes());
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
                    let msg = format!("pkgconf: invalid maximum traverse depth: {}\n", s.trim());
                    emit_stderr(sys, msg.as_bytes());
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

fn bomtool_spdx_identity(pkg: &PcPackage) -> String {
    let mut out = String::new();
    for b in pkg.id.as_bytes() {
        if *b == b'-' || *b == b'.' || b.is_ascii_alphanumeric() {
            out.push(*b as char);
        } else {
            out.push_str(&format!("C{:02x}", b));
        }
    }
    out.push_str(&format!("C40{}", pkg.version));
    out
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

    let mut out_fd: Option<i32> = None;
    let mut global_vars: BTreeMap<String, String> = BTreeMap::new();
    let mut creation_time: Option<String> = None;
    let mut want_about = false;
    let mut want_version = false;
    let mut want_help = false;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => want_help = true,
            OptEvent::Version => want_version = true,
            OptEvent::Option { val, arg } => match val {
                256 => want_about = true,
                257 => {
                    if let Some(prev) = out_fd.take() {
                        let _ = sys.close_fd(prev);
                    }
                    match open_output_file(sys, arg.unwrap_or(b"")) {
                        Ok(fd) => out_fd = Some(fd),
                        Err(code) => return code,
                    }
                }
                258 => {
                    let kv = String::from_utf8_lossy(arg.unwrap_or(b""));
                    if let Some((k, v)) = kv.split_once('=') {
                        global_vars.insert(String::from(k), String::from(v));
                    }
                }
                259 => {
                    creation_time =
                        Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned());
                }
                _ => {}
            },
        }
    }

    if want_about {
        if let Some(fd) = out_fd {
            let _ = sys.close_fd(fd);
        }
        return emit_out(sys, prog, BOMTOOL_ABOUT);
    }
    if want_version {
        if let Some(fd) = out_fd {
            let _ = sys.close_fd(fd);
        }
        return emit_out(sys, prog, b"bomtool 3.0.11\n");
    }
    if want_help {
        if let Some(fd) = out_fd {
            let _ = sys.close_fd(fd);
        }
        return emit_out(sys, prog, BOMTOOL_HELP);
    }

    let query_str: Vec<String> = parsed
        .operands
        .iter()
        .map(|o| String::from_utf8_lossy(o).into_owned())
        .collect();
    let root_deps = parse_dep_list(&query_str.join(" "));
    if root_deps.is_empty() {
        if let Some(fd) = out_fd {
            let _ = sys.close_fd(fd);
        }
        emit_stderr(
            sys,
            b"Please specify at least one package name on the command line.\n",
        );
        return 1;
    }

    let personality = Personality::default_personality(sys);
    let dirs = search_dirs(sys, &[], false, &personality);
    let lopts = LoadOptions {
        parse: ParseOptions::simple(&global_vars),
        personality: &personality,
        no_uninstalled: false,
        no_provides: false,
        require_valid: false,
    };

    let mut cache: BTreeMap<String, PcPackage> = BTreeMap::new();
    let (order, query_ids) = match resolve_graph(
        sys,
        &root_deps,
        &dirs,
        &lopts,
        GraphOptions {
            include_private: true,
            include_internal: false,
            max_depth: 2000,
        },
        &mut cache,
    ) {
        Ok(res) => res,
        Err(missing) => {
            if let Some(fd) = out_fd {
                let _ = sys.close_fd(fd);
            }
            let msg = format!("Package '{missing}' not found\n");
            emit_stderr(sys, msg.as_bytes());
            return 1;
        }
    };

    let mut docname = String::from("SBOM-SPDX");
    for qid in &query_ids {
        docname.push('-');
        docname.push_str(&bomtool_spdx_identity(&cache[qid]));
    }
    let created = creation_time.unwrap_or_else(|| current_iso8601_time(sys));

    let mut out = String::new();
    out.push_str("SPDXVersion: SPDX-2.2\n");
    out.push_str("DataLicense: CC0-1.0\n");
    out.push_str("SPDXID: SPDXRef-DOCUMENT\n");
    out.push_str(&format!("DocumentName: {docname}\n"));
    out.push_str("DocumentNamespace: https://spdx.org/spdxdocs/bomtool\n");
    out.push_str("Creator: Tool: bomtool\n");
    out.push_str(&format!("Created: {created}\n\n\n"));

    for id in &order {
        let pkg = &cache[id];
        let ident = format!("{}@{}", pkg.id, pkg.version);
        let spdx_id = bomtool_spdx_identity(pkg);
        out.push_str(&format!("##### Package: {ident}\n\n"));
        out.push_str(&format!("PackageName: {ident}\n"));
        out.push_str(&format!("SPDXID: SPDXRef-Package-{spdx_id}\n"));
        out.push_str(&format!("PackageVersion: {}\n", pkg.version));
        if let Some(ref m) = pkg.maintainer {
            out.push_str(&format!("PackageSupplier: Person: {m}\n"));
        }
        if let Some(ref u) = pkg.url {
            out.push_str(&format!("PackageHomePage: {u}\n"));
        }
        if !pkg.license_tokens.is_empty() {
            out.push_str(&format!(
                "PackageLicenseDeclared: {}\n",
                render_license_tokens(&pkg.license_tokens)
            ));
        } else {
            out.push_str("PackageLicenseDeclared: NOASSERTION\n");
        }
        out.push_str("PackageLicenseConcluded: NOASSERTION\n");
        if pkg.copyright.is_empty() {
            out.push_str("PackageCopyrightText: NOASSERTION\n");
        } else {
            out.push_str(&format!(
                "PackageCopyrightText: <text>{}</text>\n",
                pkg.copyright.join("\n")
            ));
        }
        if pkg.has_description {
            out.push_str(&format!("PackageSummary: <text>{}</text>\n", pkg.description));
        }
        if let Some(ref s) = pkg.source {
            out.push_str(&format!("PackageDownloadLocation: {s}\n"));
        } else {
            out.push_str("PackageDownloadLocation: NOASSERTION\n");
        }
        out.push_str("\n\n");
    }

    for id in &order {
        let pkg = &cache[id];
        let baseref = format!("SPDXRef-Package-{}", bomtool_spdx_identity(pkg));
        for dep in &pkg.requires {
            if let Some(m) = cache.get(&dep.name) {
                let mref = format!("SPDXRef-Package-{}", bomtool_spdx_identity(m));
                out.push_str(&format!("Relationship: {baseref} DEPENDS_ON {mref}\n"));
                out.push_str(&format!("Relationship: {mref} DEPENDENCY_OF {baseref}\n"));
            }
        }
        for dep in &pkg.requires_private {
            if let Some(m) = cache.get(&dep.name) {
                let mref = format!("SPDXRef-Package-{}", bomtool_spdx_identity(m));
                out.push_str(&format!("Relationship: {baseref} DEPENDS_ON {mref}\n"));
                out.push_str(&format!("Relationship: {mref} DEV_DEPENDENCY_OF {baseref}\n"));
            }
        }
        if !pkg.requires.is_empty() || !pkg.requires_private.is_empty() {
            out.push_str("\n\n");
        }
    }

    for id in &order {
        let pkg = &cache[id];
        let spdx_id = bomtool_spdx_identity(pkg);
        out.push_str(&format!(
            "Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-Package-{spdx_id}\n"
        ));
    }

    finish_output(sys, prog, out_fd, out.as_bytes())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CriticColorMode {
    Auto,
    Always,
    Never,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CriticSeverity {
    Critical = 0,
    Major = 1,
    Minor = 2,
    Info = 3,
}

impl CriticSeverity {
    fn penalty(self) -> i32 {
        match self {
            Self::Critical => 25,
            Self::Major => 10,
            Self::Minor => 4,
            Self::Info => 1,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::Major => "major",
            Self::Minor => "minor",
            Self::Info => "info",
        }
    }

    fn color(self, on: bool) -> &'static str {
        if !on {
            return "";
        }
        match self {
            Self::Critical => "\x1b[1;31m",
            Self::Major => "\x1b[31m",
            Self::Minor => "\x1b[33m",
            Self::Info => "\x1b[36m",
        }
    }
}

struct CriticFinding {
    severity: CriticSeverity,
    category: &'static str,
    code: &'static str,
    message: String,
}

struct CriticReport {
    findings: Vec<CriticFinding>,
    counts: [u32; 4],
    score: i32,
    grade: char,
}

impl CriticReport {
    fn new() -> Self {
        Self {
            findings: Vec::new(),
            counts: [0; 4],
            score: 100,
            grade: 'A',
        }
    }

    fn add(
        &mut self,
        severity: CriticSeverity,
        category: &'static str,
        code: &'static str,
        message: String,
    ) {
        self.counts[severity as usize] += 1;
        self.findings.push(CriticFinding {
            severity,
            category,
            code,
            message,
        });
    }

    fn finalize(&mut self) {
        let penalty = self.counts[0] as i32 * CriticSeverity::Critical.penalty()
            + self.counts[1] as i32 * CriticSeverity::Major.penalty()
            + self.counts[2] as i32 * CriticSeverity::Minor.penalty()
            + self.counts[3] as i32 * CriticSeverity::Info.penalty();
        self.score = (100 - penalty).max(0);
        self.grade = if self.score >= 90 {
            'A'
        } else if self.score >= 80 {
            'B'
        } else if self.score >= 70 {
            'C'
        } else if self.score >= 60 {
            'D'
        } else {
            'F'
        };
    }
}

fn critic_check_style(raw: &[u8], report: &mut CriticReport) {
    if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        report.add(
            CriticSeverity::Minor,
            "style",
            "PC060",
            String::from("file begins with a UTF-8 byte-order mark"),
        );
    }
    let mut saw_trailing_ws = false;
    let mut prev = b'\n';
    for &b in raw {
        if b == b'\n' && (prev == b' ' || prev == b'\t') {
            saw_trailing_ws = true;
        }
        prev = b;
    }
    if saw_trailing_ws {
        report.add(
            CriticSeverity::Info,
            "style",
            "PC062",
            String::from("file has trailing whitespace on one or more lines"),
        );
    }
    if !raw.is_empty() && prev != b'\n' {
        report.add(
            CriticSeverity::Info,
            "style",
            "PC063",
            String::from("file does not end with a newline"),
        );
    }
}

fn critic_raw_var_relocatable(pkg: &PcPackage, name: &str) -> bool {
    let Some((_, val)) = pkg.raw_vars.iter().rfind(|(k, _)| k == name) else {
        return true;
    };
    val.contains("${prefix}") || val.contains("${exec_prefix}")
}

fn critic_analyze(pkg: &PcPackage, raw: Option<&[u8]>) -> CriticReport {
    let mut report = CriticReport::new();

    // Metadata
    if !pkg.has_name || pkg.name.is_empty() {
        report.add(
            CriticSeverity::Critical,
            "metadata",
            "PC001",
            String::from("missing required 'Name:' field"),
        );
    }
    if !pkg.has_version || pkg.version.is_empty() {
        report.add(
            CriticSeverity::Critical,
            "metadata",
            "PC002",
            String::from("missing required 'Version:' field"),
        );
    }
    if !pkg.has_description || pkg.description.is_empty() {
        report.add(
            CriticSeverity::Major,
            "metadata",
            "PC003",
            String::from("missing required 'Description:' field"),
        );
    } else if pkg.description.len() < 12 {
        report.add(
            CriticSeverity::Minor,
            "metadata",
            "PC004",
            format!("'Description:' is very terse (\"{}\")", pkg.description),
        );
    }
    if pkg.url.as_deref().unwrap_or("").is_empty() {
        report.add(
            CriticSeverity::Minor,
            "metadata",
            "PC005",
            String::from("missing recommended 'URL:' field"),
        );
    }

    // Version
    if !pkg.version.is_empty() {
        if pkg.version.bytes().any(|b| b == b' ' || b == b'\t') {
            report.add(
                CriticSeverity::Minor,
                "version",
                "PC011",
                format!("'Version:' contains whitespace (\"{}\")", pkg.version),
            );
        }
        if !pkg.version.bytes().any(|b| b.is_ascii_digit()) {
            report.add(
                CriticSeverity::Major,
                "version",
                "PC010",
                format!("'Version:' has no numeric component (\"{}\")", pkg.version),
            );
        }
    }

    // Relocation
    if !pkg.raw_vars.iter().any(|(k, _)| k == "prefix") {
        report.add(
            CriticSeverity::Info,
            "relocation",
            "PC020",
            String::from("no 'prefix' variable is defined; the package cannot be relocated"),
        );
    }
    if pkg.raw_vars.iter().any(|(k, _)| k == "libdir") && !critic_raw_var_relocatable(pkg, "libdir")
    {
        report.add(
            CriticSeverity::Major,
            "relocation",
            "PC021",
            String::from("'libdir' is hardcoded; derive it from ${prefix} or ${exec_prefix} for relocatability"),
        );
    }
    if pkg.raw_vars.iter().any(|(k, _)| k == "includedir")
        && !critic_raw_var_relocatable(pkg, "includedir")
    {
        report.add(
            CriticSeverity::Major,
            "relocation",
            "PC022",
            String::from("'includedir' is hardcoded; derive it from ${prefix} for relocatability"),
        );
    }

    // Cflags
    for frag in &pkg.cflags {
        if let Some(path) = frag.strip_prefix("-I") {
            if DEFAULT_SYSTEM_INCLUDEDIRS.contains(&path) {
                report.add(
                    CriticSeverity::Info,
                    "cflags",
                    "PC031",
                    format!("Cflags adds an include path already on the default search path (pkgconf strips it): -I{path}"),
                );
            }
        } else if frag.starts_with("-D") || frag.starts_with("-U") || frag.starts_with("-F") {
            // ok
        } else if frag.starts_with("-l") || frag.starts_with("-L") {
            report.add(
                CriticSeverity::Minor,
                "cflags",
                "PC034",
                format!("Cflags contains a linker flag, which belongs in Libs: {frag}"),
            );
        } else if frag == "-pthread"
            || frag.starts_with("-isystem")
            || frag.starts_with("-idirafter")
            || frag.starts_with("-iquote")
            || frag.starts_with("-imacros")
            || frag.starts_with("-include")
            || frag.starts_with("-framework")
        {
            // ok
        } else if frag.starts_with("-std=") || frag.starts_with("-stdlib=") {
            report.add(
                CriticSeverity::Info,
                "cflags",
                "PC033",
                format!("Cflags imposes a language standard on consumers: {frag}"),
            );
        } else if frag.starts_with("-Wl,") {
            report.add(
                CriticSeverity::Minor,
                "cflags",
                "PC032",
                format!("Cflags contains a linker flag, which belongs in Libs: {frag}"),
            );
        } else {
            report.add(
                CriticSeverity::Major,
                "cflags",
                "PC030",
                format!("Cflags contains a build-tuning flag that pollutes consumer builds: {frag}"),
            );
        }
    }

    // Libs
    for (which, list) in [("Libs", &pkg.libs), ("Libs.private", &pkg.libs_private)] {
        for frag in list {
            if frag.starts_with("-l") || frag.starts_with("-F") {
                // ok
            } else if let Some(path) = frag.strip_prefix("-L") {
                if DEFAULT_SYSTEM_LIBDIRS.contains(&path) {
                    report.add(
                        CriticSeverity::Info,
                        "libs",
                        "PC040",
                        format!("{which} adds a library path already on the default search path (pkgconf strips it): -L{path}"),
                    );
                }
            } else if frag.contains("-rpath") || frag.contains("rpath=") {
                report.add(
                    CriticSeverity::Major,
                    "libs",
                    "PC042",
                    format!("{which} hardcodes a runtime library path: {frag}"),
                );
            } else if frag == "-pthread"
                || frag.starts_with("-framework")
                || frag.starts_with("-Wl,")
            {
                // ok
            } else {
                report.add(
                    CriticSeverity::Minor,
                    "libs",
                    "PC041",
                    format!("{which} contains an unexpected flag: {frag}"),
                );
            }
        }
    }

    // Requires
    for dep in &pkg.requires {
        if pkg.requires_private.iter().any(|p| p.name == dep.name) {
            report.add(
                CriticSeverity::Minor,
                "requires",
                "PC051",
                format!("'{}' appears in both Requires and Requires.private", dep.name),
            );
        }
    }

    // SBOM
    if pkg.maintainer.as_deref().unwrap_or("").is_empty() {
        report.add(
            CriticSeverity::Info,
            "sbom",
            "PC070",
            String::from("missing 'Maintainer:' field; the NTIA SBOM supplier name cannot be determined"),
        );
    }
    if pkg.source.as_deref().unwrap_or("").is_empty() {
        report.add(
            CriticSeverity::Info,
            "sbom",
            "PC071",
            String::from("missing 'Source:' field; an SBOM has no download location for this package"),
        );
    }
    if pkg.license_tokens.is_empty() {
        report.add(
            CriticSeverity::Minor,
            "sbom",
            "PC072",
            String::from("missing 'License:' field; an SBOM cannot record a declared license"),
        );
    }

    if let Some(raw_bytes) = raw {
        critic_check_style(raw_bytes, &mut report);
    }
    report.finalize();
    report
}

fn critic_file_declares_field(raw: &[u8], key: &str) -> bool {
    let text = String::from_utf8_lossy(raw);
    for line in text.lines() {
        let p = line.trim_start_matches([' ', '\t']);
        if let Some(rest) = p.strip_prefix(key) {
            let after = rest.trim_start_matches([' ', '\t']);
            if after.starts_with(':') {
                return true;
            }
        }
    }
    false
}

fn critic_analyze_unparsable(raw: &[u8]) -> CriticReport {
    let mut report = CriticReport::new();
    for (field, code) in [
        ("Name", "PC001"),
        ("Version", "PC002"),
        ("Description", "PC003"),
    ] {
        if !critic_file_declares_field(raw, field) {
            report.add(
                CriticSeverity::Critical,
                "metadata",
                code,
                format!("missing required '{field}:' field"),
            );
        }
    }
    if report.findings.is_empty() {
        report.add(
            CriticSeverity::Critical,
            "metadata",
            "PC000",
            String::from("file is not a valid pc(5) file"),
        );
    }
    critic_check_style(raw, &mut report);
    report.finalize();
    report
}

fn critic_grade_color(grade: char, on: bool) -> &'static str {
    if !on {
        return "";
    }
    match grade {
        'A' | 'B' => "\x1b[32m",
        'C' | 'D' => "\x1b[33m",
        _ => "\x1b[1;31m",
    }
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

    let mut opt_quiet = false;
    let mut opt_min_score: Option<i32> = None;
    let mut opt_color = CriticColorMode::Auto;
    let mut global_vars: BTreeMap<String, String> = BTreeMap::new();
    let mut want_about = false;
    let mut want_version = false;
    let mut want_help = false;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => want_help = true,
            OptEvent::Version => want_version = true,
            OptEvent::Option { val, arg } => match val {
                256 => want_about = true,
                257 => opt_quiet = true,
                258 => {
                    let s = String::from_utf8_lossy(arg.unwrap_or(b""));
                    match s.parse::<i64>() {
                        Ok(n) if (0..=100).contains(&n) => opt_min_score = Some(n as i32),
                        _ => {
                            let msg = format!(
                                "pccritic: invalid --min-score value '{s}' (use 0 through 100)\n"
                            );
                            emit_stderr(sys, msg.as_bytes());
                            return 1;
                        }
                    }
                }
                259 => match arg {
                    None | Some(b"always") => opt_color = CriticColorMode::Always,
                    Some(b"never") => opt_color = CriticColorMode::Never,
                    Some(b"auto") => opt_color = CriticColorMode::Auto,
                    Some(other) => {
                        let s = String::from_utf8_lossy(other);
                        let msg = format!(
                            "pccritic: invalid --color value '{s}' (use auto, always or never)\n"
                        );
                        emit_stderr(sys, msg.as_bytes());
                        return 1;
                    }
                },
                260 => {
                    let kv = String::from_utf8_lossy(arg.unwrap_or(b""));
                    if let Some((k, v)) = kv.split_once('=') {
                        global_vars.insert(String::from(k), String::from(v));
                    }
                }
                _ => {}
            },
        }
    }

    if want_about {
        return emit_out(sys, prog, PCCRITIC_ABOUT);
    }
    if want_version {
        return emit_out(sys, prog, b"pccritic 3.0.11\n");
    }
    if want_help {
        return emit_out(sys, prog, PCCRITIC_HELP);
    }

    if parsed.operands.is_empty() {
        emit_stderr(
            sys,
            b"pccritic: please specify at least one module name or .pc file\n",
        );
        return 1;
    }

    let color_on = match opt_color {
        CriticColorMode::Always => true,
        CriticColorMode::Never => false,
        CriticColorMode::Auto => sys.is_tty(1) && sys.env_var(b"NO_COLOR").is_none(),
    };
    let dim = if color_on { "\x1b[2m" } else { "" };
    let rst = if color_on { "\x1b[0m" } else { "" };

    let personality = Personality::default_personality(sys);
    let dirs = search_dirs(sys, &[], false, &personality);
    let lopts = LoadOptions {
        parse: ParseOptions::simple(&global_vars),
        personality: &personality,
        no_uninstalled: false,
        no_provides: false,
        require_valid: true,
    };

    let mut exit_code = 0;
    let mut out = String::new();

    for op in &parsed.operands {
        let target = String::from_utf8_lossy(op);
        let looks_like_path = target.contains('/') || target.ends_with(".pc");

        let pkg_opt = if looks_like_path {
            if let Ok(raw) = sys.read_file(op) {
                let stem = target
                    .rsplit('/')
                    .next()
                    .unwrap_or(&target)
                    .strip_suffix(".pc")
                    .unwrap_or(&target);
                let pkg = parse_pc_content(stem, Some(&target), &raw, &lopts.parse);
                Some((pkg, Some(raw)))
            } else {
                None
            }
        } else {
            load_pkg(sys, &target, &dirs, &lopts).map(|pkg| {
                let raw = pkg
                    .pc_file
                    .as_deref()
                    .and_then(|p| sys.read_file(p.as_bytes()).ok());
                (pkg, raw)
            })
        };

        let Some((pkg, raw_opt)) = pkg_opt else {
            let msg = format!("pccritic: could not load '{target}'\n");
            emit_stderr(sys, msg.as_bytes());
            exit_code = 1;
            continue;
        };

        let valid = pkg_is_valid(&pkg);
        let report = if valid {
            critic_analyze(&pkg, raw_opt.as_deref())
        } else if let Some(ref raw) = raw_opt {
            critic_analyze_unparsable(raw)
        } else {
            let msg = format!("pccritic: could not load '{target}'\n");
            emit_stderr(sys, msg.as_bytes());
            exit_code = 1;
            continue;
        };

        let gc = critic_grade_color(report.grade, color_on);
        if opt_quiet {
            out.push_str(&format!(
                "{target}: {}/100 {gc}({}){rst}\n",
                report.score, report.grade
            ));
        } else {
            out.push_str(&format!("{target}\n"));
            if valid {
                if let Some(ref fname) = pkg.pc_file {
                    if fname != &target {
                        out.push_str(&format!("  file: {fname}\n"));
                    }
                }
            }
            out.push_str(&format!(
                "  score: {}/100  grade: {gc}{}{rst}  {dim}({} critical, {} major, {} minor, {} info){rst}\n",
                report.score,
                report.grade,
                report.counts[0],
                report.counts[1],
                report.counts[2],
                report.counts[3],
            ));
            if report.findings.is_empty() {
                out.push_str("  no issues found.\n\n");
            } else {
                for f in &report.findings {
                    let sc = f.severity.color(color_on);
                    out.push_str(&format!(
                        "  {sc}[{:<8}]{rst} {} {dim}({}/{}){rst}\n",
                        f.severity.name(),
                        f.message,
                        f.category,
                        f.code,
                    ));
                }
                out.push('\n');
            }
        }

        if let Some(min_score) = opt_min_score {
            if report.score < min_score {
                exit_code = 1;
            }
        }
    }

    if !out.is_empty() {
        let rc = emit_out(sys, prog, out.as_bytes());
        if rc != 0 {
            return rc;
        }
    }
    exit_code
}

fn spdx_escape_uri(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        match b {
            b' ' => out.push_str("%20"),
            b'"' => out.push_str("%22"),
            b'%' => out.push_str("%25"),
            b'\'' => out.push_str("%27"),
            b'+' => out.push_str("%2B"),
            b',' => out.push_str("%2C"),
            b'<' => out.push_str("%3C"),
            b'>' => out.push_str("%3E"),
            b'\\' => out.push_str("%5C"),
            b'^' => out.push_str("%5E"),
            b'`' => out.push_str("%60"),
            b'{' => out.push_str("%7B"),
            b'|' => out.push_str("%7C"),
            b'}' => out.push_str("%7D"),
            _ => out.push(*b as char),
        }
    }
    out
}

fn spdx_string_correction(s: &str) -> String {
    s.chars()
        .map(|c| {
            let lc = c.to_ascii_lowercase();
            if lc.is_ascii_whitespace() { '_' } else { lc }
        })
        .collect()
}

fn spdx_id_string(base: &str, sep: char, part: &str, id: &str) -> String {
    let joined = format!("{base}{sep}{part}{sep}{id}");
    spdx_escape_uri(&joined)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_push_indent(out: &mut String, level: usize) {
    for _ in 0..level {
        out.push_str("    ");
    }
}

fn json_push_kv(out: &mut String, indent: usize, key: &str, val: &str, comma: bool) {
    json_push_indent(out, indent);
    out.push_str(&json_escape(key));
    out.push_str(": ");
    out.push_str(&json_escape(val));
    if comma {
        out.push(',');
    }
    out.push('\n');
}

fn json_push_str_array(
    out: &mut String,
    indent: usize,
    key: &str,
    items: &[String],
    comma: bool,
) {
    json_push_indent(out, indent);
    out.push_str(&json_escape(key));
    out.push_str(": [\n");
    for (idx, item) in items.iter().enumerate() {
        json_push_indent(out, indent + 1);
        out.push_str(&json_escape(item));
        if idx + 1 < items.len() {
            out.push(',');
        }
        out.push('\n');
    }
    json_push_indent(out, indent);
    out.push(']');
    if comma {
        out.push(',');
    }
    out.push('\n');
}

struct SpdxRelationship {
    kind: &'static str,
    spdx_id: String,
    from: String,
    to: Vec<String>,
    relationship_type: &'static str,
    scope: Option<&'static str>,
}

pub fn run_spdxtool(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const URL_DEFAULT_BASE: &str = "https://github.com/pkgconf/pkgconf";
    const URI_DEFAULT_BASE: &str = "github.com:pkgconf:pkgconf";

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

    let mut agent_name = String::from("Default");
    let mut creation_time: Option<String> = None;
    let mut creation_id = String::from("_:creationinfo_1");
    let mut out_fd: Option<i32> = None;
    let mut spdx_base_id = String::from(URL_DEFAULT_BASE);
    let mut colon_sep = false;
    let mut global_vars: BTreeMap<String, String> = BTreeMap::new();
    let mut want_about = false;
    let mut want_version = false;
    let mut want_help = false;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => want_help = true,
            OptEvent::Version => want_version = true,
            OptEvent::Option { val, arg } => match val {
                256 => want_about = true,
                257 => {
                    agent_name = String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned();
                }
                258 => {
                    creation_time =
                        Some(String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned());
                }
                259 => {
                    creation_id = String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned();
                }
                260 => {
                    if let Some(prev) = out_fd.take() {
                        let _ = sys.close_fd(prev);
                    }
                    match open_output_file(sys, arg.unwrap_or(b"")) {
                        Ok(fd) => out_fd = Some(fd),
                        Err(code) => return code,
                    }
                }
                261 => {
                    spdx_base_id = String::from_utf8_lossy(arg.unwrap_or(b"")).into_owned();
                }
                262 => {
                    if spdx_base_id == URL_DEFAULT_BASE {
                        spdx_base_id = String::from(URI_DEFAULT_BASE);
                    }
                    colon_sep = true;
                }
                263 => {
                    let kv = String::from_utf8_lossy(arg.unwrap_or(b""));
                    if let Some((k, v)) = kv.split_once('=') {
                        global_vars.insert(String::from(k), String::from(v));
                    }
                }
                _ => {}
            },
        }
    }

    if want_about {
        if let Some(fd) = out_fd {
            let _ = sys.close_fd(fd);
        }
        return emit_out(sys, prog, SPDXTOOL_ABOUT);
    }
    if want_version {
        if let Some(fd) = out_fd {
            let _ = sys.close_fd(fd);
        }
        return emit_out(sys, prog, b"spdxtool 3.0.11\n");
    }
    if want_help {
        if let Some(fd) = out_fd {
            let _ = sys.close_fd(fd);
        }
        return emit_out(sys, prog, SPDXTOOL_HELP);
    }

    let query_str: Vec<String> = parsed
        .operands
        .iter()
        .map(|o| String::from_utf8_lossy(o).into_owned())
        .collect();
    let root_deps = parse_dep_list(&query_str.join(" "));
    if root_deps.is_empty() {
        if let Some(fd) = out_fd {
            let _ = sys.close_fd(fd);
        }
        emit_stderr(
            sys,
            b"Please specify at least one package name on the command line.\n",
        );
        return 1;
    }

    let personality = Personality::default_personality(sys);
    let dirs = search_dirs(sys, &[], false, &personality);
    let lopts = LoadOptions {
        parse: ParseOptions::simple(&global_vars),
        personality: &personality,
        no_uninstalled: false,
        no_provides: false,
        require_valid: false,
    };

    let mut cache: BTreeMap<String, PcPackage> = BTreeMap::new();
    let (order, _) = match resolve_graph(
        sys,
        &root_deps,
        &dirs,
        &lopts,
        GraphOptions {
            include_private: true,
            include_internal: false,
            max_depth: 2000,
        },
        &mut cache,
    ) {
        Ok(res) => res,
        Err(missing) => {
            if let Some(fd) = out_fd {
                let _ = sys.close_fd(fd);
            }
            let msg = format!("Package '{missing}' not found\n");
            emit_stderr(sys, msg.as_bytes());
            return 1;
        }
    };

    let sep = if colon_sep { ':' } else { '/' };
    let created = creation_time.unwrap_or_else(|| current_iso8601_time(sys));
    let agent_spdx_id = spdx_id_string(
        &spdx_base_id,
        sep,
        "Agent",
        &spdx_string_correction(&agent_name),
    );
    let tool_spdx_id = spdx_id_string(&spdx_base_id, sep, "Tool", "spdxtool");

    let mut doc_elements: Vec<String> = vec![agent_spdx_id.clone()];
    let mut maintainers: Vec<(String, String)> = Vec::new();
    let mut maintainer_ids: BTreeSet<String> = BTreeSet::new();
    let mut licenses: Vec<(String, String)> = Vec::new();
    let mut license_exprs: BTreeSet<String> = BTreeSet::new();

    for id in &order {
        let pkg = &cache[id];
        if let Some(ref m) = pkg.maintainer {
            let m_spdx = spdx_id_string(
                &spdx_base_id,
                sep,
                "Agent",
                &spdx_string_correction(m),
            );
            if maintainer_ids.insert(m_spdx.clone()) {
                maintainers.push((m_spdx.clone(), m.clone()));
                doc_elements.push(m_spdx);
            }
        }
        for (kind, expr) in &pkg.license_tokens {
            if *kind == LicenseTokenKind::Expression && license_exprs.insert(expr.clone()) {
                let l_spdx = spdx_id_string(
                    &spdx_base_id,
                    sep,
                    "simplelicensing_LicenseExpression",
                    expr,
                );
                licenses.push((l_spdx.clone(), expr.clone()));
                doc_elements.push(l_spdx);
            }
        }
    }

    struct SbomEntry {
        sbom_id: String,
        pkg_id: String,
        elements: Vec<String>,
    }

    let mut sboms: Vec<SbomEntry> = Vec::with_capacity(order.len());
    for id in &order {
        let pkg = &cache[id];
        let sbom_id = spdx_id_string(&spdx_base_id, sep, "software_Sbom", &pkg.id);
        let pkg_spdx_id = spdx_id_string(&spdx_base_id, sep, "Package", &pkg.id);
        let mut elems = Vec::new();

        for dep in &pkg.requires {
            if let Some(m) = cache.get(&dep.name) {
                let rel_name = format!("{}{sep}dependsOn{sep}{}", pkg.id, m.id);
                let rel_id = spdx_id_string(&spdx_base_id, sep, "Relationship", &rel_name);
                elems.push(rel_id.clone());
                doc_elements.push(rel_id);
            }
        }
        for dep in &pkg.requires_private {
            if let Some(m) = cache.get(&dep.name) {
                let rel_name = format!("{}{sep}dependsOn{sep}{}", pkg.id, m.id);
                let rel_id = spdx_id_string(&spdx_base_id, sep, "Relationship", &rel_name);
                elems.push(rel_id.clone());
                doc_elements.push(rel_id);
            }
        }
        if !pkg.license_tokens.is_empty() {
            let decl_id = spdx_id_string(
                &spdx_base_id,
                sep,
                "Relationship",
                &format!("{}{sep}hasDeclaredLicense", pkg.id),
            );
            let conc_id = spdx_id_string(
                &spdx_base_id,
                sep,
                "Relationship",
                &format!("{}{sep}hasConcludedLicense", pkg.id),
            );
            elems.push(decl_id.clone());
            doc_elements.push(decl_id);
            elems.push(conc_id.clone());
            doc_elements.push(conc_id);
        }

        sboms.push(SbomEntry {
            sbom_id,
            pkg_id: pkg_spdx_id,
            elements: elems,
        });
    }

    let mut relationships: Vec<SpdxRelationship> = Vec::new();
    for id in &order {
        let pkg = &cache[id];
        let pkg_spdx_id = spdx_id_string(&spdx_base_id, sep, "Package", &pkg.id);
        let lic_ids: Vec<String> = pkg
            .license_tokens
            .iter()
            .filter(|(k, _)| *k == LicenseTokenKind::Expression)
            .map(|(_, expr)| {
                spdx_id_string(
                    &spdx_base_id,
                    sep,
                    "simplelicensing_LicenseExpression",
                    expr,
                )
            })
            .collect();
        if !pkg.license_tokens.is_empty() {
            let decl_id = spdx_id_string(
                &spdx_base_id,
                sep,
                "Relationship",
                &format!("{}{sep}hasDeclaredLicense", pkg.id),
            );
            relationships.push(SpdxRelationship {
                kind: "Relationship",
                spdx_id: decl_id,
                from: pkg_spdx_id.clone(),
                to: lic_ids.clone(),
                relationship_type: "hasDeclaredLicense",
                scope: None,
            });
            let conc_id = spdx_id_string(
                &spdx_base_id,
                sep,
                "Relationship",
                &format!("{}{sep}hasConcludedLicense", pkg.id),
            );
            relationships.push(SpdxRelationship {
                kind: "Relationship",
                spdx_id: conc_id,
                from: pkg_spdx_id.clone(),
                to: lic_ids,
                relationship_type: "hasConcludedLicense",
                scope: None,
            });
        }
        for dep in &pkg.requires {
            if let Some(m) = cache.get(&dep.name) {
                let rel_name = format!("{}{sep}dependsOn{sep}{}", pkg.id, m.id);
                let rel_id = spdx_id_string(&spdx_base_id, sep, "Relationship", &rel_name);
                let target_pkg_id = spdx_id_string(&spdx_base_id, sep, "Package", &m.id);
                relationships.push(SpdxRelationship {
                    kind: "Relationship",
                    spdx_id: rel_id,
                    from: pkg_spdx_id.clone(),
                    to: vec![target_pkg_id],
                    relationship_type: "dependsOn",
                    scope: None,
                });
            }
        }
        for dep in &pkg.requires_private {
            if let Some(m) = cache.get(&dep.name) {
                let rel_name = format!("{}{sep}dependsOn{sep}{}", pkg.id, m.id);
                let rel_id = spdx_id_string(&spdx_base_id, sep, "Relationship", &rel_name);
                let target_pkg_id = spdx_id_string(&spdx_base_id, sep, "Package", &m.id);
                relationships.push(SpdxRelationship {
                    kind: "LifecycleScopedRelationship",
                    spdx_id: rel_id,
                    from: pkg_spdx_id.clone(),
                    to: vec![target_pkg_id],
                    relationship_type: "dependsOn",
                    scope: Some("development"),
                });
            }
        }
    }

    let mut doc_root_elements: Vec<String> = Vec::with_capacity(sboms.len());
    for s in &sboms {
        doc_root_elements.push(s.sbom_id.clone());
        doc_elements.push(s.sbom_id.clone());
        doc_elements.push(s.pkg_id.clone());
    }

    let mut out = String::new();
    out.push_str("{\n");
    json_push_kv(
        &mut out,
        1,
        "@context",
        "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
        true,
    );
    json_push_indent(&mut out, 1);
    out.push_str("\"@graph\": [\n");

    let push_obj_start = |out: &mut String| {
        json_push_indent(out, 2);
        out.push_str("{\n");
    };
    let push_obj_end = |out: &mut String, comma: bool| {
        json_push_indent(out, 2);
        out.push('}');
        if comma {
            out.push(',');
        }
        out.push('\n');
    };

    // 1. Agent
    push_obj_start(&mut out);
    json_push_kv(&mut out, 3, "type", "Agent", true);
    json_push_kv(&mut out, 3, "creationInfo", &creation_id, true);
    json_push_kv(&mut out, 3, "spdxId", &agent_spdx_id, true);
    json_push_kv(&mut out, 3, "name", &agent_name, false);
    push_obj_end(&mut out, true);

    // 2. Tool
    push_obj_start(&mut out);
    json_push_kv(&mut out, 3, "type", "Tool", true);
    json_push_kv(&mut out, 3, "creationInfo", &creation_id, true);
    json_push_kv(&mut out, 3, "spdxId", &tool_spdx_id, true);
    json_push_kv(&mut out, 3, "name", "spdxtool", false);
    push_obj_end(&mut out, true);

    // 3. CreationInfo
    push_obj_start(&mut out);
    json_push_kv(&mut out, 3, "type", "CreationInfo", true);
    json_push_kv(&mut out, 3, "@id", &creation_id, true);
    json_push_kv(&mut out, 3, "created", &created, true);
    json_push_str_array(&mut out, 3, "createdBy", &[agent_spdx_id.clone()], true);
    json_push_str_array(&mut out, 3, "createUsing", &[tool_spdx_id], true);
    json_push_kv(&mut out, 3, "specVersion", "3.0.1", false);
    push_obj_end(&mut out, true);

    // 4. Maintainers
    for (m_spdx, m_name) in &maintainers {
        push_obj_start(&mut out);
        json_push_kv(&mut out, 3, "type", "Agent", true);
        json_push_kv(&mut out, 3, "creationInfo", &creation_id, true);
        json_push_kv(&mut out, 3, "spdxId", m_spdx, true);
        json_push_kv(&mut out, 3, "name", m_name, false);
        push_obj_end(&mut out, true);
    }

    // 5. LicenseExpressions
    for (l_spdx, l_expr) in &licenses {
        push_obj_start(&mut out);
        json_push_kv(&mut out, 3, "type", "simplelicensing_LicenseExpression", true);
        json_push_kv(&mut out, 3, "creationInfo", &creation_id, true);
        json_push_kv(&mut out, 3, "spdxId", l_spdx, true);
        json_push_kv(&mut out, 3, "simplelicensing_licenseExpression", l_expr, false);
        push_obj_end(&mut out, true);
    }

    // 6. software_Sbom entries
    for s in &sboms {
        push_obj_start(&mut out);
        json_push_kv(&mut out, 3, "type", "software_Sbom", true);
        json_push_kv(&mut out, 3, "creationInfo", &creation_id, true);
        json_push_kv(&mut out, 3, "spdxId", &s.sbom_id, true);
        json_push_str_array(&mut out, 3, "software_sbomType", &[String::from("build")], true);
        json_push_str_array(&mut out, 3, "rootElement", &[s.pkg_id.clone()], true);
        json_push_str_array(&mut out, 3, "element", &s.elements, false);
        push_obj_end(&mut out, true);
    }

    // 7. software_Package entries
    for id in &order {
        let pkg = &cache[id];
        let pkg_spdx_id = spdx_id_string(&spdx_base_id, sep, "Package", &pkg.id);
        let copyright_text = if pkg.copyright.is_empty() {
            String::from("NOASSERTION")
        } else {
            pkg.copyright.join("\n")
        };
        push_obj_start(&mut out);
        json_push_kv(&mut out, 3, "type", "software_Package", true);
        json_push_kv(&mut out, 3, "creationInfo", &creation_id, true);
        json_push_kv(&mut out, 3, "spdxId", &pkg_spdx_id, true);
        json_push_kv(&mut out, 3, "name", &pkg.name, true);
        json_push_str_array(&mut out, 3, "originatedBy", &[agent_spdx_id.clone()], true);
        if let Some(ref m) = pkg.maintainer {
            let m_spdx = spdx_id_string(
                &spdx_base_id,
                sep,
                "Agent",
                &spdx_string_correction(m),
            );
            json_push_kv(&mut out, 3, "suppliedBy", &m_spdx, true);
        }
        json_push_kv(&mut out, 3, "software_copyrightText", &copyright_text, true);
        json_push_kv(
            &mut out,
            3,
            "software_homePage",
            pkg.url.as_deref().unwrap_or(""),
            true,
        );
        json_push_kv(
            &mut out,
            3,
            "software_downloadLocation",
            pkg.source.as_deref().unwrap_or(""),
            true,
        );
        json_push_kv(&mut out, 3, "software_packageVersion", &pkg.version, false);
        push_obj_end(&mut out, true);
    }

    // 8. Relationships
    for rel in &relationships {
        push_obj_start(&mut out);
        json_push_kv(&mut out, 3, "type", rel.kind, true);
        json_push_kv(&mut out, 3, "creationInfo", &creation_id, true);
        json_push_kv(&mut out, 3, "spdxId", &rel.spdx_id, true);
        json_push_kv(&mut out, 3, "from", &rel.from, true);
        json_push_str_array(&mut out, 3, "to", &rel.to, true);
        json_push_kv(
            &mut out,
            3,
            "relationshipType",
            rel.relationship_type,
            rel.scope.is_some(),
        );
        if let Some(scope) = rel.scope {
            json_push_kv(&mut out, 3, "scope", scope, false);
        }
        push_obj_end(&mut out, true);
    }

    // 9. SpdxDocument (always last)
    let doc_spdx_id = spdx_id_string(&spdx_base_id, sep, "spdxDocument", "1");
    push_obj_start(&mut out);
    json_push_kv(&mut out, 3, "type", "SpdxDocument", true);
    json_push_kv(&mut out, 3, "creationInfo", &creation_id, true);
    json_push_kv(&mut out, 3, "spdxId", &doc_spdx_id, true);
    json_push_str_array(&mut out, 3, "rootElement", &doc_root_elements, true);
    json_push_str_array(&mut out, 3, "element", &doc_elements, false);
    push_obj_end(&mut out, false);

    json_push_indent(&mut out, 1);
    out.push_str("]\n");
    out.push_str("}\n");

    finish_output(sys, prog, out_fd, out.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;
    use rustbox_sys::{
        BlkZoneInfo, FileKind, FileStat, FloppyParam, NetlinkRoute, RtcDateTime, RtcWkalm,
        SchedUclampAttr, StatFsInfo, SyncMode, SyncStep, TermiosState, TimeoutOutcome, UtsName,
        WatchdogDevInfo,
    };

    #[derive(Default)]
    struct FailDirSys {
        inner: MockSys,
    }

    impl Sys for FailDirSys {
        fn write_stdout(&mut self, data: &[u8]) -> Result<(), i32> { self.inner.write_stdout(data) }
        fn write_stderr(&mut self, data: &[u8]) -> Result<(), i32> { self.inner.write_stderr(data) }
        fn flush_stdout(&mut self) -> Result<(), i32> { self.inner.flush_stdout() }
        fn is_tty(&self, fd: i32) -> bool { self.inner.is_tty(fd) }
        fn tty_name(&self, fd: i32) -> Result<Vec<u8>, i32> { self.inner.tty_name(fd) }
        fn link(&mut self, o: &[u8], n: &[u8]) -> Result<(), i32> { self.inner.link(o, n) }
        fn unlink(&mut self, p: &[u8]) -> Result<(), i32> { self.inner.unlink(p) }
        fn read_file(&self, p: &[u8]) -> Result<Vec<u8>, i32> { self.inner.read_file(p) }
        fn geteuid(&self) -> u32 { self.inner.geteuid() }
        fn env_vars(&self) -> Vec<(Vec<u8>, Vec<u8>)> { self.inner.env_vars() }
        fn env_var(&self, name: &[u8]) -> Option<Vec<u8>> { self.inner.env_var(name) }
        fn uname(&self) -> Result<UtsName, i32> { self.inner.uname() }
        fn sethostname(&mut self, name: &[u8]) -> Result<(), i32> { self.inner.sethostname(name) }
        fn get_niceness(&self) -> Result<i32, i32> { self.inner.get_niceness() }
        fn set_niceness(&mut self, v: i32) -> Result<(), i32> { self.inner.set_niceness(v) }
        fn execvp(&mut self, f: &[u8], a: &[&[u8]]) -> i32 { self.inner.execvp(f, a) }
        fn nproc(&self, all: bool) -> usize { self.inner.nproc(all) }
        fn readlink(&self, p: &[u8]) -> Result<Vec<u8>, i32> { self.inner.readlink(p) }
        fn lstat_kind(&self, p: &[u8]) -> Result<FileKind, i32> { self.inner.lstat_kind(p) }
        fn getcwd(&self) -> Result<Vec<u8>, i32> { self.inner.getcwd() }
        fn nanosleep(&self, s: u64, n: u32) -> Result<(), i32> { self.inner.nanosleep(s, n) }
        fn sync_all(&mut self) { self.inner.sync_all() }
        fn sync_file(&mut self, p: &[u8], m: SyncMode) -> Result<(), (SyncStep, i32)> { self.inner.sync_file(p, m) }
        fn clock_realtime_sec(&self) -> Result<i64, i32> { self.inner.clock_realtime_sec() }
        fn process_exists(&self, pid: i32) -> bool { self.inner.process_exists(pid) }
        fn get_umask(&mut self) -> u32 { self.inner.get_umask() }
        fn mkfifo(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.inner.mkfifo(p, m) }
        fn mknod(&mut self, p: &[u8], km: u32, d: u64) -> Result<(), i32> { self.inner.mknod(p, km, d) }
        fn lchmod(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.inner.lchmod(p, m) }
        fn read_stdin(&mut self, b: &mut [u8]) -> Result<usize, i32> { self.inner.read_stdin(b) }
        fn stat(&self, p: &[u8], f: bool) -> Result<FileStat, i32> { self.inner.stat(p, f) }
        fn statfs_namelen(&self, p: &[u8]) -> Result<usize, i32> { self.inner.statfs_namelen(p) }
        fn getuid(&self) -> u32 { self.inner.getuid() }
        fn getgid(&self) -> u32 { self.inner.getgid() }
        fn getegid(&self) -> u32 { self.inner.getegid() }
        fn getgroups(&self) -> Result<Vec<u32>, i32> { self.inner.getgroups() }
        fn getrandom(&mut self, b: &mut [u8]) -> Result<(), i32> { self.inner.getrandom(b) }
        fn create_file_excl(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.inner.create_file_excl(p, m) }
        fn mkdir(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.inner.mkdir(p, m) }
        fn rmdir(&mut self, p: &[u8]) -> Result<(), i32> { self.inner.rmdir(p) }
        fn open_truncate_target(&mut self, p: &[u8], nc: bool) -> Result<i32, i32> { self.inner.open_truncate_target(p, nc) }
        fn fstat_fd(&self, fd: i32) -> Result<FileStat, i32> { self.inner.fstat_fd(fd) }
        fn lseek_end(&self, fd: i32) -> Result<i64, i32> { self.inner.lseek_end(fd) }
        fn ftruncate_fd(&mut self, fd: i32, s: i64) -> Result<(), i32> { self.inner.ftruncate_fd(fd, s) }
        fn close_fd(&mut self, fd: i32) -> Result<(), i32> { self.inner.close_fd(fd) }
        fn execvp_with_env(&mut self, f: &[u8], a: &[&[u8]], e: &[(&[u8], &[u8])]) -> i32 { self.inner.execvp_with_env(f, a, e) }
        fn kill_signal(&mut self, pid: i32, sig: i32) -> Result<(), i32> { self.inner.kill_signal(pid, sig) }
        fn ignore_signal(&mut self, sig: i32) { self.inner.ignore_signal(sig) }
        fn open_file_read(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_file_read(p) }
        fn read_fd(&mut self, fd: i32, b: &mut [u8]) -> Result<usize, i32> { self.inner.read_fd(fd, b) }
        fn open_write_target(&mut self, path: &[u8], append: bool) -> Result<i32, i32> {
            if path.starts_with(b"/nonexistent-dir/") {
                return Err(2);
            }
            self.inner.open_write_target(path, append)
        }
        fn write_fd(&mut self, fd: i32, data: &[u8]) -> Result<(), i32> { self.inner.write_fd(fd, data) }
        fn utimensat_path(&mut self, fd: Option<i32>, p: Option<&[u8]>, t: Option<[(i64, i64); 2]>, nd: bool) -> Result<(), i32> {
            self.inner.utimensat_path(fd, p, t, nd)
        }
        fn clock_realtime_timespec(&self) -> Result<(i64, i64), i32> { self.inner.clock_realtime_timespec() }
        fn clock_boottime_timespec(&self) -> Result<(i64, i64), i32> { self.inner.clock_boottime_timespec() }
        fn chroot_dir(&mut self, p: &[u8]) -> Result<(), i32> { self.inner.chroot_dir(p) }
        fn chdir(&mut self, p: &[u8]) -> Result<(), i32> { self.inner.chdir(p) }
        fn setuid(&mut self, u: u32) -> Result<(), i32> { self.inner.setuid(u) }
        fn setgid(&mut self, g: u32) -> Result<(), i32> { self.inner.setgid(g) }
        fn setgroups(&mut self, g: &[u32]) -> Result<(), i32> { self.inner.setgroups(g) }
        fn lseek_cur(&self, fd: i32) -> Result<i64, i32> { self.inner.lseek_cur(fd) }
        fn lseek_set(&self, fd: i32, off: i64) -> Result<i64, i32> { self.inner.lseek_set(fd, off) }
        fn stdout_is_append(&self) -> bool { self.inner.stdout_is_append() }
        fn run_with_timeout(&mut self, cmd: &[u8], argv: &[&[u8]], timeout: Option<(u64, u32)>, kill_after: Option<(u64, u32)>, term_signal: i32, foreground: bool, v1: Option<&[u8]>, v2: Option<&[u8]>) -> TimeoutOutcome {
            self.inner.run_with_timeout(cmd, argv, timeout, kill_after, term_signal, foreground, v1, v2)
        }
        fn linkat_follow(&mut self, o: &[u8], n: &[u8], f: bool) -> Result<(), i32> { self.inner.linkat_follow(o, n, f) }
        fn symlink(&mut self, t: &[u8], l: &[u8]) -> Result<(), i32> { self.inner.symlink(t, l) }
        fn rename_noreplace(&mut self, o: &[u8], n: &[u8], nr: bool) -> Result<(), i32> { self.inner.rename_noreplace(o, n, nr) }
        fn euidaccess(&self, p: &[u8], m: u32) -> Result<(), i32> { self.inner.euidaccess(p, m) }
        fn read_dir(&self, p: &[u8]) -> Result<Vec<(Vec<u8>, u8)>, i32> { self.inner.read_dir(p) }
        fn open_shred_write(&mut self, p: &[u8], f: bool) -> Result<i32, i32> { self.inner.open_shred_write(p, f) }
        fn open_dir_readonly(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_dir_readonly(p) }
        fn fsync_fd(&mut self, fd: i32, d: bool) -> Result<(), i32> { self.inner.fsync_fd(fd, d) }
        fn statfs_info(&self, p: &[u8]) -> Result<StatFsInfo, i32> { self.inner.statfs_info(p) }
        fn chmod_path(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.inner.chmod_path(p, m) }
        fn open_dd_output(&mut self, p: &[u8], c: bool, e: bool, t: bool, a: bool) -> Result<i32, i32> { self.inner.open_dd_output(p, c, e, t, a) }
        fn run_filter_pipe(&mut self, sc: &[u8], fe: &[u8], i: &[u8]) -> Result<i32, i32> { self.inner.run_filter_pipe(sc, fe, i) }
        fn chown_path(&mut self, p: &[u8], u: Option<u32>, g: Option<u32>, d: bool) -> Result<(), i32> { self.inner.chown_path(p, u, g, d) }
        fn open_nohup_out(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_nohup_out(p) }
        fn dup2_fd(&mut self, o: i32, n: i32) -> Result<(), i32> { self.inner.dup2_fd(o, n) }
        fn cpu_avx_support(&self) -> (bool, bool) { self.inner.cpu_avx_support() }
        fn rename_exchange(&mut self, o: &[u8], n: &[u8]) -> Result<(), i32> { self.inner.rename_exchange(o, n) }
        fn open_create_mode(&mut self, p: &[u8], m: u32, t: bool, e: bool) -> Result<i32, i32> { self.inner.open_create_mode(p, m, t, e) }
        fn execvp_env_full(&mut self, f: &[u8], a: &[&[u8]], e: &[(&[u8], &[u8])], d: &[i32], i: &[i32], b: &[i32]) -> i32 { self.inner.execvp_env_full(f, a, e, d, i, b) }
        fn tcgetattr_fd(&self, fd: i32) -> Result<TermiosState, i32> { self.inner.tcgetattr_fd(fd) }
        fn tcsetattr_fd(&mut self, fd: i32, d: bool, s: &TermiosState) -> Result<(), i32> { self.inner.tcsetattr_fd(fd, d, s) }
        fn tiocgwinsz_fd(&self, fd: i32) -> Result<(u16, u16), i32> { self.inner.tiocgwinsz_fd(fd) }
        fn tiocswinsz_fd(&mut self, fd: i32, r: u16, c: u16) -> Result<(), i32> { self.inner.tiocswinsz_fd(fd, r, c) }
        fn fadvise_fd(&mut self, fd: i32, o: i64, l: i64, a: i32) -> Result<(), i32> { self.inner.fadvise_fd(fd, o, l, a) }
        fn reboot_cad(&mut self, h: bool) -> Result<(), i32> { self.inner.reboot_cad(h) }
        fn setpgid_self(&mut self, f: bool) -> Result<(), (&'static [u8], i32)> { self.inner.setpgid_self(f) }
        fn setsid_exec(&mut self, ff: bool, wc: bool, ct: bool, f: &[u8], a: &[&[u8]]) -> Result<i32, (&'static [u8], i32)> { self.inner.setsid_exec(ff, wc, ct, f, a) }
        fn open_file_rdwr(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_file_rdwr(p) }
        fn pread_fd(&mut self, fd: i32, b: &mut [u8], o: i64) -> Result<usize, i32> { self.inner.pread_fd(fd, b, o) }
        fn fchmod_fd(&mut self, fd: i32, m: u32) -> Result<(), i32> { self.inner.fchmod_fd(fd, m) }
        fn pivot_root_paths(&mut self, nr: &[u8], po: &[u8]) -> Result<(), i32> { self.inner.pivot_root_paths(nr, po) }
        fn blkpg_part(&mut self, fd: i32, op: i32, pno: i32, sb: i64, lb: i64) -> Result<(), i32> { self.inner.blkpg_part(fd, op, pno, sb, lb) }
        fn fsfreeze_fd(&mut self, fd: i32, fr: bool) -> Result<(), i32> { self.inner.fsfreeze_fd(fd, fr) }
        fn getpriority_who(&self, w: i32, who: u32) -> Result<i32, i32> { self.inner.getpriority_who(w, who) }
        fn setpriority_who(&mut self, w: i32, who: u32, p: i32) -> Result<(), i32> { self.inner.setpriority_who(w, who, p) }
        fn ioprio_get(&self, w: i32, who: i32) -> Result<i32, i32> { self.inner.ioprio_get(w, who) }
        fn ioprio_set(&mut self, w: i32, who: i32, ip: i32) -> Result<(), i32> { self.inner.ioprio_set(w, who, ip) }
        fn copy_file_range_fd(&mut self, fi: i32, oi: &mut i64, fo: i32, oo: &mut i64, l: usize) -> Result<usize, i32> { self.inner.copy_file_range_fd(fi, oi, fo, oo, l) }
        fn mount_move(&mut self, s: &[u8], t: &[u8]) -> Result<(), i32> { self.inner.mount_move(s, t) }
        fn umount_flags(&mut self, t: &[u8], f: i32) -> Result<(), i32> { self.inner.umount_flags(t, f) }
        fn cleanup_old_root_if_initramfs(&mut self, cfd: i32) -> Result<(), i32> { self.inner.cleanup_old_root_if_initramfs(cfd) }
        fn execv_direct(&mut self, f: &[u8], a: &[&[u8]]) -> i32 { self.inner.execv_direct(f, a) }
        fn access_exec(&self, p: &[u8]) -> Result<(), i32> { self.inner.access_exec(p) }
        fn raw_ioctl(&mut self, fd: i32, s: bool, rm: i32, bm: u64, bn: u64) -> Result<(u64, u64), i32> { self.inner.raw_ioctl(fd, s, rm, bm, bn) }
        fn floppy_get_prm(&self, fd: i32) -> Result<FloppyParam, i32> { self.inner.floppy_get_prm(fd) }
        fn floppy_format_beg_end(&mut self, fd: i32, b: bool) -> Result<(), i32> { self.inner.floppy_format_beg_end(fd, b) }
        fn floppy_format_track(&mut self, fd: i32, h: u32, t: u32) -> Result<(), i32> { self.inner.floppy_format_track(fd, h, t) }
        fn getpid(&self) -> i32 { self.inner.getpid() }
        fn sched_getaffinity_bytes(&self, p: i32, m: &mut [u8]) -> Result<usize, i32> { self.inner.sched_getaffinity_bytes(p, m) }
        fn sched_setaffinity_bytes(&mut self, p: i32, m: &[u8]) -> Result<(), i32> { self.inner.sched_setaffinity_bytes(p, m) }
        fn sched_getattr_pid(&self, p: i32) -> Result<SchedUclampAttr, i32> { self.inner.sched_getattr_pid(p) }
        fn sched_setattr_pid(&mut self, p: i32, a: &SchedUclampAttr) -> Result<(), i32> { self.inner.sched_setattr_pid(p, a) }
        fn pidfd_open_pid(&self, p: i32) -> Result<i32, i32> { self.inner.pidfd_open_pid(p) }
        fn fstatfs_type(&self, fd: i32) -> Result<u64, i32> { self.inner.fstatfs_type(fd) }
        fn pidfd_ns_ioctl(&self, pfd: i32, c: u64) -> Result<i32, i32> { self.inner.pidfd_ns_ioctl(pfd, c) }
        fn timerfd_open_monotonic(&mut self, s: i64, n: i64) -> Result<i32, (&'static [u8], i32)> { self.inner.timerfd_open_monotonic(s, n) }
        fn epoll_create_cloexec(&mut self) -> Result<i32, i32> { self.inner.epoll_create_cloexec() }
        fn epoll_add_in(&mut self, e: i32, fd: i32, t: u64) -> Result<(), i32> { self.inner.epoll_add_in(e, fd, t) }
        fn epoll_del_fd(&mut self, e: i32, fd: i32) -> Result<(), i32> { self.inner.epoll_del_fd(e, fd) }
        fn epoll_wait_one(&mut self, e: i32) -> Result<u64, i32> { self.inner.epoll_wait_one(e) }
        fn sysv_shmget(&mut self, k: i32, s: usize, f: i32) -> Result<i32, i32> { self.inner.sysv_shmget(k, s, f) }
        fn sysv_msgget(&mut self, k: i32, f: i32) -> Result<i32, i32> { self.inner.sysv_msgget(k, f) }
        fn sysv_semget(&mut self, k: i32, n: i32, f: i32) -> Result<i32, i32> { self.inner.sysv_semget(k, n, f) }
        fn posix_mq_create(&mut self, n: &[u8], m: u32) -> Result<(), i32> { self.inner.posix_mq_create(n, m) }
        fn swapoff_path(&mut self, p: &[u8]) -> Result<(), i32> { self.inner.swapoff_path(p) }
        fn fcntl_pipe_getsz(&self, fd: i32) -> Result<i32, i32> { self.inner.fcntl_pipe_getsz(fd) }
        fn fcntl_pipe_setsz(&mut self, fd: i32, s: i32) -> Result<i32, i32> { self.inner.fcntl_pipe_setsz(fd, s) }
        fn ioctl_fionread(&self, fd: i32) -> Result<i32, i32> { self.inner.ioctl_fionread(fd) }
        fn open_blkdiscard_fd(&mut self, p: &[u8], f: bool) -> Result<i32, i32> { self.inner.open_blkdiscard_fd(p, f) }
        fn blkdev_geometry(&self, fd: i32) -> Result<(u64, i32), (&'static [u8], i32)> { self.inner.blkdev_geometry(fd) }
        fn blkdev_discard_range(&mut self, fd: i32, a: u8, s: u64, l: u64) -> Result<(), i32> { self.inner.blkdev_discard_range(fd, a, s, l) }
        fn open_tunelp_fd(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_tunelp_fd(p) }
        fn ioctl_int_out(&self, fd: i32, r: u64, i: i32) -> Result<(i32, i32), i32> { self.inner.ioctl_int_out(fd, r, i) }
        fn ioctl_val(&mut self, fd: i32, r: u64, v: i64) -> Result<i32, i32> { self.inner.ioctl_val(fd, r, v) }
        fn faccessat_nofollow(&self, p: &[u8]) -> Result<(), i32> { self.inner.faccessat_nofollow(p) }
        fn acquire_pwd_lock(&mut self) -> Result<i32, i32> { self.inner.acquire_pwd_lock() }
        fn run_editor_wait(&mut self, ed: &[u8], a0: &[u8], fa: &[u8]) -> Result<i32, i32> { self.inner.run_editor_wait(ed, a0, fa) }
        fn run_pty_replay(&mut self, s: &[u8], c: Option<&[u8]>, e: bool, st: &[(u64, u32, Vec<u8>)]) -> Result<i32, (&'static [u8], i32)> { self.inner.run_pty_replay(s, c, e, st) }
        fn prctl_sched_core(&mut self, c: i32, p: i32, s: i32) -> Result<u64, i32> { self.inner.prctl_sched_core(c, p, s) }
        fn open_wr_only_existing(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_wr_only_existing(p) }
        fn open_tty_wr_nonblock(&mut self, p: &[u8]) -> Result<i32, i32> { self.inner.open_tty_wr_nonblock(p) }
        fn read_zcat_file(&mut self, p: &[u8]) -> Result<Vec<u8>, i32> { self.inner.read_zcat_file(p) }
        fn set_stdin_nonblock(&mut self, e: bool, r: Option<i32>) -> Result<i32, i32> { self.inner.set_stdin_nonblock(e, r) }
        fn blkpr_ioctl(&mut self, fd: i32, cid: u8, key: u64, ok: u64, pt: u32, fl: u32) -> Result<i32, i32> { self.inner.blkpr_ioctl(fd, cid, key, ok, pt, fl) }
        fn ldattach_run(&mut self, dev: &[u8], ldisc: i32, speed: i32, bits: u8, parity: u8, stop: u8, set_iflag: u32, clr_iflag: u32, intro: Option<&[u8]>, pause_secs: u32, gsm_mtu: u32, debug: bool, prog_name: &[u8]) -> Result<(), (u8, i32)> {
            self.inner.ldattach_run(dev, ldisc, speed, bits, parity, stop, set_iflag, clr_iflag, intro, pause_secs, gsm_mtu, debug, prog_name)
        }
        fn open_ro_flags(&mut self, p: &[u8], nb: bool) -> Result<i32, i32> { self.inner.open_ro_flags(p, nb) }
        fn blockdev_ioctl_typed(&mut self, fd: i32, ioc: u64, k: u8, iv: i64, np: bool) -> Result<u64, i32> { self.inner.blockdev_ioctl_typed(fd, ioc, k, iv, np) }
        fn blkdev_get_size_bytes(&self, fd: i32) -> Result<u64, i32> { self.inner.blkdev_get_size_bytes(fd) }
        fn open_flock_file(&mut self, p: &[u8], mk: u8) -> Result<(i32, u8), i32> { self.inner.open_flock_file(p, mk) }
        fn acquire_file_lock(&mut self, fd: i32, u: bool, op: i32, nb: bool, st: i64, l: i64, t: Option<(i64, i64)>) -> Result<(), i32> {
            self.inner.acquire_file_lock(fd, u, op, nb, st, l, t)
        }
        fn fork_exec_wait_flock(&mut self, cfd: Option<i32>, c: &[u8], a: &[&[u8]], pn: &[u8]) -> Result<i32, i32> { self.inner.fork_exec_wait_flock(cfd, c, a, pn) }
        fn page_size(&self) -> usize { self.inner.page_size() }
        fn open_fallocate_file(&mut self, p: &[u8], c: bool) -> Result<i32, i32> { self.inner.open_fallocate_file(p, c) }
        fn fallocate_fd(&mut self, fd: i32, m: i32, o: i64, l: i64, pm: bool) -> Result<(), i32> { self.inner.fallocate_fd(fd, m, o, l, pm) }
        fn lseek_whence(&self, fd: i32, o: i64, w: i32) -> Result<i64, i32> { self.inner.lseek_whence(fd, o, w) }
        fn cachestat_fd(&self, fd: i32) -> Result<[u64; 5], i32> { self.inner.cachestat_fd(fd) }
        fn mincore_resident_pages(&self, fd: i32, fs: u64, ps: usize) -> Result<u64, (u8, i32)> { self.inner.mincore_resident_pages(fd, fs, ps) }
        fn sched_get_prio_range(&self, p: i32) -> Result<(i32, i32), i32> { self.inner.sched_get_prio_range(p) }
        fn sched_getscheduler_pid(&self, p: i32) -> Result<(i32, i32), (u8, i32)> { self.inner.sched_getscheduler_pid(p) }
        fn sched_setscheduler_pid(&mut self, p: i32, pol: i32, pr: i32) -> Result<(), i32> { self.inner.sched_setscheduler_pid(p, pol, pr) }
        fn open_rfkill(&mut self, r: bool, nb: bool) -> Result<i32, (u8, i32)> { self.inner.open_rfkill(r, nb) }
        fn personality_syscall(&mut self, p: u64) -> Result<i32, i32> { self.inner.personality_syscall(p) }
        fn open_blkzone_dev(&mut self, p: &[u8], w: bool, e: bool) -> Result<i32, i32> { self.inner.open_blkzone_dev(p, w, e) }
        fn blkzone_report_ioctl(&self, fd: i32, s: u64, n: u32) -> Result<Vec<BlkZoneInfo>, i32> { self.inner.blkzone_report_ioctl(fd, s, n) }
        fn blkzone_range_ioctl(&mut self, fd: i32, oc: u8, s: u64, n: u64) -> Result<(), i32> { self.inner.blkzone_range_ioctl(fd, oc, s, n) }
        fn sysv_ipc_rmid(&mut self, k: u8, id: i32) -> Result<(), i32> { self.inner.sysv_ipc_rmid(k, id) }
        fn sysv_ipc_maxid(&self, k: u8) -> Result<i32, i32> { self.inner.sysv_ipc_maxid(k) }
        fn sysv_ipc_stat_id(&self, k: u8, idx: i32) -> Result<(i32, i32), i32> { self.inner.sysv_ipc_stat_id(k, idx) }
        fn posix_ipc_unlink(&mut self, k: u8, n: &[u8]) -> Result<(), i32> { self.inner.posix_ipc_unlink(k, n) }
        fn fitrim_ioctl(&mut self, fd: i32, s: u64, l: u64, m: u64) -> Result<u64, i32> { self.inner.fitrim_ioctl(fd, s, l, m) }
        fn prlimit64_call(&mut self, p: i32, r: i32, nl: Option<(u64, u64)>) -> Result<(u64, u64), i32> { self.inner.prlimit64_call(p, r, nl) }
        fn rtc_read_time(&self, fd: i32) -> Result<RtcDateTime, i32> { self.inner.rtc_read_time(fd) }
        fn rtc_wkalm_rd(&self, fd: i32) -> Result<RtcWkalm, i32> { self.inner.rtc_wkalm_rd(fd) }
        fn rtc_wkalm_set(&mut self, fd: i32, e: bool, dt: &RtcDateTime) -> Result<(), i32> { self.inner.rtc_wkalm_set(fd, e, dt) }
        fn rtc_alarm_set(&mut self, fd: i32, dt: &RtcDateTime, ao: bool) -> Result<(), i32> { self.inner.rtc_alarm_set(fd, dt, ao) }
        fn wdctl_read_info(&self, fd: i32) -> Result<WatchdogDevInfo, (&'static [u8], i32)> { self.inner.wdctl_read_info(fd) }
        fn wdctl_set_timeout(&mut self, fd: i32, t: i32) -> Result<i32, i32> { self.inner.wdctl_set_timeout(fd, t) }
        fn wdctl_set_pretimeout(&mut self, fd: i32, pt: i32) -> Result<i32, i32> { self.inner.wdctl_set_pretimeout(fd, pt) }
        fn wdctl_set_options(&mut self, fd: i32, fl: i32) -> Result<(), i32> { self.inner.wdctl_set_options(fd, fl) }
        fn wdctl_keepalive(&mut self, fd: i32) -> Result<(), i32> { self.inner.wdctl_keepalive(fd) }
        fn kill_sigqueue(&mut self, p: i32, s: i32, v: i32) -> Result<(), i32> { self.inner.kill_sigqueue(p, s, v) }
        fn pidfd_send_sig(&mut self, pfd: i32, s: i32, v: Option<i32>) -> Result<(), i32> { self.inner.pidfd_send_sig(pfd, s, v) }
        fn enosys_environ_addr(&self) -> u64 { self.inner.enosys_environ_addr() }
        fn enosys_exec(&mut self, b: &[u8], f: &[u8], a: &[&[u8]]) -> (u8, i32) { self.inner.enosys_exec(b, f, a) }
        fn sysv_ipc_ctl_buf(&self, k: u8, id: i32, cmd: i32) -> Result<(i32, [u8; 256]), i32> { self.inner.sysv_ipc_ctl_buf(k, id, cmd) }
        fn clock_gettime_id(&self, cid: i32) -> Result<(i64, i64), i32> { self.inner.clock_gettime_id(cid) }
        fn clock_getres_id(&self, cid: i32) -> Result<(i64, i64), i32> { self.inner.clock_getres_id(cid) }
        fn unix_stream_call_uuidd(&mut self, sp: &[u8], r: &[u8], mr: usize) -> Result<Vec<u8>, (&'static [u8], i32)> { self.inner.unix_stream_call_uuidd(sp, r, mr) }
        fn tioclinux_ioctl(&mut self, fd: i32, arg: &mut [u8]) -> Result<i32, i32> { self.inner.tioclinux_ioctl(fd, arg) }
        fn klogctl_call(&mut self, st: i32, l: i32) -> Result<i32, i32> { self.inner.klogctl_call(st, l) }
        fn unix_socket_connect(&mut self, sp: &[u8], sm: u8) -> Result<i32, i32> { self.inner.unix_socket_connect(sp, sm) }
        fn setns_fd(&mut self, fd: i32, ns: i32) -> Result<(), i32> { self.inner.setns_fd(fd, ns) }
        fn fchdir_fd(&mut self, fd: i32) -> Result<(), i32> { self.inner.fchdir_fd(fd) }
        fn fork_exec_wait_ns(&mut self, f: &[u8], a: &[&[u8]], e: Option<&[(&[u8], &[u8])]>) -> Result<i32, (u8, i32)> { self.inner.fork_exec_wait_ns(f, a, e) }
        fn prctl_op(&mut self, o: i32, a2: u64, a3: u64, a4: u64, a5: u64) -> Result<i32, i32> { self.inner.prctl_op(o, a2, a3, a4, a5) }
        fn prctl_get_pdeathsig(&self) -> Result<i32, i32> { self.inner.prctl_get_pdeathsig() }
        fn getresuid_ids(&self) -> Result<(u32, u32, u32), i32> { self.inner.getresuid_ids() }
        fn getresgid_ids(&self) -> Result<(u32, u32, u32), i32> { self.inner.getresgid_ids() }
        fn setresuid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> { self.inner.setresuid_ids(r, e, s) }
        fn setresgid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> { self.inner.setresgid_ids(r, e, s) }
        fn capget_v3(&self, p: i32) -> Result<[(u32, u32, u32); 2], i32> { self.inner.capget_v3(p) }
        fn capset_v3(&mut self, d: [(u32, u32, u32); 2]) -> Result<(), i32> { self.inner.capset_v3(d) }
        fn mount_fs(&mut self, s: Option<&[u8]>, t: &[u8], ft: Option<&[u8]>, fl: u64, d: Option<&[u8]>) -> Result<(), i32> { self.inner.mount_fs(s, t, ft, fl, d) }
        fn klogctl_read_buf(&mut self, st: i32, b: &mut [u8]) -> Result<usize, i32> { self.inner.klogctl_read_buf(st, b) }
        fn swapon_path(&mut self, p: &[u8], sf: i32) -> Result<(), i32> { self.inner.swapon_path(p, sf) }
        fn unshare_flags(&mut self, f: i32) -> Result<(), i32> { self.inner.unshare_flags(f) }
        fn run_pty_script(&mut self, s: &[u8], c: Option<&[u8]>, ea: Option<&[&[u8]]>, e: bool, ofd: Option<i32>, mb: Option<u64>, fl: bool) -> Result<(i32, bool), (&'static [u8], i32)> {
            self.inner.run_pty_script(s, c, ea, e, ofd, mb, fl)
        }
        fn xattr_list(&self, p: &[u8], fs: bool) -> Result<Vec<Vec<u8>>, i32> { self.inner.xattr_list(p, fs) }
        fn xattr_get(&self, p: &[u8], n: &[u8], fs: bool) -> Result<Vec<u8>, i32> { self.inner.xattr_get(p, n, fs) }
        fn xattr_set(&mut self, p: &[u8], n: &[u8], v: &[u8], fl: i32, fs: bool) -> Result<(), i32> { self.inner.xattr_set(p, n, v, fl, fs) }
        fn xattr_remove(&mut self, p: &[u8], n: &[u8], fs: bool) -> Result<(), i32> { self.inner.xattr_remove(p, n, fs) }
        fn netlink_dump_routes(&self, f: u8) -> Result<Vec<NetlinkRoute>, i32> { self.inner.netlink_dump_routes(f) }
        fn fork_exec_capture(&mut self, f: &[u8], a: &[&[u8]], e: &[(&[u8], &[u8])], cs: bool, ss: bool) -> Result<(i32, Vec<u8>), i32> {
            self.inner.fork_exec_capture(f, a, e, cs, ss)
        }
    }

    fn seed_sbom_fixtures(sys: &mut FailDirSys) {
        sys.inner.env.push((b"PKG_CONFIG_PATH".to_vec(), b"/sbom".to_vec()));
        sys.inner.files.insert(
            b"/sbom/test3.pc".to_vec(),
            b"Name: test3\n\
Description: Test package 3\n\
URL: https://github.com/pkgconf/pkgconf/\n\
Version: 3.0.0\n\
License: BSD-4-Clause\n\
Copyright: Test3 copyright text\n\
Source: https://github.com/pkgconf/pkgconf/archive/refs/tags/pkgconf-2.5.1.tar.gz\n\
\n\
Maintainer: Test3 Maintainer\n"
                .to_vec(),
        );
        sys.inner.files.insert(
            b"/sbom/test2.pc".to_vec(),
            b"Name: test2\n\
Description: Test package 2\n\
URL: https://github.com/pkgconf/pkgconf/\n\
Version: 2.0.0\n\
Requires: test3\n\
License: BSD-2-Clause\n\
Source: https://github.com/pkgconf/pkgconf/archive/refs/tags/pkgconf-2.5.1.tar.gz\n\
Maintainer: Test2 Maintainer\n"
                .to_vec(),
        );
        sys.inner.files.insert(
            b"/sbom/priv-parent.pc".to_vec(),
            b"Name: priv-parent\n\
Description: Package with a private dependency\n\
URL: https://example.com/priv-parent\n\
Version: 1.0.0\n\
License: MIT\n\
Requires.private: priv-child\n\
Maintainer: Privparent Maintainer\n"
                .to_vec(),
        );
        sys.inner.files.insert(
            b"/sbom/priv-child.pc".to_vec(),
            b"Name: priv-child\n\
Description: Private dependency child\n\
URL: https://example.com/priv-child\n\
Version: 1.0.0\n\
License: MIT\n\
Maintainer: Privchild Maintainer\n"
                .to_vec(),
        );
        sys.inner.files.insert(
            b"/sbom/meta_package.pc".to_vec(),
            b"Name: meta_package\n\
Description: Meta package to test  SBOM creation\n\
URL: https://github.com/pkgconf/pkgconf\n\
Version: 1.0.0\n\
Requires: test1 \\\n  test2 \\\n  test3\n\
Source: https://github.com/pkgconf/pkgconf/archive/refs/tags/pkgconf-2.5.1.tar.gz\n\
License: BSD-2-Clause\n\
Maintainer: Meta Maintainer\n"
                .to_vec(),
        );
        sys.inner.files.insert(
            b"/sbom/test1.pc".to_vec(),
            b"Name: test1\n\
Description: Test package 1\n\
Version: 1.0.0\n\
License: BSD-1-Clause\n\
Copyright: Test1 copyright text\n\
Requires: test1\n\
Maintainer: Test1 Maintainer\n"
                .to_vec(),
        );
        sys.inner.files.insert(
            b"/sbom/variable-test1.pc".to_vec(),
            b"Name: variable-test1\n\
Description: Variable test 1\n\
URL: https://github.com/pkgconf/pkgconf/releases/\n\
Version: ${VERSION_VARIABLE_TEST}\n\
License: BSD-2-Clause\n\
Source: https://github.com/pkgconf/pkgconf/archive/refs/tags/pkgconf-2.5.1.tar.gz\n\
Maintainer: Variabletest1 Maintainer\n"
                .to_vec(),
        );
    }

    #[test]
    fn bomtool_basic_and_bad_output() {
        let mut sys = FailDirSys::default();
        seed_sbom_fixtures(&mut sys);
        let rc = run_bomtool(
            b"bomtool",
            &[b"--creation-time=test", b"test3"],
            &mut sys,
        );
        assert_eq!(rc, 0);
        let expected = "\
SPDXVersion: SPDX-2.2
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT
DocumentName: SBOM-SPDX-test3C403.0.0
DocumentNamespace: https://spdx.org/spdxdocs/bomtool
Creator: Tool: bomtool
Created: test


##### Package: test3@3.0.0

PackageName: test3@3.0.0
SPDXID: SPDXRef-Package-test3C403.0.0
PackageVersion: 3.0.0
PackageSupplier: Person: Test3 Maintainer
PackageHomePage: https://github.com/pkgconf/pkgconf/
PackageLicenseDeclared: BSD-4-Clause
PackageLicenseConcluded: NOASSERTION
PackageCopyrightText: <text>Test3 copyright text</text>
PackageSummary: <text>Test package 3</text>
PackageDownloadLocation: https://github.com/pkgconf/pkgconf/archive/refs/tags/pkgconf-2.5.1.tar.gz


Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-Package-test3C403.0.0
";
        assert_eq!(String::from_utf8_lossy(&sys.inner.stdout), expected);

        let mut out_sys = FailDirSys::default();
        seed_sbom_fixtures(&mut out_sys);
        assert_eq!(
            run_bomtool(
                b"bomtool",
                &[b"--creation-time=test", b"--output", b"/tmp/out.spdx", b"test3"],
                &mut out_sys
            ),
            0
        );
        assert_eq!(
            String::from_utf8_lossy(out_sys.inner.files.get(b"/tmp/out.spdx".as_slice()).unwrap()),
            expected
        );

        let mut bad_sys = FailDirSys::default();
        seed_sbom_fixtures(&mut bad_sys);
        let rc_bad = run_bomtool(
            b"bomtool",
            &[b"--output", b"/nonexistent-dir/out.txt", b"test3"],
            &mut bad_sys,
        );
        assert_eq!(rc_bad, 1);
        assert!(!bad_sys.inner.stderr.is_empty());

        let mut miss_sys = FailDirSys::default();
        seed_sbom_fixtures(&mut miss_sys);
        assert_eq!(run_bomtool(b"bomtool", &[b"no-such-pkg"], &mut miss_sys), 1);

        let mut epoch_sys = FailDirSys::default();
        seed_sbom_fixtures(&mut epoch_sys);
        epoch_sys.inner.env.push((b"SOURCE_DATE_EPOCH".to_vec(), b"1234567890".to_vec()));
        assert_eq!(run_bomtool(b"bomtool", &[b"test3"], &mut epoch_sys), 0);
        assert!(String::from_utf8_lossy(&epoch_sys.inner.stdout).contains("Created: 2009-02-13T23:31:30Z"));
    }

    #[test]
    fn pccritic_scoring_and_validation() {
        let mut sys = FailDirSys::default();
        sys.inner.env.push((b"PKG_CONFIG_PATH".to_vec(), b"/crit".to_vec()));
        sys.inner.files.insert(
            b"/crit/perfect.pc".to_vec(),
            b"prefix=/test\nexec_prefix=${prefix}\nlibdir=${exec_prefix}/lib\nincludedir=${prefix}/include\n\
Name: perfect\nDescription: A perfectly well-formed test package\nVersion: 1.0.0\n\
URL: https://example.org/perfect\nMaintainer: Example Maintainer <maint@example.org>\n\
Source: https://example.org/perfect-1.0.0.tar.gz\nLicense: ISC\n\
Cflags: -I${includedir}\nLibs: -L${libdir} -lperfect\n"
                .to_vec(),
        );
        sys.inner.files.insert(
            b"/crit/polluted.pc".to_vec(),
            b"prefix=/test\nexec_prefix=${prefix}\nlibdir=${exec_prefix}/lib\nincludedir=${prefix}/include\n\
Name: polluted\nDescription: A package whose Cflags pollute consumer builds\nVersion: 1.0.0\n\
URL: https://example.org/polluted\nMaintainer: Example Maintainer <maint@example.org>\n\
Source: https://example.org/polluted-1.0.0.tar.gz\nLicense: ISC\n\
Cflags: -I${includedir} -O2 -g\nLibs: -L${libdir} -lpolluted\n"
                .to_vec(),
        );
        sys.inner.files.insert(
            b"/crit/nodesc.pc".to_vec(),
            b"prefix=/test\nlibdir=${prefix}/lib\nincludedir=${prefix}/include\n\
Name: nodesc\nVersion: 1.0.0\nCflags: -I${includedir}\nLibs: -L${libdir} -lnodesc\n"
                .to_vec(),
        );

        assert_eq!(run_pccritic(b"pccritic", &[b"--quiet", b"perfect"], &mut sys), 0);
        assert_eq!(String::from_utf8_lossy(&sys.inner.stdout), "perfect: 100/100 (A)\n");

        sys.inner.stdout.clear();
        assert_eq!(run_pccritic(b"pccritic", &[b"--quiet", b"polluted"], &mut sys), 0);
        assert_eq!(String::from_utf8_lossy(&sys.inner.stdout), "polluted: 80/100 (B)\n");

        sys.inner.stdout.clear();
        assert_eq!(
            run_pccritic(b"pccritic", &[b"--quiet", b"--min-score", b"90", b"polluted"], &mut sys),
            1
        );

        sys.inner.stdout.clear();
        assert_eq!(
            run_pccritic(b"pccritic", &[b"--quiet", b"/crit/nodesc.pc"], &mut sys),
            0
        );
        assert_eq!(String::from_utf8_lossy(&sys.inner.stdout), "/crit/nodesc.pc: 75/100 (C)\n");

        sys.inner.stderr.clear();
        assert_eq!(
            run_pccritic(b"pccritic", &[b"--min-score", b"invalid", b"polluted"], &mut sys),
            1
        );
        assert!(!sys.inner.stderr.is_empty());

        sys.inner.stderr.clear();
        assert_eq!(
            run_pccritic(b"pccritic", &[b"--min-score", b"101", b"polluted"], &mut sys),
            1
        );
        assert!(!sys.inner.stderr.is_empty());

        assert_eq!(run_pccritic(b"pccritic", &[], &mut sys), 1);
        assert_eq!(run_pccritic(b"pccritic", &[b"does-not-exist"], &mut sys), 1);
    }

    #[test]
    fn spdxtool_agent_name_space_and_options() {
        let mut sys = FailDirSys::default();
        seed_sbom_fixtures(&mut sys);
        let rc = run_spdxtool(
            b"spdxtool",
            &[b"--creation-time=test", b"--agent-name=My Agent", b"test3"],
            &mut sys,
        );
        assert_eq!(rc, 0);
        let expected = "\
{
    \"@context\": \"https://spdx.org/rdf/3.0.1/spdx-context.jsonld\",
    \"@graph\": [
        {
            \"type\": \"Agent\",
            \"creationInfo\": \"_:creationinfo_1\",
            \"spdxId\": \"https://github.com/pkgconf/pkgconf/Agent/my_agent\",
            \"name\": \"My Agent\"
        },
        {
            \"type\": \"Tool\",
            \"creationInfo\": \"_:creationinfo_1\",
            \"spdxId\": \"https://github.com/pkgconf/pkgconf/Tool/spdxtool\",
            \"name\": \"spdxtool\"
        },
        {
            \"type\": \"CreationInfo\",
            \"@id\": \"_:creationinfo_1\",
            \"created\": \"test\",
            \"createdBy\": [
                \"https://github.com/pkgconf/pkgconf/Agent/my_agent\"
            ],
            \"createUsing\": [
                \"https://github.com/pkgconf/pkgconf/Tool/spdxtool\"
            ],
            \"specVersion\": \"3.0.1\"
        },
        {
            \"type\": \"Agent\",
            \"creationInfo\": \"_:creationinfo_1\",
            \"spdxId\": \"https://github.com/pkgconf/pkgconf/Agent/test3_maintainer\",
            \"name\": \"Test3 Maintainer\"
        },
        {
            \"type\": \"simplelicensing_LicenseExpression\",
            \"creationInfo\": \"_:creationinfo_1\",
            \"spdxId\": \"https://github.com/pkgconf/pkgconf/simplelicensing_LicenseExpression/BSD-4-Clause\",
            \"simplelicensing_licenseExpression\": \"BSD-4-Clause\"
        },
        {
            \"type\": \"software_Sbom\",
            \"creationInfo\": \"_:creationinfo_1\",
            \"spdxId\": \"https://github.com/pkgconf/pkgconf/software_Sbom/test3\",
            \"software_sbomType\": [
                \"build\"
            ],
            \"rootElement\": [
                \"https://github.com/pkgconf/pkgconf/Package/test3\"
            ],
            \"element\": [
                \"https://github.com/pkgconf/pkgconf/Relationship/test3/hasDeclaredLicense\",
                \"https://github.com/pkgconf/pkgconf/Relationship/test3/hasConcludedLicense\"
            ]
        },
        {
            \"type\": \"software_Package\",
            \"creationInfo\": \"_:creationinfo_1\",
            \"spdxId\": \"https://github.com/pkgconf/pkgconf/Package/test3\",
            \"name\": \"test3\",
            \"originatedBy\": [
                \"https://github.com/pkgconf/pkgconf/Agent/my_agent\"
            ],
            \"suppliedBy\": \"https://github.com/pkgconf/pkgconf/Agent/test3_maintainer\",
            \"software_copyrightText\": \"Test3 copyright text\",
            \"software_homePage\": \"https://github.com/pkgconf/pkgconf/\",
            \"software_downloadLocation\": \"https://github.com/pkgconf/pkgconf/archive/refs/tags/pkgconf-2.5.1.tar.gz\",
            \"software_packageVersion\": \"3.0.0\"
        },
        {
            \"type\": \"Relationship\",
            \"creationInfo\": \"_:creationinfo_1\",
            \"spdxId\": \"https://github.com/pkgconf/pkgconf/Relationship/test3/hasDeclaredLicense\",
            \"from\": \"https://github.com/pkgconf/pkgconf/Package/test3\",
            \"to\": [
                \"https://github.com/pkgconf/pkgconf/simplelicensing_LicenseExpression/BSD-4-Clause\"
            ],
            \"relationshipType\": \"hasDeclaredLicense\"
        },
        {
            \"type\": \"Relationship\",
            \"creationInfo\": \"_:creationinfo_1\",
            \"spdxId\": \"https://github.com/pkgconf/pkgconf/Relationship/test3/hasConcludedLicense\",
            \"from\": \"https://github.com/pkgconf/pkgconf/Package/test3\",
            \"to\": [
                \"https://github.com/pkgconf/pkgconf/simplelicensing_LicenseExpression/BSD-4-Clause\"
            ],
            \"relationshipType\": \"hasConcludedLicense\"
        },
        {
            \"type\": \"SpdxDocument\",
            \"creationInfo\": \"_:creationinfo_1\",
            \"spdxId\": \"https://github.com/pkgconf/pkgconf/spdxDocument/1\",
            \"rootElement\": [
                \"https://github.com/pkgconf/pkgconf/software_Sbom/test3\"
            ],
            \"element\": [
                \"https://github.com/pkgconf/pkgconf/Agent/my_agent\",
                \"https://github.com/pkgconf/pkgconf/Agent/test3_maintainer\",
                \"https://github.com/pkgconf/pkgconf/simplelicensing_LicenseExpression/BSD-4-Clause\",
                \"https://github.com/pkgconf/pkgconf/Relationship/test3/hasDeclaredLicense\",
                \"https://github.com/pkgconf/pkgconf/Relationship/test3/hasConcludedLicense\",
                \"https://github.com/pkgconf/pkgconf/software_Sbom/test3\",
                \"https://github.com/pkgconf/pkgconf/Package/test3\"
            ]
        }
    ]
}
";
        assert_eq!(String::from_utf8_lossy(&sys.inner.stdout), expected);

        let mut uri_sys = FailDirSys::default();
        seed_sbom_fixtures(&mut uri_sys);
        assert_eq!(
            run_spdxtool(
                b"spdxtool",
                &[b"--creation-time=test", b"--use-uri", b"--spdx-base-id=distfiles.ariadne.space:pkgconf", b"meta_package"],
                &mut uri_sys
            ),
            0
        );
        let uri_out = String::from_utf8_lossy(&uri_sys.inner.stdout);
        assert!(uri_out.contains("\"spdxId\": \"distfiles.ariadne.space:pkgconf:Agent:default\""));
        assert!(!uri_out.contains("test1:dependsOn:test1"));

        let mut bad_sys = FailDirSys::default();
        seed_sbom_fixtures(&mut bad_sys);
        assert_eq!(
            run_spdxtool(
                b"spdxtool",
                &[b"--output", b"/nonexistent-dir/out.json", b"test3"],
                &mut bad_sys
            ),
            1
        );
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
