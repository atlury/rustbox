// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{append_strerror, short_program_name};
use rustbox_core::fnmatch_glob::fnmatch_noflags;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::regex_bre::{CompiledRegex, RegexSyntax, compile_regex_icase};
use rustbox_core::text_diff::ascii_fold_lower;
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, finish_stdout, is_posixly_correct, write_stdout_checked};

const GREP_VERSION: &[u8] = b"\
grep (GNU grep) 3.12
Copyright (C) 2025 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Mike Haertel and others; see
<https://git.savannah.gnu.org/cgit/grep.git/tree/AUTHORS>.

grep -P uses PCRE2 10.42 2022-12-11
";

const GREP_HELP: &[u8] = b"\
Usage: grep [OPTION]... PATTERNS [FILE]...
Search for PATTERNS in each FILE.
Example: grep -i 'hello world' menu.h main.c
PATTERNS can contain multiple patterns separated by newlines.

Pattern selection and interpretation:
  -E, --extended-regexp     PATTERNS are extended regular expressions
  -F, --fixed-strings       PATTERNS are strings
  -G, --basic-regexp        PATTERNS are basic regular expressions
  -P, --perl-regexp         PATTERNS are Perl regular expressions
  -e, --regexp=PATTERNS     use PATTERNS for matching
  -f, --file=FILE           take PATTERNS from FILE
  -i, --ignore-case         ignore case distinctions in patterns and data
      --no-ignore-case      do not ignore case distinctions (default)
  -w, --word-regexp         match only whole words
  -x, --line-regexp         match only whole lines
  -z, --null-data           a data line ends in 0 byte, not newline

Miscellaneous:
  -s, --no-messages         suppress error messages
  -v, --invert-match        select non-matching lines
  -V, --version             display version information and exit
      --help                display this help text and exit

Output control:
  -m, --max-count=NUM       stop after NUM selected lines
  -b, --byte-offset         print the byte offset with output lines
  -n, --line-number         print line number with output lines
      --line-buffered       flush output on every line
  -H, --with-filename       print file name with output lines
  -h, --no-filename         suppress the file name prefix on output
      --label=LABEL         use LABEL as the standard input file name prefix
  -o, --only-matching       show only nonempty parts of lines that match
  -q, --quiet, --silent     suppress all normal output
      --binary-files=TYPE   assume that binary files are TYPE;
                            TYPE is 'binary', 'text', or 'without-match'
  -a, --text                equivalent to --binary-files=text
  -I                        equivalent to --binary-files=without-match
  -d, --directories=ACTION  how to handle directories;
                            ACTION is 'read', 'recurse', or 'skip'
  -D, --devices=ACTION      how to handle devices, FIFOs and sockets;
                            ACTION is 'read' or 'skip'
  -r, --recursive           like --directories=recurse
  -R, --dereference-recursive  likewise, but follow all symlinks
      --include=GLOB        search only files that match GLOB (a file pattern)
      --exclude=GLOB        skip files that match GLOB
      --exclude-from=FILE   skip files that match any file pattern from FILE
      --exclude-dir=GLOB    skip directories that match GLOB
  -L, --files-without-match  print only names of FILEs with no selected lines
  -l, --files-with-matches  print only names of FILEs with selected lines
  -c, --count               print only a count of selected lines per FILE
  -T, --initial-tab         make tabs line up (if needed)
  -Z, --null                print 0 byte after FILE name

Context control:
  -B, --before-context=NUM  print NUM lines of leading context
  -A, --after-context=NUM   print NUM lines of trailing context
  -C, --context=NUM         print NUM lines of output context
  -NUM                      same as --context=NUM
      --group-separator=SEP  print SEP on line between matches with context
      --no-group-separator  do not print separator for matches with context
      --color[=WHEN],
      --colour[=WHEN]       use markers to highlight the matching strings;
                            WHEN is 'always', 'never', or 'auto'
  -U, --binary              do not strip CR characters at EOL (MSDOS/Windows)

When FILE is '-', read standard input.  If no FILE is given, read standard
input, but with -r, recursively search the working directory instead.  With
fewer than two FILEs, assume -h.  Exit status is 0 if any line is selected,
1 otherwise; if any error occurs and -q is not given, the exit status is 2.

Report bugs to: bug-grep@gnu.org
GNU grep home page: <https://www.gnu.org/software/grep/>
General help using GNU software: <https://www.gnu.org/gethelp/>
";

const GREP_TRY_HELP: &[u8] = b"\
Usage: grep [OPTION]... PATTERNS [FILE]...
Try 'grep --help' for more information.
";

const GREP_SPECS: [OptSpec<'static>; 41] = [
    OptSpec { long: "extended-regexp", short: Some(b'E'), arg_kind: OptArgKind::None, val: b'E' as i32 },
    OptSpec { long: "fixed-strings", short: Some(b'F'), arg_kind: OptArgKind::None, val: b'F' as i32 },
    OptSpec { long: "basic-regexp", short: Some(b'G'), arg_kind: OptArgKind::None, val: b'G' as i32 },
    OptSpec { long: "perl-regexp", short: Some(b'P'), arg_kind: OptArgKind::None, val: b'P' as i32 },
    OptSpec { long: "regexp", short: Some(b'e'), arg_kind: OptArgKind::Required, val: b'e' as i32 },
    OptSpec { long: "file", short: Some(b'f'), arg_kind: OptArgKind::Required, val: b'f' as i32 },
    OptSpec { long: "ignore-case", short: Some(b'i'), arg_kind: OptArgKind::None, val: b'i' as i32 },
    OptSpec { long: "no-ignore-case", short: None, arg_kind: OptArgKind::None, val: 256 },
    OptSpec { long: "word-regexp", short: Some(b'w'), arg_kind: OptArgKind::None, val: b'w' as i32 },
    OptSpec { long: "line-regexp", short: Some(b'x'), arg_kind: OptArgKind::None, val: b'x' as i32 },
    OptSpec { long: "null-data", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
    OptSpec { long: "no-messages", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "invert-match", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
    OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
    OptSpec { long: "max-count", short: Some(b'm'), arg_kind: OptArgKind::Required, val: b'm' as i32 },
    OptSpec { long: "byte-offset", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "line-number", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "line-buffered", short: None, arg_kind: OptArgKind::None, val: 257 },
    OptSpec { long: "with-filename", short: Some(b'H'), arg_kind: OptArgKind::None, val: b'H' as i32 },
    OptSpec { long: "no-filename", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "label", short: None, arg_kind: OptArgKind::Required, val: 258 },
    OptSpec { long: "only-matching", short: Some(b'o'), arg_kind: OptArgKind::None, val: b'o' as i32 },
    OptSpec { long: "quiet", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
    OptSpec { long: "silent", short: None, arg_kind: OptArgKind::None, val: b'q' as i32 },
    OptSpec { long: "binary-files", short: None, arg_kind: OptArgKind::Required, val: 259 },
    OptSpec { long: "text", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
    OptSpec { long: "", short: Some(b'I'), arg_kind: OptArgKind::None, val: b'I' as i32 },
    OptSpec { long: "directories", short: Some(b'd'), arg_kind: OptArgKind::Required, val: b'd' as i32 },
    OptSpec { long: "devices", short: Some(b'D'), arg_kind: OptArgKind::Required, val: b'D' as i32 },
    OptSpec { long: "recursive", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "dereference-recursive", short: Some(b'R'), arg_kind: OptArgKind::None, val: b'R' as i32 },
    OptSpec { long: "include", short: None, arg_kind: OptArgKind::Required, val: 260 },
    OptSpec { long: "exclude", short: None, arg_kind: OptArgKind::Required, val: 261 },
    OptSpec { long: "exclude-dir", short: None, arg_kind: OptArgKind::Required, val: 262 },
    OptSpec { long: "files-without-match", short: Some(b'L'), arg_kind: OptArgKind::None, val: b'L' as i32 },
    OptSpec { long: "files-with-matches", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "count", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "initial-tab", short: Some(b'T'), arg_kind: OptArgKind::None, val: b'T' as i32 },
    OptSpec { long: "null", short: Some(b'Z'), arg_kind: OptArgKind::None, val: b'Z' as i32 },
    OptSpec { long: "before-context", short: Some(b'B'), arg_kind: OptArgKind::Required, val: b'B' as i32 },
    OptSpec { long: "after-context", short: Some(b'A'), arg_kind: OptArgKind::Required, val: b'A' as i32 },
];

const GREP_EXTRA_SPECS: [OptSpec<'static>; 9] = [
    OptSpec { long: "context", short: Some(b'C'), arg_kind: OptArgKind::Required, val: b'C' as i32 },
    OptSpec { long: "group-separator", short: None, arg_kind: OptArgKind::Required, val: 263 },
    OptSpec { long: "no-group-separator", short: None, arg_kind: OptArgKind::None, val: 264 },
    OptSpec { long: "color", short: None, arg_kind: OptArgKind::Optional, val: 265 },
    OptSpec { long: "colour", short: None, arg_kind: OptArgKind::Optional, val: 265 },
    OptSpec { long: "", short: Some(b'U'), arg_kind: OptArgKind::None, val: b'U' as i32 },
    OptSpec { long: "fixed-regexp", short: None, arg_kind: OptArgKind::None, val: b'F' as i32 },
    OptSpec { long: "exclude-from", short: Some(b'X'), arg_kind: OptArgKind::Required, val: 266 },
    OptSpec { long: "", short: Some(b'y'), arg_kind: OptArgKind::None, val: b'i' as i32 },
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum MatchMode {
    Basic,
    Extended,
    Fixed,
    Perl,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BinaryMode {
    Binary,
    Text,
    WithoutMatch,
}

#[derive(Clone)]
enum Pattern {
    Fixed(Vec<u8>),
    Regex(CompiledRegex),
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn find_fixed(hay: &[u8], needle: &[u8], start: usize, icase: bool) -> Option<(usize, usize)> {
    if needle.is_empty() {
        return Some((start, start));
    }
    if start + needle.len() > hay.len() {
        return None;
    }
    for i in start..=(hay.len() - needle.len()) {
        let eq = if icase {
            hay[i..i + needle.len()]
                .iter()
                .zip(needle.iter())
                .all(|(&a, &b)| ascii_fold_lower(a) == ascii_fold_lower(b))
        } else {
            &hay[i..i + needle.len()] == needle
        };
        if eq {
            return Some((i, i + needle.len()));
        }
    }
    None
}

fn find_match_in_line(
    patterns: &[Pattern],
    line: &[u8],
    start: usize,
    icase: bool,
    word: bool,
    whole_line: bool,
) -> Option<(usize, usize)> {
    let mut best: Option<(usize, usize)> = None;
    for pat in patterns {
        let mut s = start;
        while s <= line.len() {
            let found = match pat {
                Pattern::Fixed(f) => find_fixed(line, f, s, icase),
                Pattern::Regex(re) => re
                    .find_next_captures(line, s, false)
                    .map(|(a, b, _)| (a, b)),
            };
            let Some((ms, me)) = found else {
                break;
            };
            let line_ok = !whole_line || (ms == 0 && me == line.len());
            let word_ok = !word
                || ((ms == 0 || !is_word_byte(line[ms - 1]))
                    && (me == line.len() || !is_word_byte(line[me])));
            if line_ok && word_ok {
                let take = match best {
                    None => true,
                    Some((bs, be)) => ms < bs || (ms == bs && me > be),
                };
                if take {
                    best = Some((ms, me));
                }
                break;
            }
            if ms == line.len() {
                break;
            }
            s = ms + 1;
        }
    }
    best
}

fn find_all_matches_in_line(
    patterns: &[Pattern],
    line: &[u8],
    icase: bool,
    word: bool,
    whole_line: bool,
) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut pos = 0usize;
    while pos <= line.len() {
        let Some((ms, me)) = find_match_in_line(patterns, line, pos, icase, word, whole_line)
        else {
            break;
        };
        if me > ms {
            spans.push((ms, me));
            pos = me;
        } else {
            pos = ms + 1;
        }
    }
    spans
}

fn parse_usize(s: &[u8]) -> Option<usize> {
    let text = core::str::from_utf8(s).ok()?;
    text.parse::<usize>().ok()
}

fn emit_path_errno(sys: &mut dyn Sys, prog: &[u8], path: &[u8], errno: i32, no_msg: bool) {
    if no_msg {
        return;
    }
    let mut msg = Vec::new();
    msg.extend_from_slice(prog);
    msg.extend_from_slice(b": ");
    msg.extend_from_slice(path);
    msg.extend_from_slice(b": ");
    append_strerror(&mut msg, errno);
    msg.push(b'\n');
    emit_stderr(sys, &msg);
}

fn collect_recursive_files(
    sys: &dyn Sys,
    path: &[u8],
    follow_symlinks: bool,
    includes: &[Vec<u8>],
    excludes: &[Vec<u8>],
    exclude_dirs: &[Vec<u8>],
    out: &mut Vec<Vec<u8>>,
    err_paths: &mut Vec<(Vec<u8>, i32)>,
) {
    let st = match sys.stat(path, follow_symlinks) {
        Ok(s) => s,
        Err(e) => {
            err_paths.push((path.to_vec(), e));
            return;
        }
    };
    let kind = st.mode & 0o170000;
    if kind == 0o040000 {
        let base = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
        if exclude_dirs.iter().any(|g| fnmatch_noflags(g, base)) {
            return;
        }
        let entries = match sys.read_dir(path) {
            Ok(e) => e,
            Err(e) => {
                err_paths.push((path.to_vec(), e));
                return;
            }
        };
        let mut names: Vec<Vec<u8>> = entries
            .into_iter()
            .map(|(n, _)| n)
            .filter(|n| n.as_slice() != b"." && n.as_slice() != b"..")
            .collect();
        names.sort();
        for name in names {
            let mut child = path.to_vec();
            if !child.is_empty() && child[child.len() - 1] != b'/' {
                child.push(b'/');
            }
            child.extend_from_slice(&name);
            collect_recursive_files(
                sys,
                &child,
                follow_symlinks,
                includes,
                excludes,
                exclude_dirs,
                out,
                err_paths,
            );
        }
    } else {
        let base = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
        if !includes.is_empty() && !includes.iter().any(|g| fnmatch_noflags(g, base)) {
            return;
        }
        if excludes.iter().any(|g| {
            let target = if g.contains(&b'/') { path } else { base };
            fnmatch_noflags(g, target)
        }) {
            return;
        }
        out.push(path.to_vec());
    }
}

fn read_stdin_all(sys: &mut dyn Sys) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = sys.read_stdin(&mut buf) {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    out
}

pub fn run_egrep(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let short = short_program_name(program_name);
    let mut msg = Vec::new();
    msg.extend_from_slice(short);
    msg.extend_from_slice(b": warning: ");
    msg.extend_from_slice(short);
    msg.extend_from_slice(b" is obsolescent; using grep -E\n");
    emit_stderr(sys, &msg);
    run_with_preset(b"grep", args, sys, MatchMode::Extended)
}

pub fn run_fgrep(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let short = short_program_name(program_name);
    let mut msg = Vec::new();
    msg.extend_from_slice(short);
    msg.extend_from_slice(b": warning: ");
    msg.extend_from_slice(short);
    msg.extend_from_slice(b" is obsolescent; using grep -F\n");
    emit_stderr(sys, &msg);
    run_with_preset(b"grep", args, sys, MatchMode::Fixed)
}

pub fn run_grep(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_with_preset(program_name, args, sys, MatchMode::Basic)
}

fn run_with_preset(
    program_name: &[u8],
    args: &[&[u8]],
    sys: &mut dyn Sys,
    preset: MatchMode,
) -> i32 {
    let mut mode = preset;
    let mut raw_pats: Vec<Vec<u8>> = Vec::new();
    let mut saw_explicit_pat = false;
    let mut icase = false;
    let mut word = false;
    let mut whole_line = false;
    let mut delim = b'\n';
    let mut no_messages = false;
    let mut invert = false;
    let mut max_count: Option<usize> = None;
    let mut byte_offset = false;
    let mut line_number = false;
    let mut show_filename: Option<bool> = None;
    let mut stdin_label: Vec<u8> = b"(standard input)".to_vec();
    let mut only_matching = false;
    let mut quiet = false;
    let mut binary_mode = BinaryMode::Binary;
    let mut recursive = false;
    let mut follow_symlinks = false;
    let mut includes: Vec<Vec<u8>> = Vec::new();
    let mut excludes: Vec<Vec<u8>> = Vec::new();
    let mut exclude_dirs: Vec<Vec<u8>> = Vec::new();
    let mut files_without = false;
    let mut files_with = false;
    let mut count_only = false;
    let mut initial_tab = false;
    let mut null_after_name = false;
    let mut before_ctx = 0usize;
    let mut after_ctx = 0usize;
    let mut sep_line: Option<Vec<u8>> = Some(b"--".to_vec());

    let mut all_specs = Vec::with_capacity(GREP_SPECS.len() + GREP_EXTRA_SPECS.len());
    all_specs.extend_from_slice(&GREP_SPECS);
    all_specs.extend_from_slice(&GREP_EXTRA_SPECS);

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &all_specs,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(err) => {
            if let Some(first_end) = err.stderr.iter().position(|&b| b == b'\n') {
                emit_stderr(sys, &err.stderr[..=first_end]);
            }
            emit_stderr(sys, GREP_TRY_HELP);
            return 2;
        }
    };

    for ev in parsed.events {
        match ev {
            OptEvent::Option { val, .. } if val == b'E' as i32 => mode = MatchMode::Extended,
            OptEvent::Option { val, .. } if val == b'F' as i32 => mode = MatchMode::Fixed,
            OptEvent::Option { val, .. } if val == b'G' as i32 => mode = MatchMode::Basic,
            OptEvent::Option { val, .. } if val == b'P' as i32 => mode = MatchMode::Perl,
            OptEvent::Option { val, arg: Some(a) } if val == b'e' as i32 => {
                saw_explicit_pat = true;
                for sub in a.split(|&b| b == b'\n') {
                    raw_pats.push(sub.to_vec());
                }
            }
            OptEvent::Option { val, arg: Some(p) } if val == b'f' as i32 => {
                saw_explicit_pat = true;
                let data = if p == b"-" {
                    read_stdin_all(sys)
                } else {
                    match sys.read_file(p) {
                        Ok(d) => d,
                        Err(e) => {
                            emit_path_errno(sys, program_name, p, e, false);
                            return 2;
                        }
                    }
                };
                for line in data.split_inclusive(|&b| b == b'\n') {
                    let clean = line.strip_suffix(b"\n").unwrap_or(line);
                    raw_pats.push(clean.to_vec());
                }
            }
            OptEvent::Option { val, .. } if val == b'i' as i32 => icase = true,
            OptEvent::Option { val: 256, .. } => icase = false,
            OptEvent::Option { val, .. } if val == b'w' as i32 => word = true,
            OptEvent::Option { val, .. } if val == b'x' as i32 => whole_line = true,
            OptEvent::Option { val, .. } if val == b'z' as i32 => delim = 0,
            OptEvent::Option { val, .. } if val == b's' as i32 => no_messages = true,
            OptEvent::Option { val, .. } if val == b'v' as i32 => invert = true,
            OptEvent::Option { val, arg: Some(a) } if val == b'm' as i32 => {
                max_count = parse_usize(a);
            }
            OptEvent::Option { val, .. } if val == b'b' as i32 => byte_offset = true,
            OptEvent::Option { val, .. } if val == b'n' as i32 => line_number = true,
            OptEvent::Option { val, .. } if val == b'H' as i32 => show_filename = Some(true),
            OptEvent::Option { val, .. } if val == b'h' as i32 => show_filename = Some(false),
            OptEvent::Option { val: 258, arg: Some(a) } => stdin_label = a.to_vec(),
            OptEvent::Option { val, .. } if val == b'o' as i32 => only_matching = true,
            OptEvent::Option { val, .. } if val == b'q' as i32 => quiet = true,
            OptEvent::Option { val, .. } if val == b'a' as i32 => binary_mode = BinaryMode::Text,
            OptEvent::Option { val, .. } if val == b'I' as i32 => {
                binary_mode = BinaryMode::WithoutMatch
            }
            OptEvent::Option { val: 259, arg: Some(a) } => {
                if a == b"text" {
                    binary_mode = BinaryMode::Text;
                } else if a == b"without-match" {
                    binary_mode = BinaryMode::WithoutMatch;
                } else {
                    binary_mode = BinaryMode::Binary;
                }
            }
            OptEvent::Option { val, .. } if val == b'r' as i32 => recursive = true,
            OptEvent::Option { val, .. } if val == b'R' as i32 => {
                recursive = true;
                follow_symlinks = true;
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'd' as i32 => {
                if a == b"recurse" {
                    recursive = true;
                }
            }
            OptEvent::Option { val: 260, arg: Some(g) } => includes.push(g.to_vec()),
            OptEvent::Option { val: 261, arg: Some(g) } => excludes.push(g.to_vec()),
            OptEvent::Option { val: 262, arg: Some(g) } => exclude_dirs.push(g.to_vec()),
            OptEvent::Option { val: 266, arg: Some(p) } => {
                let data = if p == b"-" {
                    read_stdin_all(sys)
                } else {
                    match sys.read_file(p) {
                        Ok(d) => d,
                        Err(e) => {
                            emit_path_errno(sys, program_name, p, e, false);
                            return 2;
                        }
                    }
                };
                for line in data.split(|&b| b == b'\n') {
                    let clean = line.strip_suffix(b"\r").unwrap_or(line);
                    if !clean.is_empty() {
                        excludes.push(clean.to_vec());
                    }
                }
            }
            OptEvent::Option { val, .. } if val == b'L' as i32 => files_without = true,
            OptEvent::Option { val, .. } if val == b'l' as i32 => files_with = true,
            OptEvent::Option { val, .. } if val == b'c' as i32 => count_only = true,
            OptEvent::Option { val, .. } if val == b'T' as i32 => initial_tab = true,
            OptEvent::Option { val, .. } if val == b'Z' as i32 => null_after_name = true,
            OptEvent::Option { val, arg: Some(a) } if val == b'B' as i32 => {
                before_ctx = parse_usize(a).unwrap_or(0);
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'A' as i32 => {
                after_ctx = parse_usize(a).unwrap_or(0);
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'C' as i32 => {
                let n = parse_usize(a).unwrap_or(0);
                before_ctx = n;
                after_ctx = n;
            }
            OptEvent::Option { val: 263, arg: Some(a) } => sep_line = Some(a.to_vec()),
            OptEvent::Option { val: 264, .. } => sep_line = None,
            OptEvent::Help => {
                return match write_stdout_checked(sys, program_name, GREP_HELP, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Version => {
                return match write_stdout_checked(sys, program_name, GREP_VERSION, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Option { val, .. } if val == b'V' as i32 => {
                return match write_stdout_checked(sys, program_name, GREP_VERSION, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            _ => {}
        }
    }
    let operands = parsed.operands;

    let mut file_ops = &operands[..];
    if !saw_explicit_pat {
        let Some((first, rest)) = operands.split_first() else {
            emit_stderr(sys, GREP_TRY_HELP);
            return 2;
        };
        for sub in first.split(|&b| b == b'\n') {
            raw_pats.push(sub.to_vec());
        }
        file_ops = rest;
    }

    let mut compiled = Vec::with_capacity(raw_pats.len());
    for raw in raw_pats {
        match mode {
            MatchMode::Fixed => compiled.push(Pattern::Fixed(raw)),
            MatchMode::Basic | MatchMode::Extended | MatchMode::Perl => {
                let syn = match mode {
                    MatchMode::Basic => RegexSyntax::PosixBasicNewline,
                    MatchMode::Extended => RegexSyntax::PosixExtendedNewline,
                    MatchMode::Perl => RegexSyntax::Perl,
                    MatchMode::Fixed => unreachable!(),
                };
                match compile_regex_icase(&raw, syn, icase) {
                    Ok(re) => compiled.push(Pattern::Regex(re)),
                    Err(err) => {
                        let mut msg = Vec::new();
                        msg.extend_from_slice(program_name);
                        msg.extend_from_slice(b": ");
                        msg.extend_from_slice(err);
                        msg.push(b'\n');
                        emit_stderr(sys, &msg);
                        return 2;
                    }
                }
            }
        }
    }

    let mut targets: Vec<Option<Vec<u8>>> = Vec::new();
    let mut err_occurred = false;
    if file_ops.is_empty() {
        if recursive {
            let mut rec_files = Vec::new();
            let mut rec_errs = Vec::new();
            collect_recursive_files(
                sys,
                b".",
                follow_symlinks,
                &includes,
                &excludes,
                &exclude_dirs,
                &mut rec_files,
                &mut rec_errs,
            );
            for (ep, eno) in rec_errs {
                emit_path_errno(sys, program_name, &ep, eno, no_messages);
                err_occurred = true;
            }
            for f in rec_files {
                targets.push(Some(f));
            }
        } else {
            targets.push(None);
        }
    } else if recursive {
        for &op in file_ops {
            if op == b"-" {
                targets.push(None);
            } else {
                let mut rec_files = Vec::new();
                let mut rec_errs = Vec::new();
                collect_recursive_files(
                    sys,
                    op,
                    follow_symlinks,
                    &includes,
                    &excludes,
                    &exclude_dirs,
                    &mut rec_files,
                    &mut rec_errs,
                );
                for (ep, eno) in rec_errs {
                    emit_path_errno(sys, program_name, &ep, eno, no_messages);
                    err_occurred = true;
                }
                for f in rec_files {
                    targets.push(Some(f));
                }
            }
        }
    } else {
        for &op in file_ops {
            if op == b"-" {
                targets.push(None);
            } else {
                let base = op.rsplit(|&b| b == b'/').next().unwrap_or(op);
                if (!includes.is_empty() && !includes.iter().any(|g| fnmatch_noflags(g, base)))
                    || excludes.iter().any(|g| {
                        let target = if g.contains(&b'/') { op } else { base };
                        fnmatch_noflags(g, target)
                    })
                {
                    continue;
                }
                targets.push(Some(op.to_vec()));
            }
        }
    }

    let show_fname = show_filename.unwrap_or_else(|| targets.len() > 1 || recursive);
    let mut stdout_buf = Vec::new();
    let mut any_selected = false;

    for t in &targets {
        let label: &[u8] = match t {
            Some(p) => p.as_slice(),
            None => &stdin_label,
        };
        let data = match t {
            Some(p) => match sys.read_file(p) {
                Ok(d) => d,
                Err(e) => {
                    emit_path_errno(sys, program_name, p, e, no_messages);
                    err_occurred = true;
                    continue;
                }
            },
            None => read_stdin_all(sys),
        };

        let mut line_starts = Vec::new();
        let mut lines: Vec<&[u8]> = Vec::new();
        let mut pos = 0usize;
        for (i, &b) in data.iter().enumerate() {
            if b == delim {
                line_starts.push(pos);
                lines.push(&data[pos..i]);
                pos = i + 1;
            }
        }
        if pos < data.len() {
            line_starts.push(pos);
            lines.push(&data[pos..]);
        }

        let is_binary_file =
            delim != 0 && binary_mode != BinaryMode::Text && data.contains(&0);

        if is_binary_file && binary_mode == BinaryMode::WithoutMatch {
            continue;
        }

        let mut selected = Vec::new();
        let mut selected_count = 0usize;
        for (idx, &line) in lines.iter().enumerate() {
            if let Some(mc) = max_count {
                if selected_count >= mc {
                    break;
                }
            }
            let matched =
                find_match_in_line(&compiled, line, 0, icase, word, whole_line).is_some();
            let sel = if invert { !matched } else { matched };
            if sel {
                selected.push(idx);
                selected_count += 1;
            }
        }

        let file_matched = !selected.is_empty();
        if file_matched {
            any_selected = true;
            if quiet {
                return 0;
            }
        }

        if is_binary_file && binary_mode == BinaryMode::Binary {
            if file_matched {
                if files_with {
                    stdout_buf.extend_from_slice(label);
                    stdout_buf.push(if null_after_name { 0 } else { b'\n' });
                } else if !count_only && !files_without && !no_messages {
                    let mut msg = Vec::new();
                    msg.extend_from_slice(program_name);
                    msg.extend_from_slice(b": ");
                    msg.extend_from_slice(label);
                    msg.extend_from_slice(b": binary file matches\n");
                    emit_stderr(sys, &msg);
                }
            }
            if count_only && !files_with && !files_without {
                if show_fname {
                    stdout_buf.extend_from_slice(label);
                    stdout_buf.push(if null_after_name { 0 } else { b':' });
                }
                stdout_buf.extend_from_slice(format!("{selected_count}\n").as_bytes());
            }
            if files_without && !file_matched {
                stdout_buf.extend_from_slice(label);
                stdout_buf.push(if null_after_name { 0 } else { b'\n' });
            }
            continue;
        }

        if files_with {
            if file_matched {
                stdout_buf.extend_from_slice(label);
                stdout_buf.push(if null_after_name { 0 } else { b'\n' });
            }
            continue;
        }
        if files_without {
            if !file_matched {
                stdout_buf.extend_from_slice(label);
                stdout_buf.push(if null_after_name { 0 } else { b'\n' });
            }
            continue;
        }
        if count_only {
            if show_fname {
                stdout_buf.extend_from_slice(label);
                stdout_buf.push(if null_after_name { 0 } else { b':' });
            }
            stdout_buf.extend_from_slice(format!("{selected_count}\n").as_bytes());
            continue;
        }

        if selected.is_empty() {
            continue;
        }

        let mut is_sel_flag = alloc::vec![false; lines.len()];
        for &si in &selected {
            is_sel_flag[si] = true;
        }

        let mut emit_flags = alloc::vec![false; lines.len()];
        for &si in &selected {
            let bstart = si.saturating_sub(before_ctx);
            let aend = (si + after_ctx + 1).min(lines.len());
            for j in bstart..aend {
                emit_flags[j] = true;
            }
        }

        let mut prev_emitted: Option<usize> = None;
        for (i, &emit) in emit_flags.iter().enumerate() {
            if !emit {
                continue;
            }
            if (before_ctx > 0 || after_ctx > 0) && prev_emitted.is_some_and(|p| p + 1 != i) {
                if let Some(ref sep) = sep_line {
                    stdout_buf.extend_from_slice(sep);
                    stdout_buf.push(b'\n');
                }
            }
            prev_emitted = Some(i);

            let line = lines[i];
            let sep_ch = if is_sel_flag[i] { b':' } else { b'-' };

            if only_matching && !invert && is_sel_flag[i] {
                for (ms, me) in
                    find_all_matches_in_line(&compiled, line, icase, word, whole_line)
                {
                    if show_fname {
                        stdout_buf.extend_from_slice(label);
                        stdout_buf.push(if null_after_name { 0 } else { sep_ch });
                    }
                    if line_number {
                        stdout_buf.extend_from_slice(format!("{}", i + 1).as_bytes());
                        stdout_buf.push(sep_ch);
                    }
                    if byte_offset {
                        stdout_buf
                            .extend_from_slice(format!("{}", line_starts[i] + ms).as_bytes());
                        stdout_buf.push(sep_ch);
                    }
                    stdout_buf.extend_from_slice(&line[ms..me]);
                    stdout_buf.push(delim);
                }
                continue;
            }

            if show_fname {
                stdout_buf.extend_from_slice(label);
                stdout_buf.push(if null_after_name { 0 } else { sep_ch });
                if initial_tab {
                    stdout_buf.push(b'\t');
                }
            }
            if line_number {
                stdout_buf.extend_from_slice(format!("{}", i + 1).as_bytes());
                stdout_buf.push(sep_ch);
                if initial_tab {
                    stdout_buf.push(b'\t');
                }
            }
            if byte_offset {
                stdout_buf.extend_from_slice(format!("{}", line_starts[i]).as_bytes());
                stdout_buf.push(sep_ch);
                if initial_tab {
                    stdout_buf.push(b'\t');
                }
            }
            stdout_buf.extend_from_slice(line);
            stdout_buf.push(delim);
        }
    }

    if !quiet {
        if let Err(c) = write_stdout_checked(sys, program_name, &stdout_buf, 2) {
            return c;
        }
    }
    let exit_code = if err_occurred && !(quiet && any_selected) {
        2
    } else if any_selected {
        0
    } else {
        1
    };
    finish_stdout(sys, program_name, exit_code, 2)
}
