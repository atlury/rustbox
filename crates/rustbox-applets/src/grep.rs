// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::{append_strerror, short_program_name};
use rustbox_core::fnmatch_glob::fnmatch_noflags;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum DirMode {
    Read,
    Recurse,
    Skip,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ColorWhen {
    Never,
    Always,
    Auto,
}

mod grep_regex {
    use alloc::boxed::Box;
    use alloc::format;
    use alloc::vec;
    use alloc::vec::Vec;
    use rustbox_core::fnmatch_glob::match_posix_class;

    const RE_DUP_MAX: usize = 32767;

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Syntax {
        Basic,
        Extended,
        Perl,
    }

    #[derive(Clone, Copy)]
    pub struct CompileOpts {
        pub syntax: Syntax,
        pub icase: bool,
        pub utf8: bool,
        pub dot_newline: bool,
    }

    #[inline]
    pub fn decode_utf8(s: &[u8], pos: usize) -> Option<(char, usize)> {
        let b0 = *s.get(pos)?;
        if b0 < 0x80 {
            return Some((b0 as char, 1));
        }
        let len = if (b0 & 0xe0) == 0xc0 {
            if b0 < 0xc2 {
                return None;
            }
            2
        } else if (b0 & 0xf0) == 0xe0 {
            3
        } else if (b0 & 0xf8) == 0xf0 {
            if b0 > 0xf4 {
                return None;
            }
            4
        } else {
            return None;
        };
        if pos + len > s.len() {
            return None;
        }
        let sub = &s[pos..pos + len];
        let ch = core::str::from_utf8(sub).ok()?.chars().next()?;
        Some((ch, len))
    }

    #[inline]
    pub fn decode_utf8_back(s: &[u8], end: usize) -> Option<(char, usize)> {
        if end == 0 {
            return None;
        }
        let mut start = end - 1;
        let min_start = end.saturating_sub(4);
        while start > min_start && (s[start] & 0xc0) == 0x80 {
            start -= 1;
        }
        let (ch, len) = decode_utf8(s, start)?;
        if start + len == end {
            Some((ch, len))
        } else {
            None
        }
    }

    #[inline]
    pub fn is_word_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b == b'_'
    }

    #[inline]
    pub fn is_word_char(ch: char) -> bool {
        ch.is_alphanumeric() || ch == '_'
    }

    #[inline]
    fn is_posix_class_name(name: &[u8]) -> bool {
        matches!(
            name,
            b"alnum"
                | b"alpha"
                | b"blank"
                | b"cntrl"
                | b"digit"
                | b"graph"
                | b"lower"
                | b"print"
                | b"punct"
                | b"space"
                | b"upper"
                | b"xdigit"
        )
    }

    fn char_matches_posix_class(name: &[u8], ch: char) -> bool {
        if ch.is_ascii() {
            return match_posix_class(name, ch as u8);
        }
        match name {
            b"alnum" => ch.is_alphanumeric(),
            b"alpha" => ch.is_alphabetic(),
            b"blank" => ch == '\t' || ch.is_whitespace() && ch != '\n' && ch != '\r',
            b"cntrl" => ch.is_control(),
            b"digit" => false,
            b"graph" => !ch.is_whitespace() && !ch.is_control(),
            b"lower" => ch.is_lowercase(),
            b"print" => !ch.is_control(),
            b"punct" => !ch.is_alphanumeric() && !ch.is_whitespace() && !ch.is_control(),
            b"space" => ch.is_whitespace(),
            b"upper" => ch.is_uppercase(),
            b"xdigit" => false,
            _ => false,
        }
    }

    #[derive(Clone)]
    enum CharMatcher {
        Literal(u8),
        LiteralIcase(u8),
        Utf8Literal { ch: char, icase: bool },
        Any { dot_newline: bool },
        Space { negated: bool },
        Word { negated: bool },
        Digit { negated: bool },
        PropSymbol { negated: bool },
        Class {
            negated: bool,
            bitmap: [u64; 4],
            posix_classes: Vec<&'static [u8]>,
            extra_chars: Vec<char>,
            no_newline: bool,
        },
    }

    impl CharMatcher {
        fn match_step(&self, s: &[u8], pos: usize, utf8: bool) -> Option<usize> {
            if pos >= s.len() {
                return None;
            }
            if !utf8 {
                let b = s[pos];
                let ok = match self {
                    CharMatcher::Literal(c) => b == *c,
                    CharMatcher::LiteralIcase(c) => b.to_ascii_lowercase() == *c,
                    CharMatcher::Utf8Literal { .. } => false,
                    CharMatcher::Any { dot_newline } => *dot_newline || b != b'\n',
                    CharMatcher::Space { negated } => {
                        let sp = matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c);
                        sp != *negated
                    }
                    CharMatcher::Word { negated } => is_word_byte(b) != *negated,
                    CharMatcher::Digit { negated } => b.is_ascii_digit() != *negated,
                    CharMatcher::PropSymbol { negated } => {
                        let sym = matches!(b, b'$' | b'+' | b'<' | b'=' | b'>' | b'^' | b'`' | b'|' | b'~');
                        sym != *negated
                    }
                    CharMatcher::Class {
                        negated,
                        bitmap,
                        no_newline,
                        ..
                    } => {
                        if *no_newline && b == b'\n' {
                            false
                        } else {
                            let bit = ((bitmap[(b >> 6) as usize] >> (b & 63)) & 1) != 0;
                            bit != *negated
                        }
                    }
                };
                return if ok { Some(pos + 1) } else { None };
            }

            let (ch, len) = decode_utf8(s, pos)?;
            let ok = match self {
                CharMatcher::Literal(c) => len == 1 && s[pos] == *c,
                CharMatcher::LiteralIcase(c) => len == 1 && s[pos].to_ascii_lowercase() == *c,
                CharMatcher::Utf8Literal { ch: target, icase } => {
                    if *icase {
                        ch.to_lowercase().eq(target.to_lowercase())
                    } else {
                        ch == *target
                    }
                }
                CharMatcher::Any { dot_newline } => *dot_newline || ch != '\n',
                CharMatcher::Space { negated } => ch.is_whitespace() != *negated,
                CharMatcher::Word { negated } => is_word_char(ch) != *negated,
                CharMatcher::Digit { negated } => ch.is_ascii_digit() != *negated,
                CharMatcher::PropSymbol { negated } => {
                    let sym = (!ch.is_ascii()
                        && !ch.is_alphanumeric()
                        && !ch.is_whitespace()
                        && !ch.is_control())
                        || matches!(
                            ch,
                            '$' | '+' | '<' | '=' | '>' | '^' | '`' | '|' | '~'
                        );
                    sym != *negated
                }
                CharMatcher::Class {
                    negated,
                    bitmap,
                    posix_classes,
                    extra_chars,
                    no_newline,
                } => {
                    if *no_newline && ch == '\n' {
                        false
                    } else if ch.is_ascii() {
                        let b = ch as u8;
                        let bit = ((bitmap[(b >> 6) as usize] >> (b & 63)) & 1) != 0;
                        bit != *negated
                    } else {
                        let hit = extra_chars.contains(&ch)
                            || posix_classes
                                .iter()
                                .any(|cname| char_matches_posix_class(cname, ch));
                        hit != *negated
                    }
                }
            };
            if ok { Some(pos + len) } else { None }
        }
    }

    #[derive(Clone)]
    enum Node {
        AnchorStart,
        AnchorEnd,
        WordBoundary { want_boundary: bool },
        WordStart,
        WordEnd,
        Match(CharMatcher),
        Group { id: usize, branches: Vec<Vec<Node>> },
        Lookahead { positive: bool, branches: Vec<Vec<Node>> },
        Lookbehind { positive: bool, branches: Vec<Vec<Node>> },
        Backref(usize),
        Repeat {
            atom: Box<Node>,
            min: usize,
            max: Option<usize>,
            lazy: bool,
        },
    }

    #[derive(Clone)]
    pub struct CompiledGrepRegex {
        branches: Vec<Vec<Node>>,
        num_groups: usize,
        ignore_case: bool,
        utf8: bool,
        newline_anchor: bool,
        anchored_start: bool,
    }

    #[derive(Clone, PartialEq, Eq)]
    struct MatchState {
        pos: usize,
        caps: Vec<Option<(usize, usize)>>,
    }

    #[inline]
    fn set_bitmap(bitmap: &mut [u64; 4], b: u8) {
        bitmap[(b >> 6) as usize] |= 1u64 << (b & 63);
    }

    fn static_posix_name(name: &[u8]) -> Option<&'static [u8]> {
        match name {
            b"alnum" => Some(b"alnum"),
            b"alpha" => Some(b"alpha"),
            b"blank" => Some(b"blank"),
            b"cntrl" => Some(b"cntrl"),
            b"digit" => Some(b"digit"),
            b"graph" => Some(b"graph"),
            b"lower" => Some(b"lower"),
            b"print" => Some(b"print"),
            b"punct" => Some(b"punct"),
            b"space" => Some(b"space"),
            b"upper" => Some(b"upper"),
            b"xdigit" => Some(b"xdigit"),
            _ => None,
        }
    }

    fn parse_collating_or_equiv(pat: &[u8], i: usize, kind: u8) -> Result<(u8, usize), Vec<u8>> {
        let mut k = i + 2;
        while k + 1 < pat.len() && !(pat[k] == kind && pat[k + 1] == b']') {
            k += 1;
        }
        if k + 1 >= pat.len() {
            return Err(b"Unmatched [ or [^".to_vec());
        }
        let inner = &pat[i + 2..k];
        if inner.len() != 1 {
            return Err(b"Invalid collation character".to_vec());
        }
        Ok((inner[0], k + 2))
    }

    fn check_bare_posix_class_err(pat: &[u8], start: usize) -> Option<Vec<u8>> {
        if start < pat.len() && pat[start] == b':' {
            let mut k = start + 1;
            while k < pat.len() && pat[k].is_ascii_alphabetic() {
                k += 1;
            }
            if k > start + 1 && k + 1 < pat.len() && pat[k] == b':' && pat[k + 1] == b']' {
                let cname = &pat[start + 1..k];
                if is_posix_class_name(cname) {
                    let s = core::str::from_utf8(cname).unwrap_or("space");
                    return Some(
                        format!("character class syntax is [[:{s}:]], not [:{s}:]").into_bytes(),
                    );
                }
            }
        }
        None
    }

    fn parse_bracket(
        pat: &[u8],
        start: usize,
        opts: CompileOpts,
    ) -> Result<(CharMatcher, usize), Vec<u8>> {
        let n = pat.len();
        let mut i = start;
        if i >= n {
            return Err(b"Unmatched [ or [^".to_vec());
        }
        if !matches!(opts.syntax, Syntax::Perl) {
            if let Some(err) = check_bare_posix_class_err(pat, start) {
                return Err(err);
            }
        }
        let mut negated = false;
        if pat[i] == b'^' {
            negated = true;
            i += 1;
        }
        let content_start = i;
        let mut bitmap = [0u64; 4];
        let mut posix_classes = Vec::new();
        let mut extra_chars = Vec::new();
        while i < n {
            if pat[i] == b']' && i > content_start {
                if opts.icase {
                    for b in b'a'..=b'z' {
                        let lo = ((bitmap[(b >> 6) as usize] >> (b & 63)) & 1) != 0;
                        let up_b = b.to_ascii_uppercase();
                        let up = ((bitmap[(up_b >> 6) as usize] >> (up_b & 63)) & 1) != 0;
                        if lo || up {
                            set_bitmap(&mut bitmap, b);
                            set_bitmap(&mut bitmap, up_b);
                        }
                    }
                }
                return Ok((
                    CharMatcher::Class {
                        negated,
                        bitmap,
                        posix_classes,
                        extra_chars,
                        no_newline: matches!(opts.syntax, Syntax::Perl) && !opts.dot_newline,
                    },
                    i + 1,
                ));
            }
            if pat[i] == b'[' && i + 1 < n && pat[i + 1] == b':' {
                let mut k = i + 2;
                while k < n && pat[k].is_ascii_alphabetic() {
                    k += 1;
                }
                if k > i + 2 && k + 1 < n && pat[k] == b':' && pat[k + 1] == b']' {
                    let cname = &pat[i + 2..k];
                    let Some(sc) = static_posix_name(cname) else {
                        return Err(b"Invalid character class name".to_vec());
                    };
                    posix_classes.push(sc);
                    for b in 0u8..=255 {
                        if match_posix_class(sc, b) {
                            set_bitmap(&mut bitmap, b);
                        }
                    }
                    i = k + 2;
                    continue;
                }
            }
            if matches!(opts.syntax, Syntax::Perl) && pat[i] == b'\\' && i + 1 < n {
                let esc = pat[i + 1];
                i += 2;
                match esc {
                    b'd' => {
                        for b in b'0'..=b'9' {
                            set_bitmap(&mut bitmap, b);
                        }
                    }
                    b'D' => {
                        for b in 0u8..=255 {
                            if !b.is_ascii_digit() {
                                set_bitmap(&mut bitmap, b);
                            }
                        }
                    }
                    b'w' => {
                        for b in 0u8..=255 {
                            if is_word_byte(b) {
                                set_bitmap(&mut bitmap, b);
                            }
                        }
                    }
                    b'W' => {
                        for b in 0u8..=255 {
                            if !is_word_byte(b) {
                                set_bitmap(&mut bitmap, b);
                            }
                        }
                    }
                    b's' => {
                        for b in [b' ', b'\t', b'\n', b'\r', 0x0b, 0x0c] {
                            set_bitmap(&mut bitmap, b);
                        }
                    }
                    b'S' => {
                        for b in 0u8..=255 {
                            if !matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
                                set_bitmap(&mut bitmap, b);
                            }
                        }
                    }
                    b'n' => set_bitmap(&mut bitmap, b'\n'),
                    b'r' => set_bitmap(&mut bitmap, b'\r'),
                    b't' => set_bitmap(&mut bitmap, b'\t'),
                    other => set_bitmap(&mut bitmap, other),
                }
                continue;
            }
            if opts.utf8 && pat[i] >= 0x80 {
                if let Some((ch, clen)) = decode_utf8(pat, i) {
                    extra_chars.push(ch);
                    i += clen;
                    continue;
                }
            }
            let (first, after_first) =
                if pat[i] == b'[' && i + 1 < n && (pat[i + 1] == b'.' || pat[i + 1] == b'=') {
                    parse_collating_or_equiv(pat, i, pat[i + 1])?
                } else {
                    (pat[i], i + 1)
                };
            if after_first + 1 < n && pat[after_first] == b'-' && pat[after_first + 1] != b']' {
                let rstart = after_first + 1;
                let (last, after_last) = if pat[rstart] == b'['
                    && rstart + 1 < n
                    && (pat[rstart + 1] == b'.' || pat[rstart + 1] == b'=')
                {
                    parse_collating_or_equiv(pat, rstart, pat[rstart + 1])?
                } else {
                    (pat[rstart], rstart + 1)
                };
                if first > last {
                    return Err(b"Invalid range end".to_vec());
                }
                for b in first..=last {
                    set_bitmap(&mut bitmap, b);
                }
                i = after_last;
            } else {
                set_bitmap(&mut bitmap, first);
                i = after_first;
            }
        }
        Err(b"Unmatched [ or [^".to_vec())
    }

    fn parse_dup_uint(pat: &[u8], mut i: usize) -> Result<(Option<usize>, usize), Vec<u8>> {
        if i >= pat.len() || !pat[i].is_ascii_digit() {
            return Ok((None, i));
        }
        let mut val = 0usize;
        while i < pat.len() && pat[i].is_ascii_digit() {
            val = val
                .saturating_mul(10)
                .saturating_add(usize::from(pat[i] - b'0'));
            i += 1;
        }
        if val > RE_DUP_MAX {
            return Err(b"Invalid content of \\{\\}".to_vec());
        }
        Ok((Some(val), i))
    }

    struct Parser<'a> {
        pat: &'a [u8],
        pos: usize,
        opts: CompileOpts,
        next_group: usize,
        closed_groups: usize,
    }

    impl<'a> Parser<'a> {
        fn is_ere(&self) -> bool {
            !matches!(self.opts.syntax, Syntax::Basic)
        }

        fn is_perl(&self) -> bool {
            matches!(self.opts.syntax, Syntax::Perl)
        }

        fn parse_branches(&mut self, in_group: bool) -> Result<Vec<Vec<Node>>, Vec<u8>> {
            let mut branches = Vec::new();
            let is_ere = self.is_ere();
            loop {
                let seq = self.parse_seq(in_group)?;
                branches.push(seq);
                if is_ere && self.pos < self.pat.len() && self.pat[self.pos] == b'|' {
                    self.pos += 1;
                    continue;
                }
                if !is_ere
                    && self.pos + 1 < self.pat.len()
                    && self.pat[self.pos] == b'\\'
                    && self.pat[self.pos + 1] == b'|'
                {
                    self.pos += 2;
                    continue;
                }
                break;
            }
            Ok(branches)
        }

        fn at_branch_end(&self, idx: usize) -> bool {
            if idx >= self.pat.len() {
                return true;
            }
            if self.is_ere() {
                return self.pat[idx] == b'|' || self.pat[idx] == b')';
            }
            idx + 1 < self.pat.len()
                && self.pat[idx] == b'\\'
                && (self.pat[idx + 1] == b'|' || self.pat[idx + 1] == b')')
        }

        fn parse_seq(&mut self, in_group: bool) -> Result<Vec<Node>, Vec<u8>> {
            let mut nodes = Vec::new();
            let is_ere = self.is_ere();
            let is_perl = self.is_perl();
            let dot_newline = self.opts.dot_newline;

            while self.pos < self.pat.len() {
                if is_ere {
                    let b = self.pat[self.pos];
                    if b == b'|' {
                        break;
                    }
                    if b == b')' && in_group {
                        break;
                    }
                } else if self.pos + 1 < self.pat.len() && self.pat[self.pos] == b'\\' {
                    let esc = self.pat[self.pos + 1];
                    if esc == b'|' {
                        break;
                    }
                    if esc == b')' {
                        if in_group {
                            break;
                        }
                        return Err(b"Unmatched ) or \\)".to_vec());
                    }
                }

                let mut is_bre_anchor = false;
                let atom = if self.pat[self.pos] == b'[' {
                    let (m, next_pos) = parse_bracket(self.pat, self.pos + 1, self.opts)?;
                    self.pos = next_pos;
                    Node::Match(m)
                } else if self.pat[self.pos] == b'.' {
                    self.pos += 1;
                    Node::Match(CharMatcher::Any { dot_newline })
                } else if self.pat[self.pos] == b'^' && (is_ere || nodes.is_empty()) {
                    self.pos += 1;
                    is_bre_anchor = !is_ere;
                    Node::AnchorStart
                } else if self.pat[self.pos] == b'$'
                    && (is_ere || self.at_branch_end(self.pos + 1))
                {
                    self.pos += 1;
                    is_bre_anchor = !is_ere;
                    Node::AnchorEnd
                } else if is_ere && self.pat[self.pos] == b'(' {
                    self.pos += 1;
                    if is_perl && self.pat[self.pos..].starts_with(b"?:") {
                        self.pos += 2;
                        let inner = self.parse_branches(true)?;
                        if self.pos >= self.pat.len() || self.pat[self.pos] != b')' {
                            return Err(b"Unmatched ( or \\(".to_vec());
                        }
                        self.pos += 1;
                        Node::Group {
                            id: 0,
                            branches: inner,
                        }
                    } else if is_perl
                        && (self.pat[self.pos..].starts_with(b"?=")
                            || self.pat[self.pos..].starts_with(b"?!"))
                    {
                        let positive = self.pat[self.pos + 1] == b'=';
                        self.pos += 2;
                        let inner = self.parse_branches(true)?;
                        if self.pos >= self.pat.len() || self.pat[self.pos] != b')' {
                            return Err(b"Unmatched ( or \\(".to_vec());
                        }
                        self.pos += 1;
                        nodes.push(Node::Lookahead {
                            positive,
                            branches: inner,
                        });
                        continue;
                    } else if is_perl
                        && (self.pat[self.pos..].starts_with(b"?<=")
                            || self.pat[self.pos..].starts_with(b"?<!"))
                    {
                        let positive = self.pat[self.pos + 2] == b'=';
                        self.pos += 3;
                        let inner = self.parse_branches(true)?;
                        if self.pos >= self.pat.len() || self.pat[self.pos] != b')' {
                            return Err(b"Unmatched ( or \\(".to_vec());
                        }
                        self.pos += 1;
                        nodes.push(Node::Lookbehind {
                            positive,
                            branches: inner,
                        });
                        continue;
                    } else {
                        self.next_group += 1;
                        let gid = self.next_group;
                        let inner = self.parse_branches(true)?;
                        if self.pos >= self.pat.len() || self.pat[self.pos] != b')' {
                            return Err(b"Unmatched ( or \\(".to_vec());
                        }
                        self.pos += 1;
                        self.closed_groups = self.closed_groups.max(gid);
                        Node::Group {
                            id: gid,
                            branches: inner,
                        }
                    }
                } else if self.pat[self.pos] == b'\\' {
                    if self.pos + 1 >= self.pat.len() {
                        return Err(b"Trailing backslash".to_vec());
                    }
                    let esc = self.pat[self.pos + 1];
                    self.pos += 2;
                    if is_ere {
                        match esc {
                            b'1'..=b'9' => {
                                let gid = usize::from(esc - b'0');
                                if gid > self.closed_groups {
                                    let msg: &[u8] = if is_perl {
                                        b"reference to non-existent subpattern"
                                    } else {
                                        b"Invalid back reference"
                                    };
                                    return Err(msg.to_vec());
                                }
                                Node::Backref(gid)
                            }
                            b'd' => Node::Match(CharMatcher::Digit { negated: false }),
                            b'D' => Node::Match(CharMatcher::Digit { negated: true }),
                            b'w' => Node::Match(CharMatcher::Word { negated: false }),
                            b'W' => Node::Match(CharMatcher::Word { negated: true }),
                            b's' => Node::Match(CharMatcher::Space { negated: false }),
                            b'S' => Node::Match(CharMatcher::Space { negated: true }),
                            b'p' | b'P'
                                if is_perl
                                    && self.pos < self.pat.len()
                                    && self.pat[self.pos] == b'{' =>
                            {
                                let negated = esc == b'P';
                                if let Some(close) =
                                    self.pat[self.pos..].iter().position(|&b| b == b'}')
                                {
                                    let prop = &self.pat[self.pos + 1..self.pos + close];
                                    self.pos += close + 1;
                                    if prop == b"S" {
                                        Node::Match(CharMatcher::PropSymbol { negated })
                                    } else {
                                        Node::Match(CharMatcher::Any { dot_newline })
                                    }
                                } else {
                                    Node::Match(CharMatcher::Literal(esc))
                                }
                            }
                            b'n' => Node::Match(CharMatcher::Literal(b'\n')),
                            b'r' => Node::Match(CharMatcher::Literal(b'\r')),
                            b't' => Node::Match(CharMatcher::Literal(b'\t')),
                            b'b' => {
                                nodes.push(Node::WordBoundary {
                                    want_boundary: true,
                                });
                                continue;
                            }
                            b'B' => {
                                nodes.push(Node::WordBoundary {
                                    want_boundary: false,
                                });
                                continue;
                            }
                            b'<' => {
                                nodes.push(Node::WordStart);
                                continue;
                            }
                            b'>' => {
                                nodes.push(Node::WordEnd);
                                continue;
                            }
                            other if self.opts.icase => {
                                Node::Match(CharMatcher::LiteralIcase(other.to_ascii_lowercase()))
                            }
                            other => Node::Match(CharMatcher::Literal(other)),
                        }
                    } else {
                        match esc {
                            b'(' => {
                                self.next_group += 1;
                                let gid = self.next_group;
                                let inner = self.parse_branches(true)?;
                                if self.pos + 1 >= self.pat.len()
                                    || self.pat[self.pos] != b'\\'
                                    || self.pat[self.pos + 1] != b')'
                                {
                                    return Err(b"Unmatched ( or \\(".to_vec());
                                }
                                self.pos += 2;
                                self.closed_groups = self.closed_groups.max(gid);
                                Node::Group {
                                    id: gid,
                                    branches: inner,
                                }
                            }
                            b'1'..=b'9' => {
                                let gid = usize::from(esc - b'0');
                                if gid > self.closed_groups {
                                    return Err(b"Invalid back reference".to_vec());
                                }
                                Node::Backref(gid)
                            }
                            b'w' => Node::Match(CharMatcher::Word { negated: false }),
                            b'W' => Node::Match(CharMatcher::Word { negated: true }),
                            b's' => Node::Match(CharMatcher::Space { negated: false }),
                            b'S' => Node::Match(CharMatcher::Space { negated: true }),
                            b'n' => Node::Match(CharMatcher::Literal(b'\n')),
                            b't' => Node::Match(CharMatcher::Literal(b'\t')),
                            b'b' => {
                                nodes.push(Node::WordBoundary {
                                    want_boundary: true,
                                });
                                continue;
                            }
                            b'B' => {
                                nodes.push(Node::WordBoundary {
                                    want_boundary: false,
                                });
                                continue;
                            }
                            b'<' => {
                                nodes.push(Node::WordStart);
                                continue;
                            }
                            b'>' => {
                                nodes.push(Node::WordEnd);
                                continue;
                            }
                            other if self.opts.icase => {
                                Node::Match(CharMatcher::LiteralIcase(other.to_ascii_lowercase()))
                            }
                            other => Node::Match(CharMatcher::Literal(other)),
                        }
                    }
                } else if self.opts.utf8 && self.pat[self.pos] >= 0x80 {
                    if let Some((ch, clen)) = decode_utf8(self.pat, self.pos) {
                        self.pos += clen;
                        Node::Match(CharMatcher::Utf8Literal {
                            ch,
                            icase: self.opts.icase,
                        })
                    } else {
                        let ch = self.pat[self.pos];
                        self.pos += 1;
                        Node::Match(CharMatcher::Literal(ch))
                    }
                } else {
                    let ch = self.pat[self.pos];
                    self.pos += 1;
                    if self.opts.icase {
                        Node::Match(CharMatcher::LiteralIcase(ch.to_ascii_lowercase()))
                    } else {
                        Node::Match(CharMatcher::Literal(ch))
                    }
                };

                if is_bre_anchor {
                    nodes.push(atom);
                    continue;
                }

                let mut node = atom;
                loop {
                    let take_lazy = |s: &mut Self| -> bool {
                        if is_perl && s.pos < s.pat.len() && s.pat[s.pos] == b'?' {
                            s.pos += 1;
                            true
                        } else {
                            false
                        }
                    };
                    if self.pos < self.pat.len() && self.pat[self.pos] == b'*' {
                        self.pos += 1;
                        let lazy = take_lazy(self);
                        node = Node::Repeat {
                            atom: Box::new(node),
                            min: 0,
                            max: None,
                            lazy,
                        };
                    } else if is_ere && self.pos < self.pat.len() && self.pat[self.pos] == b'+' {
                        self.pos += 1;
                        let lazy = take_lazy(self);
                        node = Node::Repeat {
                            atom: Box::new(node),
                            min: 1,
                            max: None,
                            lazy,
                        };
                    } else if is_ere && self.pos < self.pat.len() && self.pat[self.pos] == b'?' {
                        self.pos += 1;
                        let lazy = take_lazy(self);
                        node = Node::Repeat {
                            atom: Box::new(node),
                            min: 0,
                            max: Some(1),
                            lazy,
                        };
                    } else if !is_ere
                        && self.pos + 1 < self.pat.len()
                        && self.pat[self.pos] == b'\\'
                        && (self.pat[self.pos + 1] == b'+' || self.pat[self.pos + 1] == b'?')
                    {
                        let op = self.pat[self.pos + 1];
                        self.pos += 2;
                        node = Node::Repeat {
                            atom: Box::new(node),
                            min: if op == b'+' { 1 } else { 0 },
                            max: if op == b'+' { None } else { Some(1) },
                            lazy: false,
                        };
                    } else if is_ere && self.pos < self.pat.len() && self.pat[self.pos] == b'{' {
                        let save = self.pos;
                        // Check if this is syntactically a valid {min} or {min,max} brace interval
                        let mut k = self.pos + 1;
                        let mut has_min = false;
                        while k < self.pat.len() && self.pat[k].is_ascii_digit() {
                            has_min = true;
                            k += 1;
                        }
                        let mut is_interval = false;
                        if has_min {
                            if k < self.pat.len() && self.pat[k] == b'}' {
                                is_interval = true;
                            } else if k < self.pat.len() && self.pat[k] == b',' {
                                k += 1;
                                while k < self.pat.len() && self.pat[k].is_ascii_digit() {
                                    k += 1;
                                }
                                if k < self.pat.len() && self.pat[k] == b'}' {
                                    is_interval = true;
                                }
                            }
                        }
                        if is_interval {
                            let (min_opt, p1) = parse_dup_uint(self.pat, self.pos + 1)?;
                            let min_val = min_opt.unwrap();
                            let mut cur = p1;
                            let max_opt = if cur < self.pat.len() && self.pat[cur] == b',' {
                                cur += 1;
                                let (m2, p2) = parse_dup_uint(self.pat, cur)?;
                                cur = p2;
                                m2
                            } else {
                                Some(min_val)
                            };
                            if let Some(mx) = max_opt {
                                if mx < min_val {
                                    return Err(b"Invalid content of \\{\\}".to_vec());
                                }
                            }
                            self.pos = cur + 1;
                            let lazy = take_lazy(self);
                            node = Node::Repeat {
                                atom: Box::new(node),
                                min: min_val,
                                max: max_opt,
                                lazy,
                            };
                            continue;
                        }
                        self.pos = save;
                        break;
                    } else if !is_ere
                        && self.pos + 1 < self.pat.len()
                        && self.pat[self.pos] == b'\\'
                        && self.pat[self.pos + 1] == b'{'
                    {
                        let (min_opt, p1) = parse_dup_uint(self.pat, self.pos + 2)?;
                        let min_val = match min_opt {
                            Some(v) => v,
                            None => {
                                if p1 < self.pat.len() && self.pat[p1] == b',' {
                                    0
                                } else {
                                    return Err(b"Invalid content of \\{\\}".to_vec());
                                }
                            }
                        };
                        let mut cur = p1;
                        let max_opt = if cur < self.pat.len() && self.pat[cur] == b',' {
                            cur += 1;
                            let (m2, p2) = parse_dup_uint(self.pat, cur)?;
                            cur = p2;
                            m2
                        } else {
                            Some(min_val)
                        };
                        if cur + 1 >= self.pat.len() {
                            return Err(b"Unmatched \\{".to_vec());
                        }
                        if self.pat[cur] != b'\\' || self.pat[cur + 1] != b'}' {
                            return Err(b"Invalid content of \\{\\}".to_vec());
                        }
                        if let Some(mx) = max_opt {
                            if mx < min_val {
                                return Err(b"Invalid content of \\{\\}".to_vec());
                            }
                        }
                        self.pos = cur + 2;
                        node = Node::Repeat {
                            atom: Box::new(node),
                            min: min_val,
                            max: max_opt,
                            lazy: false,
                        };
                    } else {
                        break;
                    }
                }
                nodes.push(node);
            }
            Ok(nodes)
        }
    }

    pub fn compile(pattern: &[u8], opts: CompileOpts) -> Result<CompiledGrepRegex, Vec<u8>> {
        let mut pat = pattern;
        if matches!(opts.syntax, Syntax::Perl) {
            if let Some(rest) = pat.strip_prefix(b"(*UTF)") {
                pat = rest;
            }
        }
        let mut parser = Parser {
            pat,
            pos: 0,
            opts,
            next_group: 0,
            closed_groups: 0,
        };
        let branches = parser.parse_branches(false)?;
        if parser.pos < pat.len() {
            return Err(b"Unmatched ) or \\)".to_vec());
        }
        let anchored_start = !branches.is_empty()
            && branches
                .iter()
                .all(|b| matches!(b.first(), Some(Node::AnchorStart)));
        Ok(CompiledGrepRegex {
            branches,
            num_groups: parser.next_group,
            ignore_case: opts.icase,
            utf8: opts.utf8,
            newline_anchor: opts.dot_newline,
            anchored_start,
        })
    }

    #[inline]
    fn push_unique_state(out: &mut Vec<MatchState>, st: MatchState) {
        if !out.contains(&st) {
            out.push(st);
        }
    }

    fn match_seq_states(
        nodes: &[Node],
        hay: &[u8],
        init: MatchState,
        newline_anchor: bool,
        ignore_case: bool,
        utf8: bool,
    ) -> Vec<MatchState> {
        let mut states = vec![init];
        for node in nodes {
            let mut next = Vec::new();
            for st in states {
                match_node_states(node, hay, st, newline_anchor, ignore_case, utf8, &mut next);
            }
            if next.is_empty() {
                return next;
            }
            states = next;
        }
        states
    }

    fn word_flags_at(hay: &[u8], pos: usize, utf8: bool) -> (bool, bool) {
        if !utf8 {
            let left = pos > 0 && is_word_byte(hay[pos - 1]);
            let right = pos < hay.len() && is_word_byte(hay[pos]);
            return (left, right);
        }
        let left = decode_utf8_back(hay, pos).is_some_and(|(ch, _)| is_word_char(ch));
        let right = decode_utf8(hay, pos).is_some_and(|(ch, _)| is_word_char(ch));
        (left, right)
    }

    fn match_node_states(
        node: &Node,
        hay: &[u8],
        st: MatchState,
        newline_anchor: bool,
        ignore_case: bool,
        utf8: bool,
        out: &mut Vec<MatchState>,
    ) {
        let pos = st.pos;
        match node {
            Node::AnchorStart => {
                if pos == 0 || (newline_anchor && hay[pos - 1] == b'\n') {
                    push_unique_state(out, st);
                }
            }
            Node::AnchorEnd => {
                if pos == hay.len() || (newline_anchor && hay[pos] == b'\n') {
                    push_unique_state(out, st);
                }
            }
            Node::WordBoundary { want_boundary } => {
                let (left, right) = word_flags_at(hay, pos, utf8);
                if (left != right) == *want_boundary {
                    push_unique_state(out, st);
                }
            }
            Node::WordStart => {
                let (left, right) = word_flags_at(hay, pos, utf8);
                if !left && right {
                    push_unique_state(out, st);
                }
            }
            Node::WordEnd => {
                let (left, right) = word_flags_at(hay, pos, utf8);
                if left && !right {
                    push_unique_state(out, st);
                }
            }
            Node::Match(cm) => {
                if let Some(next_pos) = cm.match_step(hay, pos, utf8) {
                    let mut ns = st;
                    ns.pos = next_pos;
                    push_unique_state(out, ns);
                }
            }
            Node::Group { id, branches } => {
                let gid = *id;
                for br in branches {
                    for mut ns in
                        match_seq_states(br, hay, st.clone(), newline_anchor, ignore_case, utf8)
                    {
                        if gid >= 1 && gid <= ns.caps.len() {
                            ns.caps[gid - 1] = Some((pos, ns.pos));
                        }
                        push_unique_state(out, ns);
                    }
                }
            }
            Node::Lookahead { positive, branches } => {
                let matched = match_branches(
                    branches,
                    hay,
                    pos,
                    newline_anchor,
                    st.caps.len(),
                    ignore_case,
                    utf8,
                )
                .is_some();
                if matched == *positive {
                    push_unique_state(out, st);
                }
            }
            Node::Lookbehind { positive, branches } => {
                let mut matched = false;
                let mut start = pos;
                loop {
                    let init = MatchState {
                        pos: start,
                        caps: vec![None; st.caps.len()],
                    };
                    for br in branches {
                        if match_seq_states(br, hay, init.clone(), newline_anchor, ignore_case, utf8)
                            .iter()
                            .any(|res| res.pos == pos)
                        {
                            matched = true;
                            break;
                        }
                    }
                    if matched || start == 0 {
                        break;
                    }
                    start -= 1;
                }
                if matched == *positive {
                    push_unique_state(out, st);
                }
            }
            Node::Backref(gid) => {
                if *gid >= 1 && *gid <= st.caps.len() {
                    if let Some((s, e)) = st.caps[*gid - 1] {
                        let sub = &hay[s..e];
                        let ok = if ignore_case {
                            hay.len() - pos >= sub.len()
                                && hay[pos..pos + sub.len()].eq_ignore_ascii_case(sub)
                        } else {
                            hay[pos..].starts_with(sub)
                        };
                        if ok {
                            let mut ns = st;
                            ns.pos = pos + sub.len();
                            push_unique_state(out, ns);
                        }
                    }
                }
            }
            Node::Repeat { atom, min, max, lazy } => {
                let mut layers: Vec<Vec<MatchState>> = Vec::new();
                let mut cur = vec![st];
                let mut step = 0usize;
                if *min == 0 {
                    layers.push(cur.clone());
                }
                loop {
                    if let Some(mx) = max {
                        if step >= *mx {
                            break;
                        }
                    }
                    let mut next = Vec::new();
                    for cst in &cur {
                        match_node_states(
                            atom,
                            hay,
                            cst.clone(),
                            newline_anchor,
                            ignore_case,
                            utf8,
                            &mut next,
                        );
                    }
                    if next.is_empty() || next == cur {
                        break;
                    }
                    step += 1;
                    if step >= *min {
                        layers.push(next.clone());
                    }
                    cur = next;
                }
                if *lazy {
                    for layer in layers {
                        for ns in layer {
                            push_unique_state(out, ns);
                        }
                    }
                } else {
                    for layer in layers.into_iter().rev() {
                        for ns in layer {
                            push_unique_state(out, ns);
                        }
                    }
                }
            }
        }
    }

    fn match_branches(
        branches: &[Vec<Node>],
        hay: &[u8],
        pos: usize,
        newline_anchor: bool,
        num_groups: usize,
        ignore_case: bool,
        utf8: bool,
    ) -> Option<MatchState> {
        let init = MatchState {
            pos,
            caps: vec![None; num_groups],
        };
        let mut best: Option<MatchState> = None;
        for branch in branches {
            for st in match_seq_states(
                branch,
                hay,
                init.clone(),
                newline_anchor,
                ignore_case,
                utf8,
            ) {
                let take = match &best {
                    None => true,
                    Some(b) => st.pos > b.pos,
                };
                if take {
                    best = Some(st);
                }
            }
        }
        best
    }

    impl CompiledGrepRegex {
        pub fn find_next(&self, hay: &[u8], start_from: usize) -> Option<(usize, usize)> {
            let mut start = start_from;
            if self.anchored_start {
                while start <= hay.len() {
                    if start == 0 || (self.newline_anchor && hay[start - 1] == b'\n') {
                        if let Some(st) = match_branches(
                            &self.branches,
                            hay,
                            start,
                            self.newline_anchor,
                            self.num_groups,
                            self.ignore_case,
                            self.utf8,
                        ) {
                            return Some((start, st.pos));
                        }
                    }
                    if !self.newline_anchor {
                        break;
                    }
                    if start >= hay.len() {
                        break;
                    }
                    if let Some(rel) = hay[start..].iter().position(|&b| b == b'\n') {
                        start = start + rel + 1;
                    } else {
                        break;
                    }
                }
                return None;
            }
            while start <= hay.len() {
                if let Some(st) = match_branches(
                    &self.branches,
                    hay,
                    start,
                    self.newline_anchor,
                    self.num_groups,
                    self.ignore_case,
                    self.utf8,
                ) {
                    return Some((start, st.pos));
                }
                if start == hay.len() {
                    break;
                }
                if self.utf8 {
                    if let Some((_, clen)) = decode_utf8(hay, start) {
                        start += clen;
                    } else {
                        start += 1;
                    }
                } else {
                    start += 1;
                }
            }
            None
        }
    }
}

use grep_regex::{CompiledGrepRegex, CompileOpts, Syntax, decode_utf8, decode_utf8_back, is_word_byte, is_word_char};

#[derive(Clone)]
enum Pattern {
    Fixed(Vec<u8>),
    Regex(CompiledGrepRegex),
}

fn find_fixed(hay: &[u8], needle: &[u8], start: usize, icase: bool) -> Option<(usize, usize)> {
    if needle.is_empty() {
        return Some((start, start));
    }
    if start + needle.len() > hay.len() {
        return None;
    }
    if !icase {
        let first = needle[0];
        let end = hay.len() - needle.len();
        let mut i = start;
        while i <= end {
            if let Some(rel) = hay[i..=end].iter().position(|&b| b == first) {
                let p = i + rel;
                if &hay[p..p + needle.len()] == needle {
                    return Some((p, p + needle.len()));
                }
                i = p + 1;
            } else {
                break;
            }
        }
        return None;
    }
    let f_lo = ascii_fold_lower(needle[0]);
    for i in start..=(hay.len() - needle.len()) {
        if ascii_fold_lower(hay[i]) != f_lo {
            continue;
        }
        let eq = hay[i..i + needle.len()]
            .iter()
            .zip(needle.iter())
            .all(|(&a, &b)| ascii_fold_lower(a) == ascii_fold_lower(b));
        if eq {
            return Some((i, i + needle.len()));
        }
    }
    None
}

fn word_ok_at(line: &[u8], ms: usize, me: usize, utf8: bool) -> bool {
    if !utf8 {
        return (ms == 0 || !is_word_byte(line[ms - 1]))
            && (me == line.len() || !is_word_byte(line[me]));
    }
    let left_word = decode_utf8_back(line, ms).is_some_and(|(ch, _)| is_word_char(ch));
    let right_word = decode_utf8(line, me).is_some_and(|(ch, _)| is_word_char(ch));
    !left_word && !right_word
}

fn find_match_in_line(
    patterns: &[Pattern],
    line: &[u8],
    start: usize,
    icase: bool,
    word: bool,
    whole_line: bool,
    utf8: bool,
) -> Option<(usize, usize)> {
    let mut best: Option<(usize, usize)> = None;
    for pat in patterns {
        let mut s = start;
        while s <= line.len() {
            let found = match pat {
                Pattern::Fixed(f) => find_fixed(line, f, s, icase),
                Pattern::Regex(re) => re.find_next(line, s),
            };
            let Some((ms, me)) = found else {
                break;
            };
            let line_ok = !whole_line || (ms == 0 && me == line.len());
            let word_ok = !word || word_ok_at(line, ms, me, utf8);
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
    utf8: bool,
) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut pos = 0usize;
    while pos <= line.len() {
        let Some((ms, me)) =
            find_match_in_line(patterns, line, pos, icase, word, whole_line, utf8)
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

#[derive(Clone, Copy)]
struct ColorCfg {
    enabled: bool,
    ms: [u8; 32],
    ms_len: usize,
    mc: [u8; 32],
    mc_len: usize,
    fn_c: [u8; 32],
    fn_len: usize,
    ln_c: [u8; 32],
    ln_len: usize,
    bn_c: [u8; 32],
    bn_len: usize,
    se_c: [u8; 32],
    se_len: usize,
    sl_c: [u8; 32],
    sl_len: usize,
    cx_c: [u8; 32],
    cx_len: usize,
    no_el: bool,
    rv: bool,
}

fn set_cap_buf(buf: &mut [u8; 32], len: &mut usize, val: &[u8]) {
    let n = val.len().min(32);
    buf[..n].copy_from_slice(&val[..n]);
    *len = n;
}

impl ColorCfg {
    fn from_env(sys: &mut dyn Sys, prog: &[u8], enabled: bool) -> Self {
        let mut cfg = Self {
            enabled,
            ms: [0; 32],
            ms_len: 0,
            mc: [0; 32],
            mc_len: 0,
            fn_c: [0; 32],
            fn_len: 0,
            ln_c: [0; 32],
            ln_len: 0,
            bn_c: [0; 32],
            bn_len: 0,
            se_c: [0; 32],
            se_len: 0,
            sl_c: [0; 32],
            sl_len: 0,
            cx_c: [0; 32],
            cx_len: 0,
            no_el: false,
            rv: false,
        };
        set_cap_buf(&mut cfg.ms, &mut cfg.ms_len, b"01;31");
        set_cap_buf(&mut cfg.mc, &mut cfg.mc_len, b"01;31");
        set_cap_buf(&mut cfg.fn_c, &mut cfg.fn_len, b"35");
        set_cap_buf(&mut cfg.ln_c, &mut cfg.ln_len, b"32");
        set_cap_buf(&mut cfg.bn_c, &mut cfg.bn_len, b"32");
        set_cap_buf(&mut cfg.se_c, &mut cfg.se_len, b"36");
        if !enabled {
            return cfg;
        }
        let mut legacy_active = false;
        let mut legacy_val: Option<Vec<u8>> = None;
        if let Some(v) = sys.env_var(b"GREP_COLOR") {
            if !v.is_empty() && v.iter().all(|&b| b.is_ascii_digit() || b == b';') {
                set_cap_buf(&mut cfg.ms, &mut cfg.ms_len, &v);
                set_cap_buf(&mut cfg.mc, &mut cfg.mc_len, &v);
                legacy_active = true;
                legacy_val = Some(v);
            }
        }
        let mut ms_overridden = false;
        let mut mc_overridden = false;
        if let Some(colors) = sys.env_var(b"GREP_COLORS") {
            for item in colors.split(|&b| b == b':') {
                if item.is_empty() {
                    continue;
                }
                if let Some(eq) = item.iter().position(|&b| b == b'=') {
                    let k = &item[..eq];
                    let v = &item[eq + 1..];
                    match k {
                        b"mt" => {
                            set_cap_buf(&mut cfg.ms, &mut cfg.ms_len, v);
                            set_cap_buf(&mut cfg.mc, &mut cfg.mc_len, v);
                            ms_overridden = true;
                            mc_overridden = true;
                        }
                        b"ms" => {
                            set_cap_buf(&mut cfg.ms, &mut cfg.ms_len, v);
                            ms_overridden = true;
                        }
                        b"mc" => {
                            set_cap_buf(&mut cfg.mc, &mut cfg.mc_len, v);
                            mc_overridden = true;
                        }
                        b"fn" => set_cap_buf(&mut cfg.fn_c, &mut cfg.fn_len, v),
                        b"ln" => set_cap_buf(&mut cfg.ln_c, &mut cfg.ln_len, v),
                        b"bn" => set_cap_buf(&mut cfg.bn_c, &mut cfg.bn_len, v),
                        b"se" => set_cap_buf(&mut cfg.se_c, &mut cfg.se_len, v),
                        b"sl" => set_cap_buf(&mut cfg.sl_c, &mut cfg.sl_len, v),
                        b"cx" => set_cap_buf(&mut cfg.cx_c, &mut cfg.cx_len, v),
                        _ => {}
                    }
                } else if item == b"ne" {
                    cfg.no_el = true;
                } else if item == b"rv" {
                    cfg.rv = true;
                }
            }
        }
        if legacy_active && (!ms_overridden || !mc_overridden) {
            if let Some(lv) = legacy_val {
                let mut msg = Vec::new();
                msg.extend_from_slice(prog);
                msg.extend_from_slice(b": warning: GREP_COLOR='");
                msg.extend_from_slice(&lv);
                msg.extend_from_slice(b"' is deprecated; use GREP_COLORS='mt=");
                msg.extend_from_slice(&lv);
                msg.extend_from_slice(b"'\n");
                emit_stderr(sys, &msg);
            }
        }
        cfg
    }

    fn sgr_start(&self, out: &mut Vec<u8>, cap: &[u8]) {
        if !self.enabled || cap.is_empty() {
            return;
        }
        out.extend_from_slice(b"\x1b[");
        out.extend_from_slice(cap);
        out.push(b'm');
        if !self.no_el {
            out.extend_from_slice(b"\x1b[K");
        }
    }

    fn sgr_end(&self, out: &mut Vec<u8>, cap: &[u8]) {
        if !self.enabled || cap.is_empty() {
            return;
        }
        out.extend_from_slice(b"\x1b[m");
        if !self.no_el {
            out.extend_from_slice(b"\x1b[K");
        }
    }
}

fn glob_matches(glob: &[u8], path: &[u8], base: &[u8]) -> bool {
    let target = if glob.contains(&b'/') { path } else { base };
    fnmatch_noflags(glob, target)
}

#[allow(clippy::too_many_arguments)]
fn collect_recursive_files(
    sys: &dyn Sys,
    path: &[u8],
    is_root: bool,
    strip_dot_prefix: bool,
    follow_symlinks: bool,
    includes: &[Vec<u8>],
    excludes: &[Vec<u8>],
    exclude_dirs: &[Vec<u8>],
    visited_dirs: &mut Vec<(u64, u64)>,
    out: &mut Vec<Vec<u8>>,
    err_paths: &mut Vec<(Vec<u8>, i32)>,
) {
    if !is_root && !follow_symlinks {
        if let Ok(rustbox_sys::FileKind::Symlink) = sys.lstat_kind(path) {
            return;
        }
    }
    let st = match sys.stat(path, follow_symlinks || is_root) {
        Ok(s) => s,
        Err(e) => {
            err_paths.push((path.to_vec(), e));
            return;
        }
    };
    let kind = st.mode & 0o170000;
    if kind == 0o040000 {
        let base = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
        if !is_root && exclude_dirs.iter().any(|g| fnmatch_noflags(g, base)) {
            return;
        }
        if follow_symlinks && (st.dev != 0 || st.ino != 0) {
            let key = (st.dev, st.ino);
            if visited_dirs.contains(&key) {
                return;
            }
            visited_dirs.push(key);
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
            let child = if strip_dot_prefix && path == b"." {
                name
            } else {
                let mut c = path.to_vec();
                if !c.is_empty() && c[c.len() - 1] != b'/' {
                    c.push(b'/');
                }
                c.extend_from_slice(&name);
                c
            };
            collect_recursive_files(
                sys,
                &child,
                false,
                false,
                follow_symlinks,
                includes,
                excludes,
                exclude_dirs,
                visited_dirs,
                out,
                err_paths,
            );
        }
    } else {
        let base = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
        if !includes.is_empty() && !includes.iter().any(|g| glob_matches(g, path, base)) {
            return;
        }
        if excludes.iter().any(|g| glob_matches(g, path, base)) {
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

fn read_one_line_stdin(sys: &mut dyn Sys, delim: u8) -> Option<(Vec<u8>, bool)> {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    loop {
        match sys.read_stdin(&mut b) {
            Ok(0) => {
                return if line.is_empty() {
                    None
                } else {
                    Some((line, false))
                };
            }
            Ok(_) => {
                if b[0] == delim {
                    return Some((line, true));
                }
                line.push(b[0]);
            }
            Err(_) => {
                return if line.is_empty() {
                    None
                } else {
                    Some((line, false))
                };
            }
        }
    }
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

fn expand_digit_context_args<'a>(
    args: &'a [&'a [u8]],
    storage: &mut Vec<Vec<u8>>,
) -> Vec<usize> {
    // Returns encoded items; storage holds synthesized `--context=N` or option chunks.
    // Simpler: expand into storage directly and rebuild slices below.
    let mut out_indices = Vec::with_capacity(args.len());
    let mut after_double_dash = false;
    let mut expect_arg = false;
    for &a in args {
        if expect_arg {
            let idx = storage.len();
            storage.push(a.to_vec());
            out_indices.push(idx);
            expect_arg = false;
            continue;
        }
        if after_double_dash || !a.starts_with(b"-") || a == b"-" {
            let idx = storage.len();
            storage.push(a.to_vec());
            out_indices.push(idx);
            continue;
        }
        if a == b"--" {
            after_double_dash = true;
            let idx = storage.len();
            storage.push(a.to_vec());
            out_indices.push(idx);
            continue;
        }
        if a.starts_with(b"--") {
            let takes_arg = matches!(
                a,
                b"--regexp"
                    | b"--file"
                    | b"--max-count"
                    | b"--label"
                    | b"--binary-files"
                    | b"--directories"
                    | b"--devices"
                    | b"--include"
                    | b"--exclude"
                    | b"--exclude-from"
                    | b"--exclude-dir"
                    | b"--before-context"
                    | b"--after-context"
                    | b"--context"
                    | b"--group-separator"
            );
            if takes_arg {
                expect_arg = true;
            }
            let idx = storage.len();
            storage.push(a.to_vec());
            out_indices.push(idx);
            continue;
        }
        // Short option cluster: check for digits like `-4` or `-Eo1`
        if a.len() >= 2 && a[1..].iter().all(|b| b.is_ascii_digit()) {
            let mut syn = b"--context=".to_vec();
            syn.extend_from_slice(&a[1..]);
            let idx = storage.len();
            storage.push(syn);
            out_indices.push(idx);
            continue;
        }
        // Check if last short opt takes a required arg
        let mut i = 1usize;
        let mut has_digits = false;
        while i < a.len() {
            let ch = a[i];
            if matches!(ch, b'e' | b'f' | b'm' | b'd' | b'D' | b'X' | b'B' | b'A' | b'C') {
                if i + 1 == a.len() {
                    expect_arg = true;
                }
                break;
            }
            if ch.is_ascii_digit() {
                has_digits = true;
            }
            i += 1;
        }
        if !has_digits {
            let idx = storage.len();
            storage.push(a.to_vec());
            out_indices.push(idx);
        } else {
            let mut non_digits = Vec::new();
            let mut digits = Vec::new();
            let mut j = 1usize;
            while j < a.len() {
                let ch = a[j];
                if ch.is_ascii_digit() {
                    digits.push(ch);
                    j += 1;
                } else {
                    non_digits.push(ch);
                    if matches!(ch, b'e' | b'f' | b'm' | b'd' | b'D' | b'X' | b'B' | b'A' | b'C') {
                        non_digits.extend_from_slice(&a[j + 1..]);
                        if j + 1 == a.len() {
                            expect_arg = true;
                        }
                        break;
                    }
                    j += 1;
                }
            }
            if !non_digits.is_empty() {
                let mut cluster = b"-".to_vec();
                cluster.extend_from_slice(&non_digits);
                let idx = storage.len();
                storage.push(cluster);
                out_indices.push(idx);
            }
            if !digits.is_empty() {
                let mut syn = b"--context=".to_vec();
                syn.extend_from_slice(&digits);
                let idx = storage.len();
                storage.push(syn);
                out_indices.push(idx);
            }
        }
    }
    out_indices
}

#[derive(Clone, Copy)]
struct OutputOpts {
    delim: u8,
    only_matching: bool,
    invert: bool,
    show_fname: bool,
    null_after_name: bool,
    line_number: bool,
    byte_offset: bool,
    initial_tab: bool,
    offset_width: usize,
    icase: bool,
    word: bool,
    whole_line: bool,
    utf8: bool,
    color: ColorCfg,
}

fn format_offset_padded(val: usize, width: usize) -> Vec<u8> {
    let s = format!("{val}");
    let sb = s.as_bytes();
    if sb.len() >= width {
        sb.to_vec()
    } else {
        let mut out = vec![b' '; width - sb.len()];
        out.extend_from_slice(sb);
        out
    }
}

fn emit_line_head(
    out: &mut Vec<u8>,
    label: &[u8],
    line_no: usize,
    byte_off: usize,
    sep_ch: u8,
    content_len: usize,
    opts: OutputOpts,
) {
    if opts.show_fname {
        opts.color.sgr_start(out, &opts.color.fn_c[..opts.color.fn_len]);
        out.extend_from_slice(label);
        opts.color.sgr_end(out, &opts.color.fn_c[..opts.color.fn_len]);
        if opts.null_after_name {
            out.push(0);
        } else {
            opts.color.sgr_start(out, &opts.color.se_c[..opts.color.se_len]);
            out.push(sep_ch);
            opts.color.sgr_end(out, &opts.color.se_c[..opts.color.se_len]);
        }
    }
    if opts.line_number {
        opts.color.sgr_start(out, &opts.color.ln_c[..opts.color.ln_len]);
        out.extend_from_slice(&format_offset_padded(line_no, opts.offset_width));
        opts.color.sgr_end(out, &opts.color.ln_c[..opts.color.ln_len]);
        opts.color.sgr_start(out, &opts.color.se_c[..opts.color.se_len]);
        out.push(sep_ch);
        opts.color.sgr_end(out, &opts.color.se_c[..opts.color.se_len]);
    }
    if opts.byte_offset {
        opts.color.sgr_start(out, &opts.color.bn_c[..opts.color.bn_len]);
        out.extend_from_slice(&format_offset_padded(byte_off, opts.offset_width));
        opts.color.sgr_end(out, &opts.color.bn_c[..opts.color.bn_len]);
        opts.color.sgr_start(out, &opts.color.se_c[..opts.color.se_len]);
        out.push(sep_ch);
        opts.color.sgr_end(out, &opts.color.se_c[..opts.color.se_len]);
    }
    if opts.initial_tab
        && (opts.show_fname || opts.line_number || opts.byte_offset)
        && content_len != 0
    {
        out.push(b'\t');
    }
}

fn emit_line_with_color(
    out: &mut Vec<u8>,
    patterns: &[Pattern],
    label: &[u8],
    line_no: usize,
    line_start_off: usize,
    line: &[u8],
    selected: bool,
    opts: OutputOpts,
) {
    let sep_ch = if selected { b':' } else { b'-' };
    let line_color = if selected ^ opts.color.rv {
        &opts.color.sl_c[..opts.color.sl_len]
    } else {
        &opts.color.cx_c[..opts.color.cx_len]
    };
    let match_color = if selected {
        &opts.color.ms[..opts.color.ms_len]
    } else {
        &opts.color.mc[..opts.color.mc_len]
    };

    if opts.only_matching {
        let spans = find_all_matches_in_line(
            patterns,
            line,
            opts.icase,
            opts.word,
            opts.whole_line,
            opts.utf8,
        );
        for (ms, me) in spans {
            emit_line_head(out, label, line_no, line_start_off + ms, sep_ch, me - ms, opts);
            opts.color.sgr_start(out, match_color);
            out.extend_from_slice(&line[ms..me]);
            opts.color.sgr_end(out, match_color);
            out.push(opts.delim);
        }
        return;
    }

    emit_line_head(out, label, line_no, line_start_off, sep_ch, line.len(), opts);
    if opts.color.enabled && (!opts.invert || !selected) {
        let spans = find_all_matches_in_line(
            patterns,
            line,
            opts.icase,
            opts.word,
            opts.whole_line,
            opts.utf8,
        );
        if spans.is_empty() {
            opts.color.sgr_start(out, line_color);
            out.extend_from_slice(line);
            opts.color.sgr_end(out, line_color);
        } else {
            let mut cur = 0usize;
            for (ms, me) in spans {
                if ms > cur {
                    opts.color.sgr_start(out, line_color);
                    out.extend_from_slice(&line[cur..ms]);
                    opts.color.sgr_end(out, line_color);
                }
                opts.color.sgr_start(out, match_color);
                out.extend_from_slice(&line[ms..me]);
                opts.color.sgr_end(out, match_color);
                cur = me;
            }
            if cur < line.len() {
                opts.color.sgr_start(out, line_color);
                out.extend_from_slice(&line[cur..]);
                opts.color.sgr_end(out, line_color);
            }
        }
    } else {
        opts.color.sgr_start(out, line_color);
        out.extend_from_slice(line);
        opts.color.sgr_end(out, line_color);
    }
    out.push(opts.delim);
}

fn calc_offset_width(size: Option<i64>, initial_tab: bool, line_number: bool) -> usize {
    if !initial_tab {
        return 0;
    }
    let mut num = size.filter(|&s| s >= 0).unwrap_or(i64::MAX);
    if line_number && num < i64::MAX {
        num += 1;
    }
    let mut w = 0usize;
    loop {
        w += 1;
        num /= 10;
        if num == 0 {
            break;
        }
    }
    w
}

fn run_with_preset(
    program_name: &[u8],
    args: &[&[u8]],
    sys: &mut dyn Sys,
    preset: MatchMode,
) -> i32 {
    let mut mode = preset;
    let mut raw_pats: Vec<(Vec<u8>, Option<(Vec<u8>, usize)>)> = Vec::new();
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
    let mut dir_mode = DirMode::Read;
    let mut devices_skip = false;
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
    let mut context_set = false;
    let mut sep_line: Option<Vec<u8>> = Some(b"--".to_vec());
    let mut color_when = ColorWhen::Never;

    let mut arg_storage = Vec::new();
    let arg_indices = expand_digit_context_args(args, &mut arg_storage);
    let expanded_args: Vec<&[u8]> = arg_indices.iter().map(|&i| arg_storage[i].as_slice()).collect();

    let mut all_specs = Vec::with_capacity(GREP_SPECS.len() + GREP_EXTRA_SPECS.len());
    all_specs.extend_from_slice(&GREP_SPECS);
    all_specs.extend_from_slice(&GREP_EXTRA_SPECS);

    let locale = current_locale(sys);
    let utf8 = locale == LocaleKind::Utf8;

    let parsed = match parse_getopt_long(
        program_name,
        &expanded_args,
        &all_specs,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        locale,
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
                    raw_pats.push((sub.to_vec(), None));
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
                for (lidx, line) in data.split_inclusive(|&b| b == b'\n').enumerate() {
                    let clean = line.strip_suffix(b"\n").unwrap_or(line);
                    raw_pats.push((clean.to_vec(), Some((p.to_vec(), lidx + 1))));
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
            OptEvent::Option { val, .. } if val == b'r' as i32 => dir_mode = DirMode::Recurse,
            OptEvent::Option { val, .. } if val == b'R' as i32 => {
                dir_mode = DirMode::Recurse;
                follow_symlinks = true;
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'd' as i32 => {
                if a == b"recurse" {
                    dir_mode = DirMode::Recurse;
                } else if a == b"skip" {
                    dir_mode = DirMode::Skip;
                } else {
                    dir_mode = DirMode::Read;
                }
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'D' as i32 => {
                devices_skip = a == b"skip";
            }
            OptEvent::Option { val: 260, arg: Some(g) } => includes.push(g.to_vec()),
            OptEvent::Option { val: 261, arg: Some(g) } => excludes.push(g.to_vec()),
            OptEvent::Option { val: 262, arg: Some(g) } => {
                let clean = g.strip_suffix(b"/").unwrap_or(g);
                exclude_dirs.push(clean.to_vec());
            }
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
            OptEvent::Option { val, .. } if val == b'L' as i32 => {
                files_without = true;
                files_with = false;
            }
            OptEvent::Option { val, .. } if val == b'l' as i32 => {
                files_with = true;
                files_without = false;
            }
            OptEvent::Option { val, .. } if val == b'c' as i32 => count_only = true,
            OptEvent::Option { val, .. } if val == b'T' as i32 => initial_tab = true,
            OptEvent::Option { val, .. } if val == b'Z' as i32 => null_after_name = true,
            OptEvent::Option { val, arg: Some(a) } if val == b'B' as i32 => {
                before_ctx = parse_usize(a).unwrap_or(0);
                context_set = true;
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'A' as i32 => {
                after_ctx = parse_usize(a).unwrap_or(0);
                context_set = true;
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'C' as i32 => {
                let n = parse_usize(a).unwrap_or(0);
                before_ctx = n;
                after_ctx = n;
                context_set = true;
            }
            OptEvent::Option { val: 263, arg: Some(a) } => sep_line = Some(a.to_vec()),
            OptEvent::Option { val: 264, .. } => sep_line = None,
            OptEvent::Option { val: 265, arg } => {
                color_when = match arg {
                    None | Some(b"always") | Some(b"yes") | Some(b"force") => ColorWhen::Always,
                    Some(b"never") | Some(b"no") | Some(b"none") => ColorWhen::Never,
                    Some(b"auto") | Some(b"tty") | Some(b"if-tty") => ColorWhen::Auto,
                    Some(_) => ColorWhen::Never,
                };
            }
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
            raw_pats.push((sub.to_vec(), None));
        }
        file_ops = rest;
    }

    let color_enabled = match color_when {
        ColorWhen::Always => true,
        ColorWhen::Never => false,
        ColorWhen::Auto => sys.is_tty(1),
    };
    let color_cfg = ColorCfg::from_env(sys, program_name, color_enabled);

    let mut compiled = Vec::with_capacity(raw_pats.len());
    let mut compile_err = false;
    for (raw, loc) in raw_pats {
        match mode {
            MatchMode::Fixed => compiled.push(Pattern::Fixed(raw)),
            MatchMode::Basic | MatchMode::Extended | MatchMode::Perl => {
                let syn = match mode {
                    MatchMode::Basic => Syntax::Basic,
                    MatchMode::Extended => Syntax::Extended,
                    MatchMode::Perl => Syntax::Perl,
                    MatchMode::Fixed => unreachable!(),
                };
                match grep_regex::compile(
                    &raw,
                    CompileOpts {
                        syntax: syn,
                        icase,
                        utf8,
                        dot_newline: delim == 0,
                    },
                ) {
                    Ok(re) => compiled.push(Pattern::Regex(re)),
                    Err(err) => {
                        let mut msg = Vec::new();
                        msg.extend_from_slice(program_name);
                        msg.extend_from_slice(b": ");
                        if let Some((ref fname, lineno)) = loc {
                            msg.extend_from_slice(fname);
                            msg.extend_from_slice(format!(":{lineno}: ").as_bytes());
                        }
                        msg.extend_from_slice(&err);
                        msg.push(b'\n');
                        emit_stderr(sys, &msg);
                        compile_err = true;
                    }
                }
            }
        }
    }
    if compile_err {
        return 2;
    }

    let recursive = dir_mode == DirMode::Recurse;
    let mut targets: Vec<Option<Vec<u8>>> = Vec::new();
    let mut err_occurred = false;
    if file_ops.is_empty() {
        if recursive {
            let mut rec_files = Vec::new();
            let mut rec_errs = Vec::new();
            let mut visited = Vec::new();
            collect_recursive_files(
                sys,
                b".",
                true,
                true,
                follow_symlinks,
                &includes,
                &excludes,
                &exclude_dirs,
                &mut visited,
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
                let mut visited = Vec::new();
                collect_recursive_files(
                    sys,
                    op,
                    true,
                    false,
                    follow_symlinks,
                    &includes,
                    &excludes,
                    &exclude_dirs,
                    &mut visited,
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
                if (!includes.is_empty() && !includes.iter().any(|g| glob_matches(g, op, base)))
                    || excludes.iter().any(|g| glob_matches(g, op, base))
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

    let out_stat = sys.fstat_fd(1).ok().filter(|s| {
        (s.mode & 0o170000) == 0o100000 && (s.dev != 0 || s.ino != 0)
    });

    let skip_all_reads = max_count == Some(0)
        || compiled.is_empty()
        || (invert
            && compiled
                .iter()
                .any(|p| matches!(p, Pattern::Fixed(f) if f.is_empty())));

    for t in &targets {
        let label: &[u8] = match t {
            Some(p) => p.as_slice(),
            None => &stdin_label,
        };

        if skip_all_reads {
            if files_without {
                color_cfg.sgr_start(&mut stdout_buf, &color_cfg.fn_c[..color_cfg.fn_len]);
                stdout_buf.extend_from_slice(label);
                color_cfg.sgr_end(&mut stdout_buf, &color_cfg.fn_c[..color_cfg.fn_len]);
                stdout_buf.push(if null_after_name { 0 } else { b'\n' });
            } else if count_only && !files_with {
                if show_fname {
                    stdout_buf.extend_from_slice(label);
                    stdout_buf.push(if null_after_name { 0 } else { b':' });
                }
                stdout_buf.extend_from_slice(b"0\n");
            }
            continue;
        }

        let file_stat = if let Some(p) = t {
            match sys.stat(p, true) {
                Ok(s) => Some(s),
                Err(e) => {
                    emit_path_errno(sys, program_name, p, e, no_messages);
                    err_occurred = true;
                    continue;
                }
            }
        } else {
            sys.fstat_fd(0).ok()
        };

        if let Some(st) = file_stat {
            let kind = st.mode & 0o170000;
            if t.is_some() && kind == 0o040000 {
                if dir_mode == DirMode::Skip {
                    continue;
                }
                emit_path_errno(sys, program_name, label, 21, no_messages); // EISDIR
                err_occurred = true;
                continue;
            }
            if t.is_some()
                && devices_skip
                && matches!(kind, 0o010000 | 0o020000 | 0o060000 | 0o140000)
            {
                continue;
            }
            if !quiet && !files_with && !files_without {
                if let Some(ost) = out_stat {
                    if (st.dev != 0 || st.ino != 0) && st.dev == ost.dev && st.ino == ost.ino {
                        let mut msg = Vec::new();
                        msg.extend_from_slice(program_name);
                        msg.extend_from_slice(b": ");
                        msg.extend_from_slice(label);
                        msg.extend_from_slice(b": input file is also the output\n");
                        emit_stderr(sys, &msg);
                        return 2;
                    }
                }
            }
        }

        let offset_width = calc_offset_width(
            file_stat.map(|s| s.size),
            initial_tab,
            line_number,
        );
        let out_opts = OutputOpts {
            delim,
            only_matching,
            invert,
            show_fname,
            null_after_name,
            line_number,
            byte_offset,
            initial_tab,
            offset_width,
            icase,
            word,
            whole_line,
            utf8,
            color: color_cfg,
        };

        // Fast streaming mode when no context/only-complex-backtrack needed or stdin with -m
        let use_byte_stdin = t.is_none() && max_count.is_some() && after_ctx == 0;
        let data_opt = if use_byte_stdin {
            None
        } else {
            Some(match t {
                Some(p) => match sys.read_file(p) {
                    Ok(d) => d,
                    Err(e) => {
                        emit_path_errno(sys, program_name, p, e, no_messages);
                        err_occurred = true;
                        continue;
                    }
                },
                None => read_stdin_all(sys),
            })
        };

        if let Some(data) = data_opt {
            // Fast path when no context, no count/files_with/files_without, or standard streaming
            let mut selected_count = 0usize;
            let mut file_matched = false;
            let mut saw_binary = false;
            let mut saw_encoding_err = false;
            let mut prev_group_emitted = false;
            let mut prev_emitted_idx: Option<usize> = None;

            // Context ring buffer when before_ctx > 0 || after_ctx > 0
            let has_ctx = before_ctx > 0 || after_ctx > 0;
            let mut ctx_ring: Vec<(usize, usize, Vec<u8>, bool)> = Vec::new();
            let mut after_remaining = 0usize;
            let mut last_selected_end_offset = 0usize;
            let mut hit_max_count = false;

            let chunk_size = 65536usize;
            let mut chunk_pos = 0usize;
            let mut line_idx = 0usize;

            'chunk_loop: while chunk_pos < data.len() {
                let raw_end = (chunk_pos + chunk_size).min(data.len());
                let chunk_end = if raw_end < data.len() {
                    if let Some(rel) = data[raw_end..].iter().position(|&b| b == delim) {
                        raw_end + rel + 1
                    } else {
                        data.len()
                    }
                } else {
                    data.len()
                };
                let chunk = &data[chunk_pos..chunk_end];
                let chunk_has_nul = delim != 0
                    && binary_mode != BinaryMode::Text
                    && chunk.contains(&0);

                if chunk_has_nul {
                    if binary_mode == BinaryMode::WithoutMatch {
                        file_matched = false;
                        break 'chunk_loop;
                    }
                    saw_binary = true;
                }

                // Fast check: in -F !invert when chunk has no match for any needle at all, skip splitting lines!
                let can_skip_chunk = !invert
                    && !has_ctx
                    && after_remaining == 0
                    && mode == MatchMode::Fixed
                    && !compiled.is_empty()
                    && compiled.iter().all(|p| match p {
                        Pattern::Fixed(f) => {
                            !f.is_empty() && find_fixed(chunk, f, 0, icase).is_none()
                        }
                        Pattern::Regex(_) => false,
                    });
                if can_skip_chunk {
                    if line_number {
                        line_idx += chunk.iter().filter(|&&b| b == delim).count();
                        if chunk.last() != Some(&delim) {
                            line_idx += 1;
                        }
                    }
                    chunk_pos = chunk_end;
                    continue;
                }

                let mut pos_in_chunk = 0usize;
                while pos_in_chunk < chunk.len() {
                    let line_rel_end = chunk[pos_in_chunk..]
                        .iter()
                        .position(|&b| b == delim)
                        .map_or(chunk.len(), |r| pos_in_chunk + r);
                    let next_pos = if line_rel_end < chunk.len() {
                        line_rel_end + 1
                    } else {
                        chunk.len()
                    };
                    let line = &chunk[pos_in_chunk..line_rel_end];
                    let line_start_off = chunk_pos + pos_in_chunk;
                    let cur_line_no = line_idx + 1;

                    let reached_max = max_count.is_some_and(|mc| selected_count >= mc);
                    let matched = if reached_max && after_remaining == 0 {
                        break 'chunk_loop;
                    } else if reached_max {
                        false
                    } else {
                        find_match_in_line(&compiled, line, 0, icase, word, whole_line, utf8)
                            .is_some()
                    };
                    let sel = !reached_max && if invert { !matched } else { matched };

                    if sel {
                        file_matched = true;
                        any_selected = true;
                        selected_count += 1;
                        last_selected_end_offset = chunk_pos + next_pos;
                        if max_count.is_some_and(|mc| selected_count >= mc) {
                            hit_max_count = true;
                        }
                        if quiet && !saw_binary {
                            return 0;
                        }
                        if saw_binary {
                            break 'chunk_loop;
                        }
                        if utf8
                            && binary_mode != BinaryMode::Text
                            && core::str::from_utf8(line).is_err()
                        {
                            if binary_mode == BinaryMode::Binary {
                                saw_encoding_err = true;
                            }
                            if max_count.is_some_and(|mc| selected_count >= mc) {
                                break 'chunk_loop;
                            }
                            line_idx += 1;
                            pos_in_chunk = next_pos;
                            continue;
                        }
                        if !files_with && !files_without && !count_only {
                            if (!only_matching || invert) && !ctx_ring.is_empty() {
                                let first_ctx_idx = ctx_ring[0].0;
                                if (context_set)
                                    && prev_group_emitted
                                    && prev_emitted_idx.is_some_and(|p| p + 1 != first_ctx_idx)
                                {
                                    if let Some(ref sep) = sep_line {
                                        stdout_buf.extend_from_slice(sep);
                                        stdout_buf.push(b'\n');
                                    }
                                }
                                for (ci, coff, cline, _) in ctx_ring.drain(..) {
                                    if !(only_matching && invert) || find_match_in_line(&compiled, &cline, 0, icase, word, whole_line, utf8).is_some() {
                                        emit_line_with_color(
                                            &mut stdout_buf,
                                            &compiled,
                                            label,
                                            ci + 1,
                                            coff,
                                            &cline,
                                            false,
                                            out_opts,
                                        );
                                        prev_emitted_idx = Some(ci);
                                        prev_group_emitted = true;
                                    }
                                }
                            } else {
                                ctx_ring.clear();
                            }
                            if !(only_matching && invert) {
                                if context_set
                                    && prev_group_emitted
                                    && prev_emitted_idx.is_some_and(|p| p + 1 != line_idx)
                                {
                                    if let Some(ref sep) = sep_line {
                                        stdout_buf.extend_from_slice(sep);
                                        stdout_buf.push(b'\n');
                                    }
                                }
                                emit_line_with_color(
                                    &mut stdout_buf,
                                    &compiled,
                                    label,
                                    cur_line_no,
                                    line_start_off,
                                    line,
                                    true,
                                    out_opts,
                                );
                                prev_emitted_idx = Some(line_idx);
                                prev_group_emitted = true;
                            }
                            after_remaining = after_ctx;
                        }
                        if max_count.is_some_and(|mc| selected_count >= mc) && after_remaining == 0 {
                            break 'chunk_loop;
                        }
                    } else if after_remaining > 0 {
                        after_remaining -= 1;
                        if !files_with && !files_without && !count_only && !saw_binary {
                            if !only_matching || invert {
                                if only_matching && invert {
                                    if find_match_in_line(&compiled, line, 0, icase, word, whole_line, utf8).is_some() {
                                        if context_set
                                            && prev_group_emitted
                                            && prev_emitted_idx.is_some_and(|p| p + 1 != line_idx)
                                        {
                                            if let Some(ref sep) = sep_line {
                                                stdout_buf.extend_from_slice(sep);
                                                stdout_buf.push(b'\n');
                                            }
                                        }
                                        emit_line_with_color(
                                            &mut stdout_buf,
                                            &compiled,
                                            label,
                                            cur_line_no,
                                            line_start_off,
                                            line,
                                            false,
                                            out_opts,
                                        );
                                        prev_emitted_idx = Some(line_idx);
                                        prev_group_emitted = true;
                                    }
                                } else {
                                    emit_line_with_color(
                                        &mut stdout_buf,
                                        &compiled,
                                        label,
                                        cur_line_no,
                                        line_start_off,
                                        line,
                                        false,
                                        out_opts,
                                    );
                                    prev_emitted_idx = Some(line_idx);
                                    prev_group_emitted = true;
                                }
                            }
                        }
                        if reached_max && after_remaining == 0 {
                            break 'chunk_loop;
                        }
                    } else if before_ctx > 0 && !files_with && !files_without && !count_only {
                        if ctx_ring.len() == before_ctx {
                            ctx_ring.remove(0);
                        }
                        ctx_ring.push((line_idx, line_start_off, line.to_vec(), matched));
                    }

                    line_idx += 1;
                    pos_in_chunk = next_pos;
                }
                chunk_pos = chunk_end;
            }

            if t.is_none() && hit_max_count {
                let _ = sys.lseek_set(0, last_selected_end_offset as i64);
            }

            if (saw_binary || saw_encoding_err) && binary_mode == BinaryMode::Binary {
                if file_matched {
                    if files_with {
                        color_cfg.sgr_start(&mut stdout_buf, &color_cfg.fn_c[..color_cfg.fn_len]);
                        stdout_buf.extend_from_slice(label);
                        color_cfg.sgr_end(&mut stdout_buf, &color_cfg.fn_c[..color_cfg.fn_len]);
                        stdout_buf.push(if null_after_name { 0 } else { b'\n' });
                    } else if !count_only && !files_without {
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
                    color_cfg.sgr_start(&mut stdout_buf, &color_cfg.fn_c[..color_cfg.fn_len]);
                    stdout_buf.extend_from_slice(label);
                    color_cfg.sgr_end(&mut stdout_buf, &color_cfg.fn_c[..color_cfg.fn_len]);
                    stdout_buf.push(if null_after_name { 0 } else { b'\n' });
                }
                continue;
            }
            if files_without {
                if !file_matched {
                    color_cfg.sgr_start(&mut stdout_buf, &color_cfg.fn_c[..color_cfg.fn_len]);
                    stdout_buf.extend_from_slice(label);
                    color_cfg.sgr_end(&mut stdout_buf, &color_cfg.fn_c[..color_cfg.fn_len]);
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
            }
        } else {
            // Byte-by-byte stdin streaming for -m without -A (handles pipes like `yes x | grep -m1 x`)
            let mut selected_count = 0usize;
            let mut file_matched = false;
            let mut line_idx = 0usize;
            let mut byte_pos = 0usize;
            let mut ctx_ring: Vec<(usize, usize, Vec<u8>)> = Vec::new();
            let mut prev_group_emitted = false;
            let mut prev_emitted_idx: Option<usize> = None;

            while let Some((line, has_eol)) = read_one_line_stdin(sys, delim) {
                let line_len = line.len() + usize::from(has_eol);
                if delim != 0 && binary_mode != BinaryMode::Text && line.contains(&0) {
                    if binary_mode == BinaryMode::WithoutMatch {
                        break;
                    }
                    let matched =
                        find_match_in_line(&compiled, &line, 0, icase, word, whole_line, utf8)
                            .is_some();
                    if if invert { !matched } else { matched } {
                        file_matched = true;
                        any_selected = true;
                        if binary_mode == BinaryMode::Binary {
                            let mut msg = Vec::new();
                            msg.extend_from_slice(program_name);
                            msg.extend_from_slice(b": ");
                            msg.extend_from_slice(label);
                            msg.extend_from_slice(b": binary file matches\n");
                            emit_stderr(sys, &msg);
                            break;
                        }
                    }
                    line_idx += 1;
                    byte_pos += line_len;
                    continue;
                }
                let matched =
                    find_match_in_line(&compiled, &line, 0, icase, word, whole_line, utf8)
                        .is_some();
                let sel = if invert { !matched } else { matched };
                if sel {
                    file_matched = true;
                    any_selected = true;
                    selected_count += 1;
                    if quiet {
                        return 0;
                    }
                    if !files_with && !files_without && !count_only {
                        if !only_matching || invert {
                            for (ci, coff, cline) in ctx_ring.drain(..) {
                                emit_line_with_color(
                                    &mut stdout_buf,
                                    &compiled,
                                    label,
                                    ci + 1,
                                    coff,
                                    &cline,
                                    false,
                                    out_opts,
                                );
                                prev_emitted_idx = Some(ci);
                                prev_group_emitted = true;
                            }
                            if context_set
                                && prev_group_emitted
                                && prev_emitted_idx.is_some_and(|p| p + 1 != line_idx)
                            {
                                if let Some(ref sep) = sep_line {
                                    stdout_buf.extend_from_slice(sep);
                                    stdout_buf.push(b'\n');
                                }
                            }
                        } else {
                            ctx_ring.clear();
                        }
                        if !(only_matching && invert) {
                            emit_line_with_color(
                                &mut stdout_buf,
                                &compiled,
                                label,
                                line_idx + 1,
                                byte_pos,
                                &line,
                                true,
                                out_opts,
                            );
                            prev_emitted_idx = Some(line_idx);
                            prev_group_emitted = true;
                        }
                    }
                    if max_count.is_some_and(|mc| selected_count >= mc) {
                        break;
                    }
                } else if before_ctx > 0 && !files_with && !files_without && !count_only {
                    if ctx_ring.len() == before_ctx {
                        ctx_ring.remove(0);
                    }
                    ctx_ring.push((line_idx, byte_pos, line));
                }
                line_idx += 1;
                byte_pos += line_len;
            }
            if files_with && file_matched {
                stdout_buf.extend_from_slice(label);
                stdout_buf.push(if null_after_name { 0 } else { b'\n' });
            } else if files_without && !file_matched {
                stdout_buf.extend_from_slice(label);
                stdout_buf.push(if null_after_name { 0 } else { b'\n' });
            } else if count_only && !files_with && !files_without {
                if show_fname {
                    stdout_buf.extend_from_slice(label);
                    stdout_buf.push(if null_after_name { 0 } else { b':' });
                }
                stdout_buf.extend_from_slice(format!("{selected_count}\n").as_bytes());
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    fn run_grep_stdin(args: &[&[u8]], stdin_data: &[u8]) -> (i32, Vec<u8>, Vec<u8>) {
        let mut sys = MockSys::default();
        sys.stdin = stdin_data.to_vec();
        let code = run_grep(b"grep", args, &mut sys);
        (code, sys.stdout.clone(), sys.stderr.clone())
    }

    #[test]
    fn ere_backrefs_and_case_fold_backref() {
        let (c1, _, e1) = run_grep_stdin(
            &[b"-E", b"^(.?)(.?)(.?)(.?)(.?)(.?)(.?)(.?)(.).?\\9\\8\\7\\6\\5\\4\\3\\2\\1$"],
            b"civic\n",
        );
        assert_eq!(c1, 0);
        assert!(e1.is_empty());

        let (c2, out2, _) = run_grep_stdin(
            &[b"-Ei", b"(foo) \\1"],
            b"foo foo\nfOo fOO\nFoo FOO\n",
        );
        assert_eq!(c2, 0);
        assert_eq!(out2, b"foo foo\nfOo fOO\nFoo FOO\n");

        let (c3, _, _) = run_grep_stdin(&[b"-e", b"a\\(.\\)", b"-e", b"b\\1"], b"123\n");
        assert_eq!(c3, 2);
    }

    #[test]
    fn context_zero_and_color_and_initial_tab() {
        let (c1, out1, err1) = run_grep_stdin(
            &[b"-C", b"0", b"needle"],
            b"needle\n1st\n2nd\nanother needle\n5th\n",
        );
        assert_eq!(c1, 0);
        assert!(err1.is_empty());
        assert_eq!(out1, b"needle\n--\nanother needle\n");

        let mut sys_col = MockSys::default();
        sys_col.stdin = b"x\n\n".to_vec();
        sys_col.env.push((b"GREP_COLOR".to_vec(), b"36".to_vec()));
        let cc = run_grep(b"grep", &[b"--color=always", b"."], &mut sys_col);
        assert_eq!(cc, 0);
        assert_eq!(sys_col.stdout, b"\x1b[36m\x1b[Kx\x1b[m\x1b[K\n");
        assert_eq!(
            sys_col.stderr,
            b"grep: warning: GREP_COLOR='36' is deprecated; use GREP_COLORS='mt=36'\n"
        );

        let mut sys_tab = MockSys::default();
        sys_tab.files.insert(
            b"in1".to_vec(),
            b"a\nb\nc\nd\ne\nf\ng\nh\ni\nj\n".to_vec(),
        );
        sys_tab.files.insert(b"/dev/null".to_vec(), Vec::new());
        let ct = run_grep(b"grep", &[b"-Tn", b"a", b"in1", b"/dev/null"], &mut sys_tab);
        assert_eq!(ct, 0);
        assert_eq!(sys_tab.stdout, b"in1: 1:\ta\n");
    }

    #[test]
    fn binary_file_matches_and_warn_char_classes_and_reversed_range() {
        let (cb, outb, errb) = run_grep_stdin(&[b"-s", b"a"], b"a\0");
        assert_eq!(cb, 0);
        assert!(outb.is_empty());
        assert_eq!(errb, b"grep: (standard input): binary file matches\n");

        let (cw, _, errw) = run_grep_stdin(&[b"[:space:]"], b"a\n");
        assert_eq!(cw, 2);
        assert_eq!(
            errw,
            b"grep: character class syntax is [[:space:]], not [:space:]\n"
        );

        let (cr, _, errr) = run_grep_stdin(&[b"[b-a]"], b"");
        assert_eq!(cr, 2);
        assert_eq!(errr, b"grep: Invalid range end\n");

        let (co, _, _) = run_grep_stdin(&[b"-E", b"b{4294967297}"], b"abc\n");
        assert_eq!(co, 2);
    }

    #[test]
    fn utf8_dot_backslash_s_word_and_encoding_error() {
        let mut sys = MockSys::default();
        sys.env.push((b"LC_ALL".to_vec(), b"en_US.UTF-8".to_vec()));
        sys.stdin = b"\xed\x91\x9c\n\x82\n".to_vec();
        assert_eq!(run_grep(b"grep", &[b"^.$"], &mut sys), 0);
        assert_eq!(sys.stdout, b"\xed\x91\x9c\n");

        let mut sys2 = MockSys::default();
        sys2.env.push((b"LC_ALL".to_vec(), b"en_US.UTF-8".to_vec()));
        sys2.stdin = b"\x82\n".to_vec();
        assert_eq!(run_grep(b"grep", &[b"^\\S$"], &mut sys2), 1);

        let mut sys3 = MockSys::default();
        sys3.env.push((b"LC_ALL".to_vec(), b"en_US.UTF-8".to_vec()));
        sys3.stdin = b"a \xc3\xadcone b\n".to_vec();
        assert_eq!(run_grep(b"grep", &[b"-w", b"cone"], &mut sys3), 1);

        let mut sys4 = MockSys::default();
        sys4.env.push((b"LC_ALL".to_vec(), b"en_US.UTF-8".to_vec()));
        sys4.stdin = b"Alfred\nPedro P\xe9rez\nJohn\n".to_vec();
        assert_eq!(run_grep(b"grep", &[b"."], &mut sys4), 0);
        assert_eq!(sys4.stdout, b"Alfred\nJohn\n");
    }

    #[test]
    fn filename_lineno_max_count_overread_and_yesno_flags() {
        let mut sys = MockSys::default();
        sys.files.insert(b"g".to_vec(), b"1\n2[[\n3\n4[[\n".to_vec());
        assert_eq!(run_grep(b"grep", &[b"-f", b"g"], &mut sys), 2);
        assert_eq!(
            sys.stderr,
            b"grep: g:2: Unmatched [ or [^\ngrep: g:4: Unmatched [ or [^\n"
        );

        let mut sys_m = MockSys::default();
        sys_m.stdin = b"x\nx\nx\n".to_vec();
        assert_eq!(run_grep(b"grep", &[b"-m2", b"x"], &mut sys_m), 0);
        assert_eq!(sys_m.stdout, b"x\nx\n");
        let mut rest = [0u8; 16];
        let n = sys_m.read_stdin(&mut rest).unwrap();
        assert_eq!(&rest[..n], b"x\n");

        let (cy, outy, _) = run_grep_stdin(
            &[b"-F", b"-n", b"-b", b"-C", b"1", b"-o", b"yes"],
            b"[A01 no ]\n[B02 no ]\n[C03 yes]\n[D04 yes]\n[F06 no ]\n[G07 no ]\n[H08 yes]\n",
        );
        assert_eq!(cy, 0);
        assert_eq!(outy, b"3:25:yes\n4:35:yes\n--\n7:65:yes\n");
    }

    #[test]
    fn version_pcre_and_posix_bracket_and_skip_read() {
        let (cv, outv, _) = run_grep_stdin(&[b"-P", b"^grep -P uses PCRE2 [\\d.]+"], GREP_VERSION);
        assert_eq!(cv, 0);
        assert_eq!(outv, b"grep -P uses PCRE2 10.42 2022-12-11\n");

        let (cp, outp, _) = run_grep_stdin(&[b"[[.a.]-a]"], b"a\n");
        assert_eq!(cp, 0);
        assert_eq!(outp, b"a\n");

        let (cs, outs, errs) = run_grep_stdin(&[b"-m0", b"y", b"no-such-file"], b"");
        assert_eq!(cs, 1);
        assert!(outs.is_empty());
        assert!(errs.is_empty());
    }

    #[test]
    fn spencer_bre_ere_empty_line_and_recursive_include_exclude() {
        assert_eq!(run_grep_stdin(&[b"-E", b"^*"], b"-\n").0, 0);
        assert_eq!(run_grep_stdin(&[b"-E", b"$*"], b"-\n").0, 0);
        assert_eq!(run_grep_stdin(&[b"-E", b"()*"], b"-\n").0, 0);
        assert_eq!(run_grep_stdin(&[b"-E", b"*a"], b"-\n").0, 1);
        assert_eq!(run_grep_stdin(&[b"a\\{,2\\}"], b"a\\{,2\\}\n").0, 0);
        assert_eq!(run_grep_stdin(&[b"a\\{32768\\}"], b"a\n").0, 2);
        assert_eq!(run_grep_stdin(&[b"-E", b"()\\1"], b"abc\n").0, 0);

        let mut sys2 = MockSys::default();
        sys2.dirs.push(b"x".to_vec());
        sys2.dirs.push(b"x/dir".to_vec());
        sys2.files.insert(b"x/a".to_vec(), b"aaa\n".to_vec());
        sys2.files.insert(b"x/b".to_vec(), b"bbb\n".to_vec());
        sys2.files.insert(b"x/dir/d".to_vec(), b"ddd\n".to_vec());
        sys2.symlinks.insert(b"x/c".to_vec(), b"x/a".to_vec());
        assert_eq!(
            run_grep(b"grep", &[b"-r", b"--exclude-dir=dir/", b"^", b"x"], &mut sys2),
            0
        );
        assert_eq!(sys2.stdout, b"x/a:aaa\nx/b:bbb\n");
    }
}
