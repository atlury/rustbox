// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::append_strerror;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::text_diff::sed_step_match;
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, finish_stdout, is_posixly_correct, write_stdout_checked};

const SED_VERSION_TAIL: &[u8] = b"\
 (GNU sed) 4.10
Copyright (C) 2026 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Jay Fenlason, Tom Lord, Ken Pizzini,
Paolo Bonzini, Jim Meyering, and Assaf Gordon.

This sed program was built with SELinux support.
SELinux is disabled on this system.

GNU sed home page: <https://www.gnu.org/software/sed/>.
General help using GNU software: <https://www.gnu.org/gethelp/>.
E-mail bug reports to: <bug-sed@gnu.org>.
";

const SED_USAGE_TAIL: &[u8] = b"\
 [OPTION]... {script-only-if-no-other-script} [input-file]...

  -n, --quiet, --silent
                 suppress automatic printing of pattern space
      --debug
                 annotate program execution
  -e script, --expression=script
                 add the script to the commands to be executed
  -f script-file, --file=script-file
                 add the contents of script-file to the commands to be executed
  --follow-symlinks
                 follow symlinks when processing in place
  -i[SUFFIX], --in-place[=SUFFIX]
                 edit files in place (makes backup if SUFFIX supplied)
  -l N, --line-length=N
                 specify the desired line-wrap length for the 'l' command
  --posix
                 disable all GNU extensions.
  -E, -r, --regexp-extended
                 use extended regular expressions in the script
                 (for portability use POSIX -E).
  -s, --separate
                 consider files as separate rather than as a single,
                 continuous long stream.
      --sandbox
                 operate in sandbox mode (disable e/r/w commands).
  -u, --unbuffered
                 load minimal amounts of data from the input files and flush
                 the output buffers more often
  -z, --null-data
                 separate lines by NUL characters
      --help     display this help and exit
      --version  output version information and exit

If no -e, --expression, -f, or --file option is given, then the first
non-option argument is taken as the sed script to interpret.  All
remaining arguments are names of input files; if no input files are
specified, then the standard input is read.

GNU sed home page: <https://www.gnu.org/software/sed/>.
General help using GNU software: <https://www.gnu.org/gethelp/>.
";

const SED_HELP_EMAIL: &[u8] = b"E-mail bug reports to: <bug-sed@gnu.org>.\n";

const SED_SPECS: [OptSpec<'static>; 18] = [
    OptSpec { long: "binary", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "quiet", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "silent", short: None, arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "debug", short: None, arg_kind: OptArgKind::None, val: 256 },
    OptSpec { long: "expression", short: Some(b'e'), arg_kind: OptArgKind::Required, val: b'e' as i32 },
    OptSpec { long: "file", short: Some(b'f'), arg_kind: OptArgKind::Required, val: b'f' as i32 },
    OptSpec { long: "follow-symlinks", short: None, arg_kind: OptArgKind::None, val: 257 },
    OptSpec { long: "in-place", short: Some(b'i'), arg_kind: OptArgKind::Optional, val: b'i' as i32 },
    OptSpec { long: "line-length", short: Some(b'l'), arg_kind: OptArgKind::Required, val: b'l' as i32 },
    OptSpec { long: "posix", short: None, arg_kind: OptArgKind::None, val: 258 },
    OptSpec { long: "regexp-extended", short: Some(b'E'), arg_kind: OptArgKind::None, val: b'E' as i32 },
    OptSpec { long: "", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'E' as i32 },
    OptSpec { long: "separate", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "sandbox", short: None, arg_kind: OptArgKind::None, val: 259 },
    OptSpec { long: "unbuffered", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
    OptSpec { long: "null-data", short: Some(b'z'), arg_kind: OptArgKind::None, val: b'z' as i32 },
    OptSpec { long: "zero-terminated", short: None, arg_kind: OptArgKind::None, val: b'z' as i32 },
    OptSpec { long: "", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
];

mod sed_regex {
    use alloc::boxed::Box;
    use alloc::vec;
    use alloc::vec::Vec;
    use rustbox_core::fnmatch_glob::match_posix_class;

    const RE_DUP_MAX: usize = 32767;

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct RegexOpts {
        pub extended: bool,
        pub posix: bool,
        pub icase: bool,
        pub multiline: bool,
    }

    #[derive(Clone, Debug)]
    enum CharMatcher {
        Literal(u8),
        LiteralIcase(u8),
        Any { dot_newline: bool },
        Class { negated: bool, bitmap: [u64; 4] },
    }

    impl CharMatcher {
        #[inline]
        fn matches(&self, b: u8) -> bool {
            match *self {
                CharMatcher::Literal(c) => b == c,
                CharMatcher::LiteralIcase(c) => b.to_ascii_lowercase() == c,
                CharMatcher::Any { dot_newline } => dot_newline || b != b'\n',
                CharMatcher::Class { negated, bitmap } => {
                    let bit = ((bitmap[(b >> 6) as usize] >> (b & 63)) & 1) != 0;
                    if negated { !bit } else { bit }
                }
            }
        }
    }

    #[derive(Clone, Debug)]
    enum Node {
        AnchorStart,
        AnchorEnd,
        WordBoundary { want_boundary: bool },
        WordStart,
        WordEnd,
        Match(CharMatcher),
        Group { id: usize, branches: Vec<Vec<Node>> },
        Backref(usize),
        Repeat { atom: Box<Node>, min: usize, max: Option<usize> },
    }

    #[derive(Clone, Debug)]
    pub struct SedRegex {
        branches: Vec<Vec<Node>>,
        num_groups: usize,
        ignore_case: bool,
        multiline: bool,
        literal_fast: Option<Vec<u8>>,
        anchored_start: bool,
    }

    #[derive(Clone, PartialEq, Eq)]
    struct MatchState {
        pos: usize,
        caps: Vec<Option<(usize, usize)>>,
    }

    #[inline]
    fn is_word_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b == b'_'
    }

    #[inline]
    fn set_bitmap(bitmap: &mut [u64; 4], b: u8) {
        bitmap[(b >> 6) as usize] |= 1u64 << (b & 63);
    }

    fn class_bitmap_word(negated: bool) -> CharMatcher {
        let mut bitmap = [0u64; 4];
        for b in 0u8..=255 {
            if is_word_byte(b) {
                set_bitmap(&mut bitmap, b);
            }
        }
        CharMatcher::Class { negated, bitmap }
    }

    fn class_bitmap_space(negated: bool) -> CharMatcher {
        let mut bitmap = [0u64; 4];
        for b in 0u8..=255 {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
                set_bitmap(&mut bitmap, b);
            }
        }
        CharMatcher::Class { negated, bitmap }
    }

    fn parse_collating_or_equiv(pat: &[u8], i: usize, kind: u8) -> Result<(u8, usize), &'static [u8]> {
        // kind is b'.' or b'='
        let mut k = i + 2;
        while k + 1 < pat.len() && !(pat[k] == kind && pat[k + 1] == b']') {
            k += 1;
        }
        if k + 1 >= pat.len() {
            return Err(b"Unmatched [ or [^");
        }
        let inner = &pat[i + 2..k];
        if inner.len() != 1 {
            return Err(b"Invalid collation character");
        }
        Ok((inner[0], k + 2))
    }

    fn parse_bracket(
        pat: &[u8],
        start: usize,
        ignore_case: bool,
    ) -> Result<(CharMatcher, usize), &'static [u8]> {
        let n = pat.len();
        let mut i = start;
        if i >= n {
            return Err(b"Unmatched [ or [^");
        }
        let mut negated = false;
        if pat[i] == b'^' {
            negated = true;
            i += 1;
        }
        let content_start = i;
        let mut bitmap = [0u64; 4];
        while i < n {
            if pat[i] == b']' && i > content_start {
                if ignore_case {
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
                return Ok((CharMatcher::Class { negated, bitmap }, i + 1));
            }
            if pat[i] == b'[' && i + 1 < n && pat[i + 1] == b':' {
                let mut k = i + 2;
                while k < n && pat[k].is_ascii_alphabetic() {
                    k += 1;
                }
                if k > i + 2 && k + 1 < n && pat[k] == b':' && pat[k + 1] == b']' {
                    let cname = &pat[i + 2..k];
                    let valid = matches!(
                        cname,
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
                    );
                    if !valid {
                        return Err(b"Invalid character class name");
                    }
                    for b in 0u8..=255 {
                        if match_posix_class(cname, b) {
                            set_bitmap(&mut bitmap, b);
                        }
                    }
                    i = k + 2;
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
                    return Err(b"Invalid range end");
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
        Err(b"Unmatched [ or [^")
    }

    fn parse_dup_uint(pat: &[u8], mut i: usize) -> Result<(Option<usize>, usize), &'static [u8]> {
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
            return Err(b"Invalid content of \\{\\}");
        }
        Ok((Some(val), i))
    }

    struct Parser<'a> {
        pat: &'a [u8],
        pos: usize,
        opts: RegexOpts,
        next_group: usize,
        closed_groups: usize,
    }

    impl<'a> Parser<'a> {
        fn parse_branches(&mut self, in_group: bool) -> Result<Vec<Vec<Node>>, &'static [u8]> {
            let mut branches = Vec::new();
            let is_ere = self.opts.extended;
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
            if self.opts.extended {
                return self.pat[idx] == b'|' || self.pat[idx] == b')';
            }
            idx + 1 < self.pat.len()
                && self.pat[idx] == b'\\'
                && (self.pat[idx + 1] == b'|' || self.pat[idx + 1] == b')')
        }

        fn parse_seq(&mut self, in_group: bool) -> Result<Vec<Node>, &'static [u8]> {
            let mut nodes = Vec::new();
            let is_ere = self.opts.extended;
            let dot_newline = self.opts.multiline;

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
                        return Err(b"Unmatched ) or \\)");
                    }
                }

                let mut is_anchor = false;
                let atom = if self.pat[self.pos] == b'[' {
                    let (m, next_pos) =
                        parse_bracket(self.pat, self.pos + 1, self.opts.icase)?;
                    self.pos = next_pos;
                    Node::Match(m)
                } else if self.pat[self.pos] == b'.' {
                    self.pos += 1;
                    Node::Match(CharMatcher::Any { dot_newline })
                } else if self.pat[self.pos] == b'^' && (is_ere || nodes.is_empty()) {
                    self.pos += 1;
                    is_anchor = true;
                    Node::AnchorStart
                } else if self.pat[self.pos] == b'$'
                    && (is_ere || self.at_branch_end(self.pos + 1))
                {
                    self.pos += 1;
                    is_anchor = true;
                    Node::AnchorEnd
                } else if is_ere && self.pat[self.pos] == b'(' {
                    self.pos += 1;
                    self.next_group += 1;
                    let gid = self.next_group;
                    let inner = self.parse_branches(true)?;
                    if self.pos >= self.pat.len() || self.pat[self.pos] != b')' {
                        return Err(b"Unmatched ( or \\(");
                    }
                    self.pos += 1;
                    self.closed_groups = self.closed_groups.max(gid);
                    Node::Group {
                        id: gid,
                        branches: inner,
                    }
                } else if self.pat[self.pos] == b'\\' {
                    if self.pos + 1 >= self.pat.len() {
                        return Err(b"Trailing backslash");
                    }
                    let esc = self.pat[self.pos + 1];
                    self.pos += 2;
                    if is_ere {
                        match esc {
                            b'1'..=b'9' => {
                                let gid = usize::from(esc - b'0');
                                if gid > self.closed_groups {
                                    return Err(b"Invalid back reference");
                                }
                                Node::Backref(gid)
                            }
                            b'w' => Node::Match(class_bitmap_word(false)),
                            b'W' => Node::Match(class_bitmap_word(true)),
                            b's' => Node::Match(class_bitmap_space(false)),
                            b'S' => Node::Match(class_bitmap_space(true)),
                            b'n' => Node::Match(CharMatcher::Literal(b'\n')),
                            b't' => Node::Match(CharMatcher::Literal(b'\t')),
                            b'b' => {
                                is_anchor = true;
                                Node::WordBoundary { want_boundary: true }
                            }
                            b'B' => {
                                is_anchor = true;
                                Node::WordBoundary { want_boundary: false }
                            }
                            b'<' => {
                                is_anchor = true;
                                Node::WordStart
                            }
                            b'>' => {
                                is_anchor = true;
                                Node::WordEnd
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
                                    return Err(b"Unmatched ( or \\(");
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
                                    return Err(b"Invalid back reference");
                                }
                                Node::Backref(gid)
                            }
                            b'w' => Node::Match(class_bitmap_word(false)),
                            b'W' => Node::Match(class_bitmap_word(true)),
                            b's' => Node::Match(class_bitmap_space(false)),
                            b'S' => Node::Match(class_bitmap_space(true)),
                            b'n' => Node::Match(CharMatcher::Literal(b'\n')),
                            b't' => Node::Match(CharMatcher::Literal(b'\t')),
                            b'b' => {
                                is_anchor = true;
                                Node::WordBoundary { want_boundary: true }
                            }
                            b'B' => {
                                is_anchor = true;
                                Node::WordBoundary { want_boundary: false }
                            }
                            b'<' => {
                                is_anchor = true;
                                Node::WordStart
                            }
                            b'>' => {
                                is_anchor = true;
                                Node::WordEnd
                            }
                            other if self.opts.icase => {
                                Node::Match(CharMatcher::LiteralIcase(other.to_ascii_lowercase()))
                            }
                            other => Node::Match(CharMatcher::Literal(other)),
                        }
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

                if is_anchor && !is_ere {
                    nodes.push(atom);
                    continue;
                }

                let mut node = atom;
                let mut had_rep = false;
                loop {
                    if self.pos < self.pat.len() && self.pat[self.pos] == b'*' {
                        if had_rep && !is_ere && self.opts.posix {
                            return Err(b"Invalid preceding regular expression");
                        }
                        self.pos += 1;
                        if had_rep && !is_ere {
                            // GNU BRE collapses a** to a*
                            continue;
                        }
                        had_rep = true;
                        node = Node::Repeat {
                            atom: Box::new(node),
                            min: 0,
                            max: None,
                        };
                    } else if is_ere && self.pos < self.pat.len() && self.pat[self.pos] == b'+' {
                        self.pos += 1;
                        had_rep = true;
                        node = Node::Repeat {
                            atom: Box::new(node),
                            min: 1,
                            max: None,
                        };
                    } else if is_ere && self.pos < self.pat.len() && self.pat[self.pos] == b'?' {
                        self.pos += 1;
                        had_rep = true;
                        node = Node::Repeat {
                            atom: Box::new(node),
                            min: 0,
                            max: Some(1),
                        };
                    } else if !is_ere
                        && self.pos + 1 < self.pat.len()
                        && self.pat[self.pos] == b'\\'
                        && (self.pat[self.pos + 1] == b'+' || self.pat[self.pos + 1] == b'?')
                    {
                        let op = self.pat[self.pos + 1];
                        self.pos += 2;
                        had_rep = true;
                        node = Node::Repeat {
                            atom: Box::new(node),
                            min: if op == b'+' { 1 } else { 0 },
                            max: if op == b'+' { None } else { Some(1) },
                        };
                    } else if is_ere && self.pos < self.pat.len() && self.pat[self.pos] == b'{' {
                        if let Ok((Some(min_val), p1)) = parse_dup_uint(self.pat, self.pos + 1) {
                            let mut cur = p1;
                            let max_opt = if cur < self.pat.len() && self.pat[cur] == b',' {
                                cur += 1;
                                let (m2, p2) = parse_dup_uint(self.pat, cur)?;
                                cur = p2;
                                m2
                            } else {
                                Some(min_val)
                            };
                            if cur < self.pat.len() && self.pat[cur] == b'}' {
                                if let Some(mx) = max_opt {
                                    if mx < min_val {
                                        return Err(b"Invalid content of \\{\\}");
                                    }
                                }
                                self.pos = cur + 1;
                                had_rep = true;
                                node = Node::Repeat {
                                    atom: Box::new(node),
                                    min: min_val,
                                    max: max_opt,
                                };
                                continue;
                            }
                        }
                        break;
                    } else if !is_ere
                        && self.pos + 1 < self.pat.len()
                        && self.pat[self.pos] == b'\\'
                        && self.pat[self.pos + 1] == b'{'
                    {
                        let (min_opt, p1) = parse_dup_uint(self.pat, self.pos + 2)?;
                        let min_val = min_opt.ok_or(b"Invalid content of \\{\\}" as &[u8])?;
                        let mut cur = p1;
                        let max_opt = if cur < self.pat.len() && self.pat[cur] == b',' {
                            cur += 1;
                            let (m2, p2) = parse_dup_uint(self.pat, cur)?;
                            cur = p2;
                            m2
                        } else {
                            Some(min_val)
                        };
                        if cur + 1 >= self.pat.len()
                            || self.pat[cur] != b'\\'
                            || self.pat[cur + 1] != b'}'
                        {
                            return Err(b"Invalid content of \\{\\}");
                        }
                        if let Some(mx) = max_opt {
                            if mx < min_val {
                                return Err(b"Invalid content of \\{\\}");
                            }
                        }
                        self.pos = cur + 2;
                        had_rep = true;
                        node = Node::Repeat {
                            atom: Box::new(node),
                            min: min_val,
                            max: max_opt,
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

    pub fn compile(pattern: &[u8], opts: RegexOpts) -> Result<SedRegex, &'static [u8]> {
        let mut parser = Parser {
            pat: pattern,
            pos: 0,
            opts,
            next_group: 0,
            closed_groups: 0,
        };
        let branches = parser.parse_branches(false)?;
        if parser.pos < pattern.len() {
            return Err(b"Unmatched ) or \\)");
        }
        let literal_fast = if !opts.icase && branches.len() == 1 {
            let mut lits = Vec::with_capacity(branches[0].len());
            let mut ok = !branches[0].is_empty();
            for n in &branches[0] {
                if let Node::Match(CharMatcher::Literal(c)) = n {
                    lits.push(*c);
                } else {
                    ok = false;
                    break;
                }
            }
            if ok { Some(lits) } else { None }
        } else {
            None
        };
        let anchored_start = !branches.is_empty()
            && branches
                .iter()
                .all(|b| matches!(b.first(), Some(Node::AnchorStart)));
        Ok(SedRegex {
            branches,
            num_groups: parser.next_group,
            ignore_case: opts.icase,
            multiline: opts.multiline,
            literal_fast,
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
    ) -> Vec<MatchState> {
        let mut states = vec![init];
        for node in nodes {
            let mut next = Vec::new();
            for st in states {
                match_node_states(node, hay, st, newline_anchor, ignore_case, &mut next);
            }
            if next.is_empty() {
                return next;
            }
            states = next;
        }
        states
    }

    fn match_node_states(
        node: &Node,
        hay: &[u8],
        st: MatchState,
        newline_anchor: bool,
        ignore_case: bool,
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
                let left = pos > 0 && is_word_byte(hay[pos - 1]);
                let right = pos < hay.len() && is_word_byte(hay[pos]);
                if (left != right) == *want_boundary {
                    push_unique_state(out, st);
                }
            }
            Node::WordStart => {
                let left = pos > 0 && is_word_byte(hay[pos - 1]);
                let right = pos < hay.len() && is_word_byte(hay[pos]);
                if !left && right {
                    push_unique_state(out, st);
                }
            }
            Node::WordEnd => {
                let left = pos > 0 && is_word_byte(hay[pos - 1]);
                let right = pos < hay.len() && is_word_byte(hay[pos]);
                if left && !right {
                    push_unique_state(out, st);
                }
            }
            Node::Match(cm) => {
                if pos < hay.len() && cm.matches(hay[pos]) {
                    let mut ns = st;
                    ns.pos = pos + 1;
                    push_unique_state(out, ns);
                }
            }
            Node::Group { id, branches } => {
                let gid = *id;
                for br in branches {
                    for mut ns in
                        match_seq_states(br, hay, st.clone(), newline_anchor, ignore_case)
                    {
                        if gid >= 1 && gid <= ns.caps.len() {
                            ns.caps[gid - 1] = Some((pos, ns.pos));
                        }
                        push_unique_state(out, ns);
                    }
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
            Node::Repeat { atom, min, max } => {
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
                for layer in layers.into_iter().rev() {
                    for ns in layer {
                        push_unique_state(out, ns);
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
    ) -> Option<MatchState> {
        let init = MatchState {
            pos,
            caps: vec![None; num_groups],
        };
        let mut best: Option<MatchState> = None;
        for branch in branches {
            for st in match_seq_states(branch, hay, init.clone(), newline_anchor, ignore_case) {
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

    impl SedRegex {
        pub fn num_groups(&self) -> usize {
            self.num_groups
        }

        pub fn find_next_captures(
            &self,
            hay: &[u8],
            start_from: usize,
        ) -> Option<(usize, usize, Vec<Option<(usize, usize)>>)> {
            if let Some(ref lit) = self.literal_fast {
                if start_from + lit.len() > hay.len() {
                    return None;
                }
                let first = lit[0];
                let mut i = start_from;
                let end_limit = hay.len() - lit.len();
                while i <= end_limit {
                    if let Some(rel) = hay[i..=end_limit].iter().position(|&b| b == first) {
                        let p = i + rel;
                        if &hay[p..p + lit.len()] == lit.as_slice() {
                            return Some((p, p + lit.len(), Vec::new()));
                        }
                        i = p + 1;
                    } else {
                        break;
                    }
                }
                return None;
            }
            let mut start = start_from;
            if self.anchored_start {
                while start <= hay.len() {
                    if start == 0 || (self.multiline && hay[start - 1] == b'\n') {
                        if let Some(st) = match_branches(
                            &self.branches,
                            hay,
                            start,
                            self.multiline,
                            self.num_groups,
                            self.ignore_case,
                        ) {
                            return Some((start, st.pos, st.caps));
                        }
                    }
                    if !self.multiline {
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
                    self.multiline,
                    self.num_groups,
                    self.ignore_case,
                ) {
                    return Some((start, st.pos, st.caps));
                }
                start += 1;
            }
            None
        }
    }
}

use sed_regex::{RegexOpts, SedRegex};

#[derive(Clone)]
enum AddrSpec {
    Line(u64),
    Step(u64, u64),
    Last,
    Regex(Option<SedRegex>),
}

#[derive(Clone)]
enum AddrRange {
    All,
    One(AddrSpec),
    Two(AddrSpec, AddrSpec),
    Plus(AddrSpec, u64),
}

#[derive(Clone, Copy)]
enum ReplPart {
    Literal(u8),
    WholeMatch,
    Group(usize),
    UpperNext,
    UpperAll,
    LowerNext,
    LowerAll,
    EndCase,
}

#[derive(Clone)]
enum SedCmdKind {
    Noop,
    Delete,
    DeleteFirstLine,
    Print,
    PrintFirstLine,
    HoldCopy,
    HoldAppend,
    GetCopy,
    GetAppend,
    Exchange,
    Next,
    NextAppend,
    LineNumber,
    List(Option<usize>),
    AppendText(Vec<u8>),
    InsertText(Vec<u8>),
    ChangeText(Vec<u8>),
    ReadFile(Vec<u8>),
    ReadLine(Vec<u8>),
    WriteFile(Vec<u8>),
    WriteFirstLine(Vec<u8>),
    Execute(Option<Vec<u8>>),
    Filename,
    Zap,
    Label(Vec<u8>),
    Branch(Option<Vec<u8>>),
    BranchSub(Option<Vec<u8>>, bool),
    Quit { code: i32, silent: bool },
    Subst {
        regex: Option<SedRegex>,
        repl: Vec<ReplPart>,
        global: bool,
        nth: Option<usize>,
        print: bool,
        eval: bool,
        eval_before_print: bool,
        write_file: Option<Vec<u8>>,
    },
    Translit {
        from: Vec<u8>,
        to: Vec<u8>,
    },
    Block(Vec<usize>),
}

#[derive(Clone)]
struct SedCmd {
    range: AddrRange,
    negated: bool,
    active: bool,
    plus_remaining: u64,
    kind: SedCmdKind,
}

#[derive(Clone)]
enum ChunkOrigin {
    Expr(usize),
    File(Vec<u8>),
}

struct ScriptChunk {
    origin: ChunkOrigin,
    start: usize,
    end: usize,
}

struct SourceMap {
    chunks: Vec<ScriptChunk>,
}

impl SourceMap {
    fn format_error(&self, full: &[u8], prog: &[u8], err_pos: usize, msg: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(prog);
        let chunk = self
            .chunks
            .iter()
            .find(|c| err_pos >= c.start && err_pos <= c.end)
            .or_else(|| self.chunks.last());
        match chunk {
            Some(c) => match &c.origin {
                ChunkOrigin::Expr(idx) => {
                    let ch = if err_pos == 0 {
                        0
                    } else {
                        err_pos.saturating_sub(c.start)
                    };
                    out.extend_from_slice(
                        format!(": -e expression #{idx}, char {ch}: ").as_bytes(),
                    );
                }
                ChunkOrigin::File(name) => {
                    let slice_end = err_pos.min(c.end).min(full.len());
                    let rel_start = c.start.min(slice_end);
                    let line_no = 1 + full[rel_start..slice_end]
                        .iter()
                        .filter(|&&b| b == b'\n')
                        .count();
                    out.extend_from_slice(b": file ");
                    out.extend_from_slice(name);
                    out.extend_from_slice(format!(" line {line_no}: ").as_bytes());
                }
            },
            None => {
                out.extend_from_slice(format!(": -e expression #1, char {err_pos}: ").as_bytes());
            }
        }
        out.extend_from_slice(msg);
        out.push(b'\n');
        out
    }
}

fn emit_usage(sys: &mut dyn Sys, prog: &[u8], to_stderr: bool) -> i32 {
    let mut msg = Vec::new();
    msg.extend_from_slice(b"Usage: ");
    msg.extend_from_slice(prog);
    msg.push(b' ');
    msg.extend_from_slice(SED_USAGE_TAIL);
    if !to_stderr {
        msg.extend_from_slice(SED_HELP_EMAIL);
        if let Err(c) = write_stdout_checked(sys, prog, &msg, 4) {
            return c;
        }
        0
    } else {
        emit_stderr(sys, &msg);
        4
    }
}

fn parse_u64_prefix(s: &[u8], pos: &mut usize) -> Option<u64> {
    let start = *pos;
    let mut val = 0u64;
    while *pos < s.len() && s[*pos].is_ascii_digit() {
        val = val.saturating_mul(10).saturating_add(u64::from(s[*pos] - b'0'));
        *pos += 1;
    }
    if *pos == start { None } else { Some(val) }
}

fn is_crlf(s: &[u8], pos: usize) -> bool {
    pos + 1 < s.len() && s[pos] == b'\r' && s[pos + 1] == b'\n'
}

fn skip_sed_ws(s: &[u8], pos: &mut usize, include_semi: bool) {
    while *pos < s.len() {
        let b = s[*pos];
        if b == b' ' || b == b'\t' || b == b'\n' || (include_semi && b == b';') || is_crlf(s, *pos)
        {
            *pos += 1;
        } else if b == b'#' {
            while *pos < s.len() && s[*pos] != b'\n' {
                *pos += 1;
            }
        } else {
            break;
        }
    }
}

fn skip_hspace(s: &[u8], pos: &mut usize) {
    while *pos < s.len() && matches!(s[*pos], b' ' | b'\t') {
        *pos += 1;
    }
}

fn at_cmd_end(s: &[u8], pos: usize) -> bool {
    pos >= s.len()
        || matches!(s[pos], b';' | b'\n' | b'}' | b'#')
        || is_crlf(s, pos)
}

fn convert_number(s: &[u8], pos: &mut usize, base: u32, max_digits: usize) -> Option<u8> {
    let mut val: u32 = 0;
    let mut count = 0usize;
    while count < max_digits && *pos < s.len() {
        let b = s[*pos];
        let d = match b {
            b'0'..=b'9' => u32::from(b - b'0'),
            b'a'..=b'f' if base == 16 => u32::from(b - b'a') + 10,
            b'A'..=b'F' if base == 16 => u32::from(b - b'A') + 10,
            _ => break,
        };
        if d >= base {
            break;
        }
        val = val * base + d;
        *pos += 1;
        count += 1;
    }
    if count == 0 {
        None
    } else {
        Some((val & 0xff) as u8)
    }
}

fn decode_ctrl_escape(
    raw: &[u8],
    i: &mut usize,
    is_y: bool,
) -> Result<Option<u8>, (usize, &'static [u8])> {
    if *i >= raw.len() {
        return Ok(None);
    }
    let ch = raw[*i];
    if ch == b'\\' {
        if *i + 1 < raw.len() && raw[*i + 1] == b'\\' {
            *i += 2;
            return Ok(Some(b'\\' ^ 0x40));
        }
        return Err((*i + 1, b"recursive escaping after \\c not allowed"));
    }
    if is_y && ch == b'\n' {
        return Ok(None);
    }
    *i += 1;
    Ok(Some(ch.to_ascii_uppercase() ^ 0x40))
}

fn scan_delimited_raw(
    s: &[u8],
    pos: &mut usize,
    delim: u8,
    is_regex: bool,
    err_msg: &'static [u8],
) -> Result<(Vec<u8>, bool), (usize, &'static [u8])> {
    let mut raw = Vec::new();
    let mut in_bracket = false;
    let mut bracket_first = false;
    let mut ended_with_ctrl_c = false;
    while *pos < s.len() {
        let b = s[*pos];
        *pos += 1;
        if b == delim && !in_bracket {
            return Ok((raw, ended_with_ctrl_c));
        }
        ended_with_ctrl_c = false;
        if is_regex && !in_bracket && b == b'[' {
            in_bracket = true;
            bracket_first = true;
            raw.push(b);
            continue;
        }
        if is_regex && in_bracket {
            if b == b'^' && bracket_first {
                raw.push(b);
                continue;
            }
            if b == b'[' && *pos < s.len() && matches!(s[*pos], b':' | b'.' | b'=') {
                let kind = s[*pos];
                raw.push(b);
                raw.push(kind);
                *pos += 1;
                let mut closed = false;
                while *pos < s.len() {
                    let cb = s[*pos];
                    *pos += 1;
                    raw.push(cb);
                    if cb == kind && *pos < s.len() && s[*pos] == b']' {
                        raw.push(b']');
                        *pos += 1;
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    return Err((*pos, err_msg));
                }
                bracket_first = false;
                continue;
            }
            if b == b']' && !bracket_first {
                in_bracket = false;
                raw.push(b);
                continue;
            }
            bracket_first = false;
            raw.push(b);
            continue;
        }
        if b == b'\\' {
            if *pos >= s.len() {
                return Err((*pos, err_msg));
            }
            let nxt = s[*pos];
            *pos += 1;
            if nxt == b'c' && *pos < s.len() && s[*pos] == delim && !in_bracket {
                ended_with_ctrl_c = true;
                raw.push(b'\\');
                raw.push(b'c');
                continue;
            }
            if nxt == delim {
                if is_regex {
                    raw.push(b'\\');
                    raw.push(delim);
                } else {
                    raw.push(b'\\');
                    raw.push(delim);
                }
            } else {
                raw.push(b'\\');
                raw.push(nxt);
            }
            continue;
        }
        raw.push(b);
    }
    Err((*pos, err_msg))
}

fn normalize_regex_bytes(raw: &[u8], delim: u8, posix: bool) -> Result<Vec<u8>, (usize, &'static [u8])> {
    let mut out = Vec::with_capacity(raw.len());
    let mut in_bracket = false;
    let mut bracket_first = false;
    let mut i = 0usize;
    while i < raw.len() {
        let b = raw[i];
        if !in_bracket && b == b'[' {
            in_bracket = true;
            bracket_first = true;
            out.push(b);
            i += 1;
            continue;
        }
        if in_bracket {
            if b == b'^' && bracket_first {
                out.push(b);
                i += 1;
                continue;
            }
            if b == b'[' && i + 1 < raw.len() && matches!(raw[i + 1], b':' | b'.' | b'=') {
                let kind = raw[i + 1];
                out.push(b);
                out.push(kind);
                i += 2;
                while i < raw.len() {
                    let cb = raw[i];
                    out.push(cb);
                    i += 1;
                    if cb == kind && i < raw.len() && raw[i] == b']' {
                        out.push(b']');
                        i += 1;
                        break;
                    }
                }
                bracket_first = false;
                continue;
            }
            if b == b']' && !bracket_first {
                in_bracket = false;
                out.push(b);
                i += 1;
                continue;
            }
            bracket_first = false;
            if !posix && b == b'\\' && i + 1 < raw.len() {
                let nxt = raw[i + 1];
                i += 2;
                match nxt {
                    b'a' => out.push(0x07),
                    b'f' => out.push(0x0c),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'v' => out.push(0x0b),
                    b'\n' => out.push(b'\n'),
                    b'd' => {
                        if let Some(v) = convert_number(raw, &mut i, 10, 3) {
                            out.push(v);
                        } else {
                            out.push(b'd');
                        }
                    }
                    b'o' => {
                        if let Some(v) = convert_number(raw, &mut i, 8, 3) {
                            out.push(v);
                        } else {
                            out.push(b'o');
                        }
                    }
                    b'x' => {
                        if let Some(v) = convert_number(raw, &mut i, 16, 2) {
                            out.push(v);
                        } else {
                            out.push(b'x');
                        }
                    }
                    b'c' => {
                        if let Some(v) = decode_ctrl_escape(raw, &mut i, false)? {
                            out.push(v);
                        }
                    }
                    other => {
                        if other == delim {
                            out.push(delim);
                        } else {
                            out.push(b'\\');
                            out.push(other);
                        }
                    }
                }
                continue;
            }
            out.push(b);
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < raw.len() {
            let nxt = raw[i + 1];
            i += 2;
            match nxt {
                b'a' => out.push(0x07),
                b'f' => out.push(0x0c),
                b'r' => out.push(b'\r'),
                b'v' => out.push(0x0b),
                b'\n' => out.push(b'\n'),
                b'd' => {
                    if let Some(v) = convert_number(raw, &mut i, 10, 3) {
                        out.push(v);
                    } else {
                        out.push(b'\\');
                        out.push(b'd');
                    }
                }
                b'o' => {
                    if let Some(v) = convert_number(raw, &mut i, 8, 3) {
                        out.push(v);
                    } else {
                        out.push(b'\\');
                        out.push(b'o');
                    }
                }
                b'x' => {
                    if let Some(v) = convert_number(raw, &mut i, 16, 2) {
                        out.push(v);
                    } else {
                        out.push(b'\\');
                        out.push(b'x');
                    }
                }
                b'c' => {
                    if let Some(v) = decode_ctrl_escape(raw, &mut i, false)? {
                        out.push(v);
                    }
                }
                other if other == delim => {
                    out.push(delim);
                }
                other => {
                    out.push(b'\\');
                    out.push(other);
                }
            }
            continue;
        }
        out.push(b);
        i += 1;
    }
    Ok(out)
}

fn normalize_y_bytes(raw: &[u8], delim: u8) -> Result<Vec<u8>, (usize, &'static [u8])> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        let b = raw[i];
        if b == b'\\' && i + 1 < raw.len() {
            let nxt = raw[i + 1];
            i += 2;
            match nxt {
                b'a' => out.push(0x07),
                b'f' => out.push(0x0c),
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'v' => out.push(0x0b),
                b'\n' => out.push(b'\n'),
                b'd' => {
                    if let Some(v) = convert_number(raw, &mut i, 10, 3) {
                        out.push(v);
                    } else {
                        out.push(b'd');
                    }
                }
                b'o' => {
                    if let Some(v) = convert_number(raw, &mut i, 8, 3) {
                        out.push(v);
                    } else {
                        out.push(b'o');
                    }
                }
                b'x' => {
                    if let Some(v) = convert_number(raw, &mut i, 16, 2) {
                        out.push(v);
                    } else {
                        out.push(b'x');
                    }
                }
                b'c' => {
                    if i >= raw.len() {
                        break;
                    }
                    if let Some(v) = decode_ctrl_escape(raw, &mut i, true)? {
                        out.push(v);
                    } else {
                        break;
                    }
                }
                other if other == delim => out.push(delim),
                other => out.push(other),
            }
            continue;
        }
        out.push(b);
        i += 1;
    }
    Ok(out)
}

fn parse_subst_repl(
    raw: &[u8],
    delim: u8,
    posix: bool,
    posix_warn: bool,
    prog: &[u8],
    warnings: &mut Vec<u8>,
    ended_with_ctrl_c: bool,
) -> Result<Vec<ReplPart>, (usize, &'static [u8])> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        let b = raw[i];
        if b == b'&' {
            out.push(ReplPart::WholeMatch);
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < raw.len() {
            let nxt = raw[i + 1];
            i += 2;
            if posix_warn
                && nxt != b'&'
                && nxt != b'\\'
                && !nxt.is_ascii_digit()
                && nxt != b'\n'
                && nxt != delim
            {
                warnings.extend_from_slice(prog);
                warnings.extend_from_slice(b": warning: using \"\\");
                warnings.push(nxt);
                warnings.extend_from_slice(b"\" in the 's' command is not portable\n");
            }
            match nxt {
                b'&' => out.push(ReplPart::Literal(b'&')),
                b'\\' => out.push(ReplPart::Literal(b'\\')),
                b'0' => out.push(ReplPart::WholeMatch),
                b'1'..=b'9' => out.push(ReplPart::Group(usize::from(nxt - b'0'))),
                b'\n' => out.push(ReplPart::Literal(b'\n')),
                b'n' => out.push(ReplPart::Literal(b'\n')),
                b't' if !posix => out.push(ReplPart::Literal(b'\t')),
                b'r' if !posix => out.push(ReplPart::Literal(b'\r')),
                b'a' if !posix => out.push(ReplPart::Literal(0x07)),
                b'f' if !posix => out.push(ReplPart::Literal(0x0c)),
                b'v' if !posix => out.push(ReplPart::Literal(0x0b)),
                b'u' if !posix => out.push(ReplPart::UpperNext),
                b'U' if !posix => out.push(ReplPart::UpperAll),
                b'l' if !posix => out.push(ReplPart::LowerNext),
                b'L' if !posix => out.push(ReplPart::LowerAll),
                b'E' if !posix => out.push(ReplPart::EndCase),
                b'd' if !posix => {
                    if let Some(v) = convert_number(raw, &mut i, 10, 3) {
                        out.push(ReplPart::Literal(v));
                    } else {
                        out.push(ReplPart::Literal(b'd'));
                    }
                }
                b'o' if !posix => {
                    if let Some(v) = convert_number(raw, &mut i, 8, 3) {
                        out.push(ReplPart::Literal(v));
                    } else {
                        out.push(ReplPart::Literal(b'o'));
                    }
                }
                b'x' if !posix => {
                    if let Some(v) = convert_number(raw, &mut i, 16, 2) {
                        out.push(ReplPart::Literal(v));
                    } else {
                        out.push(ReplPart::Literal(b'x'));
                    }
                }
                b'c' if !posix => {
                    if i >= raw.len() && ended_with_ctrl_c {
                        out.push(ReplPart::Literal(b'\\'));
                    } else if let Some(v) = decode_ctrl_escape(raw, &mut i, false)? {
                        out.push(ReplPart::Literal(v));
                    } else {
                        out.push(ReplPart::Literal(b'\\'));
                    }
                }
                other => out.push(ReplPart::Literal(other)),
            }
            continue;
        }
        out.push(ReplPart::Literal(b));
        i += 1;
    }
    Ok(out)
}

fn parse_addr(
    s: &[u8],
    pos: &mut usize,
    ere: bool,
    posix: bool,
    last_compiled_regex: &mut Option<SedRegex>,
) -> Result<Option<(AddrSpec, bool)>, (usize, &'static [u8])> {
    skip_sed_ws(s, pos, false);
    if *pos >= s.len() {
        return Ok(None);
    }
    if s[*pos] == b'+' || s[*pos] == b'~' {
        return Err((*pos + 1, b"invalid usage of +N or ~N as first address"));
    }
    if s[*pos].is_ascii_digit() {
        let n = parse_u64_prefix(s, pos).unwrap();
        if *pos < s.len() && s[*pos] == b'~' {
            *pos += 1;
            let step = parse_u64_prefix(s, pos).unwrap_or(0);
            return Ok(Some((AddrSpec::Step(n, step), false)));
        }
        return Ok(Some((AddrSpec::Line(n), false)));
    }
    if s[*pos] == b'$' {
        *pos += 1;
        return Ok(Some((AddrSpec::Last, false)));
    }
    let delim = if s[*pos] == b'/' {
        *pos += 1;
        b'/'
    } else if s[*pos] == b'\\' && *pos + 1 < s.len() {
        *pos += 2;
        s[*pos - 1]
    } else if s[*pos] == b'\\' {
        return Err((*pos + 1, b"unterminated address regex"));
    } else {
        return Ok(None);
    };
    let (raw_pat, _) = scan_delimited_raw(s, pos, delim, true, b"unterminated address regex")?;
    let mut icase = false;
    let mut multiline = false;
    while *pos < s.len() && matches!(s[*pos], b'I' | b'M') {
        if raw_pat.is_empty() {
            return Err((*pos + 1, b"cannot specify modifiers on empty regexp"));
        }
        if s[*pos] == b'I' {
            icase = true;
        } else {
            multiline = true;
        }
        *pos += 1;
    }
    if raw_pat.is_empty() {
        return Ok(Some((AddrSpec::Regex(None), true)));
    }
    let norm_pat = normalize_regex_bytes(&raw_pat, delim, posix).map_err(|(_, m)| (*pos, m))?;
    let re = sed_regex::compile(
        &norm_pat,
        RegexOpts {
            extended: ere,
            posix,
            icase,
            multiline,
        },
    )
    .map_err(|m| (*pos, m))?;
    *last_compiled_regex = Some(re.clone());
    Ok(Some((AddrSpec::Regex(Some(re)), false)))
}

fn parse_inline_text(
    s: &[u8],
    pos: &mut usize,
    cmd_pos: usize,
    posix: bool,
) -> Result<Vec<u8>, (usize, &'static [u8])> {
    if *pos >= s.len() {
        return Err((cmd_pos + 1, b"expected \\ after 'a', 'c' or 'i'"));
    }
    if posix {
        while *pos < s.len() && matches!(s[*pos], b' ' | b'\t') {
            *pos += 1;
        }
        if *pos >= s.len() || s[*pos] != b'\\' {
            return Err((cmd_pos + 1, b"expected \\ after 'a', 'c' or 'i'"));
        }
        *pos += 1;
        if *pos >= s.len() {
            return Err((cmd_pos + 1, b"expected \\ after 'a', 'c' or 'i'"));
        }
        if s[*pos] == b'\n' {
            *pos += 1;
        } else if is_crlf(s, *pos) {
            *pos += 2;
        } else {
            return Err((cmd_pos + 1, b"expected \\ after 'a', 'c' or 'i'"));
        }
    } else if s[*pos] == b'\\' {
        *pos += 1;
        if *pos < s.len() && s[*pos] == b'\n' {
            *pos += 1;
        } else if is_crlf(s, *pos) {
            *pos += 2;
        }
    } else {
        skip_hspace(s, pos);
    }

    let mut out = Vec::new();
    while *pos < s.len() {
        let b = s[*pos];
        *pos += 1;
        if b == b'\n' {
            break;
        }
        if b == b'\r' && *pos < s.len() && s[*pos] == b'\n' {
            *pos += 1;
            break;
        }
        if b == b'\\' {
            if *pos >= s.len() {
                break;
            }
            if s[*pos] == b'\n' {
                *pos += 1;
                out.push(b'\n');
                continue;
            }
            if is_crlf(s, *pos) {
                *pos += 2;
                out.push(b'\n');
                continue;
            }
        }
        out.push(b);
    }
    Ok(out)
}

fn parse_word_arg(s: &[u8], pos: &mut usize) -> Vec<u8> {
    skip_hspace(s, pos);
    let start = *pos;
    while *pos < s.len() && !matches!(s[*pos], b';' | b'\n' | b'}' | b'#') && !is_crlf(s, *pos) {
        *pos += 1;
    }
    let mut end = *pos;
    while end > start && matches!(s[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    s[start..end].to_vec()
}

fn parse_file_arg(s: &[u8], pos: &mut usize) -> Vec<u8> {
    skip_hspace(s, pos);
    let start = *pos;
    while *pos < s.len() && !matches!(s[*pos], b'\n') && !is_crlf(s, *pos) {
        *pos += 1;
    }
    let mut end = *pos;
    while end > start && matches!(s[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    s[start..end].to_vec()
}

struct CompiledScript {
    cmds: Vec<SedCmd>,
    top: Vec<usize>,
}

fn parse_version_ok(arg: &[u8]) -> bool {
    if arg.is_empty() {
        return true;
    }
    let mut parts = arg.split(|&b| b == b'.');
    let major = parts
        .next()
        .and_then(|p| core::str::from_utf8(p).ok())
        .and_then(|s| s.parse::<u32>().ok());
    let minor = parts
        .next()
        .and_then(|p| core::str::from_utf8(p).ok())
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    match major {
        Some(maj) => maj < 4 || (maj == 4 && minor <= 10),
        None => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_script_block(
    s: &[u8],
    pos: &mut usize,
    ere: bool,
    sandbox: bool,
    posix: bool,
    posix_warn: bool,
    prog: &[u8],
    warnings: &mut Vec<u8>,
    cmds: &mut Vec<SedCmd>,
    in_block: bool,
    last_compiled_regex: &mut Option<SedRegex>,
    expr_boundaries: &[usize],
) -> Result<Vec<usize>, (usize, &'static [u8])> {
    let mut seq = Vec::new();
    loop {
        skip_sed_ws(s, pos, true);
        if *pos >= s.len() {
            if in_block {
                return Err((0, b"unmatched `{'"));
            }
            break;
        }
        if s[*pos] == b'}' {
            if !in_block {
                return Err((*pos + 1, b"unexpected `}'"));
            }
            *pos += 1;
            break;
        }
        let a1_res = parse_addr(s, pos, ere, posix, last_compiled_regex)?;
        let mut addr_count = 0usize;
        let mut first_is_zero = false;
        let range = if let Some((addr1, _)) = a1_res {
            addr_count = 1;
            first_is_zero = matches!(addr1, AddrSpec::Line(0));
            skip_sed_ws(s, pos, false);
            if *pos < s.len() && s[*pos] == b',' {
                let comma_pos = *pos + 1;
                *pos += 1;
                skip_sed_ws(s, pos, false);
                addr_count = 2;
                if *pos < s.len() && s[*pos] == b'+' {
                    if posix {
                        return Err((comma_pos, b"unexpected `,'"));
                    }
                    *pos += 1;
                    let cnt = parse_u64_prefix(s, pos).unwrap_or(0);
                    AddrRange::Plus(addr1, cnt)
                } else {
                    if first_is_zero && posix {
                        return Err((comma_pos, b"invalid usage of line address 0"));
                    }
                    let a2 = parse_addr(s, pos, ere, posix, last_compiled_regex)?
                        .ok_or((*pos + 1, b"missing second address" as &[u8]))?
                        .0;
                    if posix && matches!(a2, AddrSpec::Step(_, _)) {
                        return Err((comma_pos, b"unexpected `,'"));
                    }
                    if first_is_zero && matches!(a2, AddrSpec::Line(_)) {
                        return Err((*pos, b"invalid usage of line address 0"));
                    }
                    AddrRange::Two(addr1, a2)
                }
            } else {
                AddrRange::One(addr1)
            }
        } else {
            AddrRange::All
        };

        let mut negated = false;
        let mut bang_count = 0usize;
        loop {
            skip_sed_ws(s, pos, false);
            if *pos < s.len() && s[*pos] == b'!' {
                bang_count += 1;
                if bang_count > 1 {
                    return Err((*pos + 1, b"multiple `!'s"));
                }
                negated = !negated;
                *pos += 1;
            } else {
                break;
            }
        }
        if *pos >= s.len() {
            return Err((*pos, b"missing command"));
        }
        let cmd_pos = *pos + 1;
        let cmd_ch = s[*pos];
        *pos += 1;

        if posix && matches!(cmd_ch, b'e' | b'F' | b'v' | b'z' | b'Q' | b'T' | b'R' | b'W') {
            return Err((cmd_pos, match cmd_ch {
                b'e' => b"unknown command: `e'",
                b'F' => b"unknown command: `F'",
                b'v' => b"unknown command: `v'",
                b'z' => b"unknown command: `z'",
                b'Q' => b"unknown command: `Q'",
                b'T' => b"unknown command: `T'",
                b'R' => b"unknown command: `R'",
                b'W' => b"unknown command: `W'",
                _ => b"unknown command",
            }));
        }

        if first_is_zero
            && matches!(range, AddrRange::One(_))
            && (posix || !matches!(cmd_ch, b'r'))
        {
            return Err((cmd_pos, b"invalid usage of line address 0"));
        }

        if addr_count == 2
            && (matches!(cmd_ch, b'q' | b'Q')
                || (posix && matches!(cmd_ch, b'a' | b'i' | b'l' | b'=' | b'r')))
        {
            return Err((cmd_pos, b"command only uses one address"));
        }

        let check_no_extra = |s: &[u8], pos: &mut usize| -> Result<(), (usize, &'static [u8])> {
            skip_hspace(s, pos);
            if !at_cmd_end(s, *pos) {
                return Err((*pos + 1, b"extra characters after command"));
            }
            Ok(())
        };

        let kind = match cmd_ch {
            b'{' => {
                let inner = parse_script_block(
                    s,
                    pos,
                    ere,
                    sandbox,
                    posix,
                    posix_warn,
                    prog,
                    warnings,
                    cmds,
                    true,
                    last_compiled_regex,
                    expr_boundaries,
                )?;
                check_no_extra(s, pos)?;
                SedCmdKind::Block(inner)
            }
            b'}' => {
                if addr_count > 0 {
                    return Err((cmd_pos, b"} doesn't want any addresses"));
                }
                return Err((cmd_pos, b"unexpected `}'"));
            }
            b':' => {
                if addr_count > 0 {
                    return Err((cmd_pos, b": doesn't want any addresses"));
                }
                let lbl = parse_word_arg(s, pos);
                if lbl.is_empty() {
                    return Err((cmd_pos, b"\":\" lacks a label"));
                }
                SedCmdKind::Label(lbl)
            }
            b'b' => {
                let w = parse_word_arg(s, pos);
                SedCmdKind::Branch(if w.is_empty() { None } else { Some(w) })
            }
            b't' => {
                let w = parse_word_arg(s, pos);
                SedCmdKind::BranchSub(if w.is_empty() { None } else { Some(w) }, true)
            }
            b'T' => {
                let w = parse_word_arg(s, pos);
                SedCmdKind::BranchSub(if w.is_empty() { None } else { Some(w) }, false)
            }
            b'd' => {
                check_no_extra(s, pos)?;
                SedCmdKind::Delete
            }
            b'D' => {
                check_no_extra(s, pos)?;
                SedCmdKind::DeleteFirstLine
            }
            b'p' => {
                check_no_extra(s, pos)?;
                SedCmdKind::Print
            }
            b'P' => {
                check_no_extra(s, pos)?;
                SedCmdKind::PrintFirstLine
            }
            b'h' => {
                check_no_extra(s, pos)?;
                SedCmdKind::HoldCopy
            }
            b'H' => {
                check_no_extra(s, pos)?;
                SedCmdKind::HoldAppend
            }
            b'g' => {
                check_no_extra(s, pos)?;
                SedCmdKind::GetCopy
            }
            b'G' => {
                check_no_extra(s, pos)?;
                SedCmdKind::GetAppend
            }
            b'x' => {
                check_no_extra(s, pos)?;
                SedCmdKind::Exchange
            }
            b'n' => {
                check_no_extra(s, pos)?;
                SedCmdKind::Next
            }
            b'N' => {
                check_no_extra(s, pos)?;
                SedCmdKind::NextAppend
            }
            b'=' => {
                check_no_extra(s, pos)?;
                SedCmdKind::LineNumber
            }
            b'F' => {
                check_no_extra(s, pos)?;
                SedCmdKind::Filename
            }
            b'z' => {
                check_no_extra(s, pos)?;
                SedCmdKind::Zap
            }
            b'l' => {
                skip_hspace(s, pos);
                let width = if *pos < s.len() && s[*pos].is_ascii_digit() {
                    if posix {
                        return Err((*pos, b"extra characters after command"));
                    }
                    let v = parse_u64_prefix(s, pos).unwrap() as usize;
                    Some(v)
                } else {
                    None
                };
                check_no_extra(s, pos)?;
                SedCmdKind::List(width)
            }
            b'v' => {
                let w = parse_word_arg(s, pos);
                if !parse_version_ok(&w) {
                    return Err((*pos, b"expected newer version of sed"));
                }
                SedCmdKind::Noop
            }
            b'a' | b'i' | b'c' => {
                if posix && *pos < s.len() && s[*pos] == b'\\' {
                    let after_slash = *pos + 1;
                    if expr_boundaries.contains(&after_slash) {
                        return Err((cmd_pos + 1, b"incomplete command"));
                    }
                }
                let txt = parse_inline_text(s, pos, cmd_pos, posix)?;
                match cmd_ch {
                    b'a' => SedCmdKind::AppendText(txt),
                    b'i' => SedCmdKind::InsertText(txt),
                    _ => SedCmdKind::ChangeText(txt),
                }
            }
            b'r' | b'R' | b'w' | b'W' => {
                if sandbox {
                    return Err((cmd_pos, b"e/r/w commands disabled in sandbox mode"));
                }
                let f = parse_file_arg(s, pos);
                if f.is_empty() {
                    return Err((cmd_pos, b"missing filename in r/R/w/W commands"));
                }
                match cmd_ch {
                    b'r' => SedCmdKind::ReadFile(f),
                    b'R' => SedCmdKind::ReadLine(f),
                    b'w' => SedCmdKind::WriteFile(f),
                    _ => SedCmdKind::WriteFirstLine(f),
                }
            }
            b'e' => {
                if sandbox {
                    return Err((cmd_pos, b"e/r/w commands disabled in sandbox mode"));
                }
                let cmd_arg = parse_file_arg(s, pos);
                SedCmdKind::Execute(if cmd_arg.is_empty() {
                    None
                } else {
                    Some(cmd_arg)
                })
            }
            b'q' | b'Q' => {
                let silent = cmd_ch == b'Q';
                skip_hspace(s, pos);
                let code = if *pos < s.len() && s[*pos].is_ascii_digit() {
                    if posix {
                        return Err((*pos + 1, b"extra characters after command"));
                    }
                    parse_u64_prefix(s, pos).unwrap() as i32
                } else {
                    0
                };
                check_no_extra(s, pos)?;
                SedCmdKind::Quit { code, silent }
            }
            b's' => {
                if *pos >= s.len() {
                    return Err((*pos, b"unterminated `s' command"));
                }
                let delim = s[*pos];
                if delim == b'\n' || delim == b'\\' {
                    return Err((*pos, b"delimiter character is not a single-byte character"));
                }
                *pos += 1;
                let (raw_pat, _) =
                    scan_delimited_raw(s, pos, delim, true, b"unterminated `s' command")?;
                let (raw_repl, ended_ctrl_c) =
                    scan_delimited_raw(s, pos, delim, false, b"unterminated `s' command")?;
                let mut global = false;
                let mut print = false;
                let mut icase = false;
                let mut multiline = false;
                let mut eval = false;
                let mut eval_before_print = false;
                let mut nth = None;
                let mut write_file = None;
                while *pos < s.len() {
                    let fb = s[*pos];
                    if matches!(fb, b';' | b'\n' | b'}' | b'#') || is_crlf(s, *pos) {
                        break;
                    }
                    *pos += 1;
                    match fb {
                        b'g' => {
                            if global {
                                return Err((*pos, b"multiple `g' options to `s' command"));
                            }
                            global = true;
                        }
                        b'p' => {
                            if print {
                                return Err((*pos, b"multiple `p' options to `s' command"));
                            }
                            print = true;
                            if eval {
                                eval_before_print = true;
                            }
                        }
                        b'i' | b'I' => {
                            if posix {
                                return Err((*pos, b"unknown option to `s'"));
                            }
                            icase = true;
                        }
                        b'm' | b'M' => {
                            if posix {
                                return Err((*pos, b"unknown option to `s'"));
                            }
                            multiline = true;
                        }
                        b'e' => {
                            if posix {
                                return Err((*pos, b"unknown option to `s'"));
                            }
                            if sandbox {
                                return Err((*pos, b"e/r/w commands disabled in sandbox mode"));
                            }
                            eval = true;
                        }
                        b'0' => {
                            return Err((*pos, b"number option to `s' command may not be zero"));
                        }
                        b'1'..=b'9' => {
                            if nth.is_some() {
                                return Err((*pos, b"multiple number options to `s' command"));
                            }
                            let mut val = usize::from(fb - b'0');
                            while *pos < s.len() && s[*pos].is_ascii_digit() {
                                val = val.saturating_mul(10).saturating_add(usize::from(s[*pos] - b'0'));
                                *pos += 1;
                            }
                            nth = Some(val);
                        }
                        b'w' => {
                            if sandbox {
                                return Err((*pos, b"e/r/w commands disabled in sandbox mode"));
                            }
                            let f = parse_file_arg(s, pos);
                            if f.is_empty() {
                                return Err((*pos, b"missing filename in r/R/w/W commands"));
                            }
                            write_file = Some(f);
                            break;
                        }
                        b' ' | b'\t' => {}
                        _ => return Err((*pos, b"unknown option to `s'")),
                    }
                }
                let regex = if raw_pat.is_empty() {
                    if last_compiled_regex.is_none() {
                        return Err((0, b"no previous regular expression"));
                    }
                    None
                } else {
                    let norm_pat =
                        normalize_regex_bytes(&raw_pat, delim, posix).map_err(|(_, m)| (*pos, m))?;
                    let compiled = sed_regex::compile(
                        &norm_pat,
                        RegexOpts {
                            extended: ere,
                            posix,
                            icase,
                            multiline,
                        },
                    )
                    .map_err(|m| (*pos, m))?;
                    *last_compiled_regex = Some(compiled.clone());
                    Some(compiled)
                };
                let repl = parse_subst_repl(
                    &raw_repl,
                    delim,
                    posix,
                    posix_warn,
                    prog,
                    warnings,
                    ended_ctrl_c,
                )
                .map_err(|(_, m)| (*pos, m))?;
                let check_re = regex.as_ref().or(last_compiled_regex.as_ref());
                if !posix {
                    if let Some(re) = check_re {
                        for part in &repl {
                            if let ReplPart::Group(g) = *part {
                                if g > re.num_groups() {
                                    return Err((
                                        *pos,
                                        match g {
                                            1 => b"invalid reference \\1 on `s' command's RHS",
                                            2 => b"invalid reference \\2 on `s' command's RHS",
                                            3 => b"invalid reference \\3 on `s' command's RHS",
                                            4 => b"invalid reference \\4 on `s' command's RHS",
                                            5 => b"invalid reference \\5 on `s' command's RHS",
                                            6 => b"invalid reference \\6 on `s' command's RHS",
                                            7 => b"invalid reference \\7 on `s' command's RHS",
                                            8 => b"invalid reference \\8 on `s' command's RHS",
                                            _ => b"invalid reference \\9 on `s' command's RHS",
                                        },
                                    ));
                                }
                            }
                        }
                    }
                }
                SedCmdKind::Subst {
                    regex,
                    repl,
                    global,
                    nth,
                    print,
                    eval,
                    eval_before_print,
                    write_file,
                }
            }
            b'y' => {
                if *pos >= s.len() {
                    return Err((*pos, b"unterminated `y' command"));
                }
                let delim = s[*pos];
                *pos += 1;
                let (raw_from, _) =
                    scan_delimited_raw(s, pos, delim, false, b"unterminated `y' command")?;
                let (raw_to, _) =
                    scan_delimited_raw(s, pos, delim, false, b"unterminated `y' command")?;
                let from = normalize_y_bytes(&raw_from, delim)?;
                let to = normalize_y_bytes(&raw_to, delim)?;
                if from.len() != to.len() {
                    return Err((*pos, b"`y' command strings have different lengths"));
                }
                check_no_extra(s, pos)?;
                SedCmdKind::Translit { from, to }
            }
            b'#' => {
                if addr_count > 0 {
                    return Err((cmd_pos, b"comments don't accept any addresses"));
                }
                while *pos < s.len() && s[*pos] != b'\n' {
                    *pos += 1;
                }
                SedCmdKind::Noop
            }
            b';' | b'\n' => SedCmdKind::Noop,
            b'\r' if *pos < s.len() && s[*pos] == b'\n' => {
                *pos += 1;
                SedCmdKind::Noop
            }
            _ => return Err((cmd_pos, b"unknown command")),
        };
        let idx = cmds.len();
        cmds.push(SedCmd {
            range,
            negated,
            active: false,
            plus_remaining: 0,
            kind,
        });
        seq.push(idx);
    }
    Ok(seq)
}

fn addr_matches(
    spec: &AddrSpec,
    line: u64,
    is_last: bool,
    pat: &[u8],
    last_regex: &mut Option<SedRegex>,
) -> bool {
    match spec {
        AddrSpec::Line(n) => line == *n,
        AddrSpec::Step(f, step) => sed_step_match(*f as u32, *step as u32, line as u32),
        AddrSpec::Last => is_last,
        AddrSpec::Regex(opt_re) => {
            let re = match opt_re {
                Some(r) => {
                    *last_regex = Some(r.clone());
                    r.clone()
                }
                None => match last_regex {
                    Some(r) => r.clone(),
                    None => return false,
                },
            };
            re.find_next_captures(pat, 0).is_some()
        }
    }
}

fn eval_addr_range(
    cmd: &mut SedCmd,
    line: u64,
    is_last: bool,
    pat: &[u8],
    last_regex: &mut Option<SedRegex>,
) -> bool {
    let matched = match &cmd.range {
        AddrRange::All => true,
        AddrRange::One(a) => addr_matches(a, line, is_last, pat, last_regex),
        AddrRange::Two(a1, a2) => {
            if !cmd.active {
                if matches!(a1, AddrSpec::Line(0)) {
                    if addr_matches(a2, line, is_last, pat, last_regex) {
                        cmd.active = false;
                    } else {
                        cmd.active = true;
                    }
                    true
                } else if addr_matches(a1, line, is_last, pat, last_regex) {
                    let end_immediately = match a2 {
                        AddrSpec::Line(n2) => line >= *n2,
                        AddrSpec::Step(f, step) => {
                            *step > 0 && line > *f && sed_step_match(*f as u32, *step as u32, line as u32)
                        }
                        _ => false,
                    };
                    cmd.active = !end_immediately;
                    true
                } else {
                    false
                }
            } else if addr_matches(a2, line, is_last, pat, last_regex) {
                cmd.active = false;
                true
            } else {
                true
            }
        }
        AddrRange::Plus(a1, n) => {
            if !cmd.active {
                if addr_matches(a1, line, is_last, pat, last_regex) {
                    if *n > 0 {
                        cmd.active = true;
                        cmd.plus_remaining = *n;
                    }
                    true
                } else {
                    false
                }
            } else {
                if cmd.plus_remaining > 0 {
                    cmd.plus_remaining -= 1;
                    if cmd.plus_remaining == 0 {
                        cmd.active = false;
                    }
                }
                true
            }
        }
    };
    if cmd.negated { !matched } else { matched }
}

fn expand_replacement(
    repl: &[ReplPart],
    pat: &[u8],
    start: usize,
    end: usize,
    caps: &[Option<(usize, usize)>],
    out: &mut Vec<u8>,
) {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum CaseMode {
        None,
        Upper,
        Lower,
    }
    fn push_byte(
        b: u8,
        all_mode: CaseMode,
        next_mode: &mut CaseMode,
        out: &mut Vec<u8>,
    ) {
        let out_b = match *next_mode {
            CaseMode::Upper => {
                *next_mode = CaseMode::None;
                b.to_ascii_uppercase()
            }
            CaseMode::Lower => {
                *next_mode = CaseMode::None;
                b.to_ascii_lowercase()
            }
            CaseMode::None => match all_mode {
                CaseMode::Upper => b.to_ascii_uppercase(),
                CaseMode::Lower => b.to_ascii_lowercase(),
                CaseMode::None => b,
            },
        };
        out.push(out_b);
    }
    let mut all_mode = CaseMode::None;
    let mut next_mode = CaseMode::None;
    for &part in repl {
        match part {
            ReplPart::Literal(b) => push_byte(b, all_mode, &mut next_mode, out),
            ReplPart::WholeMatch => {
                for &b in &pat[start..end] {
                    push_byte(b, all_mode, &mut next_mode, out);
                }
            }
            ReplPart::Group(g) => {
                if g >= 1 {
                    if let Some(Some((gs, ge))) = caps.get(g - 1) {
                        for &b in &pat[*gs..*ge] {
                            push_byte(b, all_mode, &mut next_mode, out);
                        }
                    }
                }
            }
            ReplPart::UpperNext => next_mode = CaseMode::Upper,
            ReplPart::LowerNext => next_mode = CaseMode::Lower,
            ReplPart::UpperAll => {
                all_mode = CaseMode::Upper;
                next_mode = CaseMode::None;
            }
            ReplPart::LowerAll => {
                all_mode = CaseMode::Lower;
                next_mode = CaseMode::None;
            }
            ReplPart::EndCase => {
                all_mode = CaseMode::None;
                next_mode = CaseMode::None;
            }
        }
    }
}

fn apply_subst(
    regex: &SedRegex,
    repl: &[ReplPart],
    global: bool,
    nth: Option<usize>,
    pat: &mut Vec<u8>,
) -> bool {
    let target = nth.unwrap_or(1);
    let mut out = Vec::with_capacity(pat.len());
    let mut pos = 0usize;
    let mut occ = 0usize;
    let mut replaced = false;
    let mut last_was_nonempty_end = false;
    while pos <= pat.len() {
        let Some((ms, me, caps)) = regex.find_next_captures(pat, pos) else {
            break;
        };
        if last_was_nonempty_end && ms == pos && me == pos {
            if pos < pat.len() {
                out.push(pat[pos]);
                pos += 1;
                last_was_nonempty_end = false;
                continue;
            } else {
                break;
            }
        }
        occ += 1;
        if global || occ == target {
            out.extend_from_slice(&pat[pos..ms]);
            expand_replacement(repl, pat, ms, me, &caps, &mut out);
            replaced = true;
            if !global {
                out.extend_from_slice(&pat[me..]);
                *pat = out;
                return true;
            }
            if ms == me {
                if me < pat.len() {
                    out.push(pat[me]);
                    pos = me + 1;
                } else {
                    pos = me + 1;
                }
                last_was_nonempty_end = false;
            } else {
                pos = me;
                last_was_nonempty_end = true;
            }
        } else {
            let advance = if me == ms { ms + 1 } else { me };
            let copy_end = advance.min(pat.len());
            out.extend_from_slice(&pat[pos..copy_end]);
            pos = advance;
            last_was_nonempty_end = false;
            if !global && occ > target {
                break;
            }
        }
    }
    if replaced {
        if pos <= pat.len() {
            out.extend_from_slice(&pat[pos..]);
        }
        *pat = out;
    }
    replaced
}

fn format_sed_list(pat: &[u8], delim: u8, wrap_width: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut col = 0usize;
    let emit_token = |tok: &[u8], out: &mut Vec<u8>, col: &mut usize| {
        if wrap_width > 0 && *col + tok.len() >= wrap_width {
            out.push(b'\\');
            out.push(b'\n');
            *col = 0;
        }
        out.extend_from_slice(tok);
        *col += tok.len();
    };
    for &b in pat {
        let mut oct = [b'\\', 0, 0, 0];
        let tok: &[u8] = match b {
            b'\\' => b"\\\\",
            0x07 => b"\\a",
            0x08 => b"\\b",
            0x0c => b"\\f",
            0x0d => b"\\r",
            b'\t' => b"\\t",
            0x0b => b"\\v",
            b'\n' => b"\\n",
            0x20..=0x7e => {
                oct[0] = b;
                &oct[..1]
            }
            _ => {
                oct[1] = b'0' + ((b >> 6) & 7);
                oct[2] = b'0' + ((b >> 3) & 7);
                oct[3] = b'0' + (b & 7);
                &oct[..4]
            }
        };
        emit_token(tok, &mut out, &mut col);
    }
    if wrap_width > 0 && col + 1 >= wrap_width {
        out.push(b'\\');
        out.push(b'\n');
    }
    out.push(b'$');
    out.push(delim);
    out
}

struct ReadCursor {
    path: Vec<u8>,
    data: Option<Vec<u8>>,
    offset: usize,
}

struct SedVm<'a> {
    sys: &'a mut dyn Sys,
    prog: &'a [u8],
    quiet: bool,
    posix: bool,
    unbuffered: bool,
    delim: u8,
    default_l_width: usize,
    cmds: Vec<SedCmd>,
    top: Vec<usize>,
    hold: Vec<u8>,
    last_regex: Option<SedRegex>,
    opened_writes: Vec<Vec<u8>>,
    read_cursors: Vec<ReadCursor>,
}

enum CycleControl {
    Continue,
    NextCycle,
    Restart,
    BranchTo(Option<Vec<u8>>),
    Quit(i32),
}

enum InputStream {
    Buffered {
        records: Vec<(Vec<u8>, bool)>,
        names: Vec<Vec<u8>>,
        rec_to_file: Vec<usize>,
        idx: usize,
    },
    UnbufferedStdin {
        done: bool,
        needs_last: bool,
        cur: Option<(Vec<u8>, bool)>,
        next: Option<(Vec<u8>, bool)>,
        line_num: u64,
    },
}

fn script_uses_last_addr(cmds: &[SedCmd]) -> bool {
    cmds.iter().any(|c| match &c.range {
        AddrRange::One(a) | AddrRange::Plus(a, _) => matches!(a, AddrSpec::Last),
        AddrRange::Two(a1, a2) => matches!(a1, AddrSpec::Last) || matches!(a2, AddrSpec::Last),
        AddrRange::All => false,
    })
}

fn read_one_record_stdin(sys: &mut dyn Sys, delim: u8) -> Option<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match sys.read_stdin(&mut byte) {
            Ok(0) => {
                return if buf.is_empty() {
                    None
                } else {
                    Some((buf, false))
                };
            }
            Ok(_) => {
                if byte[0] == delim {
                    return Some((buf, true));
                }
                buf.push(byte[0]);
            }
            Err(_) => {
                return if buf.is_empty() {
                    None
                } else {
                    Some((buf, false))
                };
            }
        }
    }
}

impl<'a> SedVm<'a> {
    fn write_target(&mut self, path: &[u8], data: &[u8], out: &mut Vec<u8>) {
        if !self.posix && path == b"/dev/stderr" {
            let _ = self.sys.write_stderr(data);
            return;
        }
        if !self.posix && path == b"/dev/stdout" {
            out.extend_from_slice(data);
            return;
        }
        let already_opened = self.opened_writes.iter().any(|p| p.as_slice() == path);
        let res = if !already_opened {
            self.opened_writes.push(path.to_vec());
            self.sys.open_create_mode(path, 0o666, true, false)
        } else {
            self.sys.open_write_target(path, true)
        };
        if let Ok(fd) = res {
            let _ = self.sys.write_fd(fd, data);
            let _ = self.sys.close_fd(fd);
        }
    }

    fn read_one_line_from_file(&mut self, path: &[u8]) -> Option<Vec<u8>> {
        let pos_idx = self.read_cursors.iter().position(|c| c.path.as_slice() == path);
        let idx = match pos_idx {
            Some(i) => i,
            None => {
                let data = self.sys.read_file(path).ok();
                self.read_cursors.push(ReadCursor {
                    path: path.to_vec(),
                    data,
                    offset: 0,
                });
                self.read_cursors.len() - 1
            }
        };
        let cursor = &mut self.read_cursors[idx];
        let Some(ref bytes) = cursor.data else {
            return None;
        };
        if cursor.offset >= bytes.len() {
            return None;
        }
        let start = cursor.offset;
        if let Some(rel) = bytes[start..].iter().position(|&b| b == self.delim) {
            let end = start + rel + 1;
            cursor.offset = end;
            Some(bytes[start..end].to_vec())
        } else {
            cursor.offset = bytes.len();
            Some(bytes[start..].to_vec())
        }
    }

    fn run_pre_line_zero_reads(&mut self, out: &mut Vec<u8>) {
        for cmd in &self.cmds {
            if let AddrRange::One(AddrSpec::Line(0)) = cmd.range {
                if let SedCmdKind::ReadFile(ref path) = cmd.kind {
                    if let Ok(data) = self.sys.read_file(path) {
                        out.extend_from_slice(&data);
                    }
                }
            }
        }
    }

    fn run_stream(&mut self, mut stream: InputStream, out: &mut Vec<u8>) -> i32 {
        self.run_pre_line_zero_reads(out);
        let mut line_counter = 0u64;
        loop {
            let fetched = match &mut stream {
                InputStream::Buffered {
                    records,
                    names,
                    rec_to_file,
                    idx,
                } => {
                    if *idx >= records.len() {
                        None
                    } else {
                        let line = (*idx + 1) as u64;
                        let is_last = *idx + 1 == records.len();
                        let pat = records[*idx].0.clone();
                        let eol = records[*idx].1;
                        let fname = names[rec_to_file[*idx]].clone();
                        *idx += 1;
                        Some((pat, eol, line, is_last, fname))
                    }
                }
                InputStream::UnbufferedStdin {
                    done,
                    needs_last,
                    cur,
                    next,
                    line_num,
                } => {
                    if *done {
                        None
                    } else if !*needs_last {
                        if let Some((pat, eol)) = read_one_record_stdin(self.sys, self.delim) {
                            *line_num += 1;
                            Some((pat, eol, *line_num, false, b"-".to_vec()))
                        } else {
                            *done = true;
                            None
                        }
                    } else {
                        if cur.is_none() {
                            *cur = read_one_record_stdin(self.sys, self.delim);
                            if cur.is_some() {
                                *next = read_one_record_stdin(self.sys, self.delim);
                            }
                        }
                        if let Some((pat, eol)) = cur.take() {
                            *line_num += 1;
                            let is_last = next.is_none();
                            *cur = next.take();
                            if cur.is_some() {
                                *next = read_one_record_stdin(self.sys, self.delim);
                            } else {
                                *done = true;
                            }
                            Some((pat, eol, *line_num, is_last, b"-".to_vec()))
                        } else {
                            *done = true;
                            None
                        }
                    }
                }
            };
            let Some((mut pat, mut has_eol, mut cur_line, mut cur_last, mut cur_fname)) = fetched
            else {
                break;
            };
            let _ = &mut line_counter;
            let mut append_queue: Vec<u8> = Vec::new();
            let mut sub_since_read = false;
            let mut suppressed = false;
            let mut quit_code: Option<i32> = None;

            let seq = self.top.clone();
            let mut target_label: Option<Vec<u8>> = None;
            loop {
                let mut seeking = target_label.clone();
                let ctrl = self.exec_list(
                    &seq,
                    &mut pat,
                    &mut has_eol,
                    &mut cur_line,
                    &mut cur_last,
                    &mut cur_fname,
                    &mut stream,
                    &mut append_queue,
                    &mut sub_since_read,
                    &mut suppressed,
                    out,
                    &mut seeking,
                );
                match ctrl {
                    CycleControl::Continue => break,
                    CycleControl::NextCycle => {
                        suppressed = true;
                        break;
                    }
                    CycleControl::Restart => {
                        target_label = None;
                        continue;
                    }
                    CycleControl::BranchTo(lbl) => {
                        if let Some(name) = lbl {
                            target_label = Some(name);
                            continue;
                        }
                        break;
                    }
                    CycleControl::Quit(code) => {
                        quit_code = Some(code);
                        break;
                    }
                }
            }

            if !suppressed && !self.quiet {
                out.extend_from_slice(&pat);
                if has_eol {
                    out.push(self.delim);
                }
            }
            out.extend_from_slice(&append_queue);
            if self.unbuffered && !out.is_empty() {
                if let Err(c) = write_stdout_checked(self.sys, self.prog, out, 4) {
                    return c;
                }
                out.clear();
            }
            if let Some(code) = quit_code {
                return code;
            }
        }
        0
    }

    fn fetch_next_record(
        &mut self,
        stream: &mut InputStream,
    ) -> Option<(Vec<u8>, bool, u64, bool, Vec<u8>)> {
        match stream {
            InputStream::Buffered {
                records,
                names,
                rec_to_file,
                idx,
            } => {
                if *idx >= records.len() {
                    None
                } else {
                    let line = (*idx + 1) as u64;
                    let is_last = *idx + 1 == records.len();
                    let pat = records[*idx].0.clone();
                    let eol = records[*idx].1;
                    let fname = names[rec_to_file[*idx]].clone();
                    *idx += 1;
                    Some((pat, eol, line, is_last, fname))
                }
            }
            InputStream::UnbufferedStdin {
                done,
                needs_last,
                cur,
                next,
                line_num,
            } => {
                if *done {
                    return None;
                }
                if !*needs_last {
                    if let Some((pat, eol)) = read_one_record_stdin(self.sys, self.delim) {
                        *line_num += 1;
                        Some((pat, eol, *line_num, false, b"-".to_vec()))
                    } else {
                        *done = true;
                        None
                    }
                } else if let Some((pat, eol)) = cur.take() {
                    *line_num += 1;
                    let is_last = next.is_none();
                    *cur = next.take();
                    if cur.is_some() {
                        *next = read_one_record_stdin(self.sys, self.delim);
                    } else {
                        *done = true;
                    }
                    Some((pat, eol, *line_num, is_last, b"-".to_vec()))
                } else {
                    *done = true;
                    None
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_list(
        &mut self,
        list: &[usize],
        pat: &mut Vec<u8>,
        has_eol: &mut bool,
        line_num: &mut u64,
        is_last: &mut bool,
        cur_fname: &mut Vec<u8>,
        stream: &mut InputStream,
        append_queue: &mut Vec<u8>,
        sub_since_read: &mut bool,
        suppressed: &mut bool,
        out: &mut Vec<u8>,
        seeking: &mut Option<Vec<u8>>,
    ) -> CycleControl {
        for &cid in list {
            if let Some(ref target) = *seeking {
                match &self.cmds[cid].kind {
                    SedCmdKind::Label(lbl) if lbl == target => {
                        *seeking = None;
                        continue;
                    }
                    SedCmdKind::Block(inner) => {
                        let inner = inner.clone();
                        let res = self.exec_list(
                            &inner,
                            pat,
                            has_eol,
                            line_num,
                            is_last,
                            cur_fname,
                            stream,
                            append_queue,
                            sub_since_read,
                            suppressed,
                            out,
                            seeking,
                        );
                        if seeking.is_none() {
                            if !matches!(res, CycleControl::Continue) {
                                return res;
                            }
                            continue;
                        }
                    }
                    _ => {}
                }
                continue;
            }

            let mut cmd = self.cmds[cid].clone();
            let matches = eval_addr_range(&mut cmd, *line_num, *is_last, pat, &mut self.last_regex);
            self.cmds[cid].active = cmd.active;
            self.cmds[cid].plus_remaining = cmd.plus_remaining;
            if !matches {
                continue;
            }
            match cmd.kind {
                SedCmdKind::Noop | SedCmdKind::Label(_) => {}
                SedCmdKind::Block(inner) => {
                    let res = self.exec_list(
                        &inner,
                        pat,
                        has_eol,
                        line_num,
                        is_last,
                        cur_fname,
                        stream,
                        append_queue,
                        sub_since_read,
                        suppressed,
                        out,
                        seeking,
                    );
                    if !matches!(res, CycleControl::Continue) {
                        return res;
                    }
                }
                SedCmdKind::Delete => return CycleControl::NextCycle,
                SedCmdKind::DeleteFirstLine => {
                    if let Some(nl) = pat.iter().position(|&b| b == self.delim) {
                        pat.drain(..=nl);
                        return CycleControl::Restart;
                    }
                    return CycleControl::NextCycle;
                }
                SedCmdKind::Print => {
                    out.extend_from_slice(pat);
                    if *has_eol {
                        out.push(self.delim);
                    }
                }
                SedCmdKind::PrintFirstLine => {
                    if let Some(nl) = pat.iter().position(|&b| b == self.delim) {
                        out.extend_from_slice(&pat[..=nl]);
                    } else {
                        out.extend_from_slice(pat);
                        if *has_eol {
                            out.push(self.delim);
                        }
                    }
                }
                SedCmdKind::HoldCopy => {
                    self.hold.clear();
                    self.hold.extend_from_slice(pat);
                }
                SedCmdKind::HoldAppend => {
                    self.hold.push(self.delim);
                    self.hold.extend_from_slice(pat);
                }
                SedCmdKind::GetCopy => {
                    pat.clear();
                    pat.extend_from_slice(&self.hold);
                }
                SedCmdKind::GetAppend => {
                    pat.push(self.delim);
                    pat.extend_from_slice(&self.hold);
                }
                SedCmdKind::Exchange => core::mem::swap(pat, &mut self.hold),
                SedCmdKind::Next => {
                    if !self.quiet {
                        out.extend_from_slice(pat);
                        if *has_eol {
                            out.push(self.delim);
                        }
                    }
                    out.extend_from_slice(append_queue);
                    append_queue.clear();
                    let Some((np, neol, nl, nlast, nf)) = self.fetch_next_record(stream) else {
                        *suppressed = true;
                        return CycleControl::Quit(0);
                    };
                    *pat = np;
                    *has_eol = neol;
                    *line_num = nl;
                    *is_last = nlast;
                    *cur_fname = nf;
                    *sub_since_read = false;
                }
                SedCmdKind::NextAppend => {
                    out.extend_from_slice(append_queue);
                    append_queue.clear();
                    let Some((np, neol, nl, nlast, nf)) = self.fetch_next_record(stream) else {
                        if self.posix || self.sys.env_var(b"POSIXLY_CORRECT").is_some() {
                            *suppressed = true;
                        }
                        return CycleControl::Quit(0);
                    };
                    pat.push(self.delim);
                    pat.extend_from_slice(&np);
                    *has_eol = neol;
                    *line_num = nl;
                    *is_last = nlast;
                    *cur_fname = nf;
                    *sub_since_read = false;
                }
                SedCmdKind::LineNumber => {
                    out.extend_from_slice(format!("{line_num}").as_bytes());
                    out.push(self.delim);
                }
                SedCmdKind::Filename => {
                    out.extend_from_slice(cur_fname);
                    out.push(self.delim);
                }
                SedCmdKind::Zap => {
                    pat.clear();
                }
                SedCmdKind::List(w) => {
                    let width = w.unwrap_or(self.default_l_width);
                    out.extend_from_slice(&format_sed_list(pat, self.delim, width));
                }
                SedCmdKind::AppendText(txt) => {
                    append_queue.extend_from_slice(&txt);
                    append_queue.push(self.delim);
                }
                SedCmdKind::InsertText(txt) => {
                    out.extend_from_slice(&txt);
                    out.push(self.delim);
                }
                SedCmdKind::ChangeText(txt) => {
                    let should_emit = match &self.cmds[cid].range {
                        AddrRange::Two(_, _) | AddrRange::Plus(_, _) => !self.cmds[cid].active,
                        _ => true,
                    };
                    if should_emit {
                        out.extend_from_slice(&txt);
                        out.push(self.delim);
                    }
                    return CycleControl::NextCycle;
                }
                SedCmdKind::ReadFile(path) => {
                    if let Ok(data) = self.sys.read_file(&path) {
                        append_queue.extend_from_slice(&data);
                    }
                }
                SedCmdKind::ReadLine(path) => {
                    if let Some(line) = self.read_one_line_from_file(&path) {
                        append_queue.extend_from_slice(&line);
                    }
                }
                SedCmdKind::WriteFile(path) => {
                    let mut buf = pat.clone();
                    if *has_eol {
                        buf.push(self.delim);
                    }
                    self.write_target(&path, &buf, out);
                }
                SedCmdKind::WriteFirstLine(path) => {
                    let mut buf = Vec::new();
                    if let Some(nl) = pat.iter().position(|&b| b == self.delim) {
                        buf.extend_from_slice(&pat[..=nl]);
                    } else {
                        buf.extend_from_slice(pat);
                        if *has_eol {
                            buf.push(self.delim);
                        }
                    }
                    self.write_target(&path, &buf, out);
                }
                SedCmdKind::Execute(opt_cmd) => {
                    if let Some(shell_cmd) = opt_cmd {
                        if let Ok((_, captured)) = self.sys.fork_exec_capture(
                            b"/bin/sh",
                            &[b"/bin/sh", b"-c", &shell_cmd],
                            &[],
                            true,
                            false,
                        ) {
                            out.extend_from_slice(&captured);
                        }
                    } else if let Ok((_, mut captured)) = self.sys.fork_exec_capture(
                        b"/bin/sh",
                        &[b"/bin/sh", b"-c", pat],
                        &[],
                        true,
                        false,
                    ) {
                        if captured.last() == Some(&self.delim) {
                            captured.pop();
                            *has_eol = true;
                        }
                        *pat = captured;
                    }
                }
                SedCmdKind::Branch(lbl) => return CycleControl::BranchTo(lbl),
                SedCmdKind::BranchSub(lbl, on_true) => {
                    let cond = *sub_since_read == on_true;
                    *sub_since_read = false;
                    if cond {
                        return CycleControl::BranchTo(lbl);
                    }
                }
                SedCmdKind::Quit { code, silent } => {
                    if silent {
                        *suppressed = true;
                    }
                    return CycleControl::Quit(code);
                }
                SedCmdKind::Subst {
                    regex,
                    repl,
                    global,
                    nth,
                    print,
                    eval,
                    eval_before_print,
                    write_file,
                } => {
                    let re = match regex {
                        Some(r) => {
                            self.last_regex = Some(r.clone());
                            r
                        }
                        None => match &self.last_regex {
                            Some(r) => r.clone(),
                            None => {
                                emit_stderr(
                                    self.sys,
                                    &[self.prog, b": no previous regular expression\n"].concat(),
                                );
                                return CycleControl::Quit(4);
                            }
                        },
                    };
                    if apply_subst(&re, &repl, global, nth, pat) {
                        *sub_since_read = true;
                        let do_print = |out: &mut Vec<u8>, pat: &[u8], has_eol: bool, delim: u8| {
                            out.extend_from_slice(pat);
                            if has_eol {
                                out.push(delim);
                            }
                        };
                        if print && eval && !eval_before_print {
                            do_print(out, pat, *has_eol, self.delim);
                        }
                        if eval {
                            if let Ok((_, mut captured)) = self.sys.fork_exec_capture(
                                b"/bin/sh",
                                &[b"/bin/sh", b"-c", pat],
                                &[],
                                true,
                                false,
                            ) {
                                if captured.last() == Some(&self.delim) {
                                    captured.pop();
                                }
                                *pat = captured;
                            }
                        }
                        if print && (!eval || eval_before_print) {
                            do_print(out, pat, *has_eol, self.delim);
                        }
                        if let Some(wpath) = write_file {
                            let mut buf = pat.clone();
                            if *has_eol {
                                buf.push(self.delim);
                            }
                            self.write_target(&wpath, &buf, out);
                        }
                    }
                }
                SedCmdKind::Translit { from, to } => {
                    for b in pat.iter_mut() {
                        if let Some(pos) = from.iter().position(|&f| f == *b) {
                            *b = to[pos];
                        }
                    }
                }
            }
        }
        CycleControl::Continue
    }
}

fn split_records(data: &[u8], delim: u8) -> Vec<(Vec<u8>, bool)> {
    let mut records = Vec::new();
    let mut start = 0usize;
    for (i, &b) in data.iter().enumerate() {
        if b == delim {
            records.push((data[start..i].to_vec(), true));
            start = i + 1;
        }
    }
    if start < data.len() {
        records.push((data[start..].to_vec(), false));
    }
    records
}

fn read_all_stdin(sys: &mut dyn Sys) -> Vec<u8> {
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

fn resolve_symlink_chain(sys: &dyn Sys, path: &[u8]) -> Result<Vec<u8>, i32> {
    let mut cur = path.to_vec();
    for _ in 0..40 {
        match sys.readlink(&cur) {
            Ok(target) => {
                if target.starts_with(b"/") {
                    cur = target;
                } else if let Some(slash) = cur.iter().rposition(|&b| b == b'/') {
                    let mut joined = cur[..=slash].to_vec();
                    joined.extend_from_slice(&target);
                    cur = joined;
                } else {
                    cur = target;
                }
            }
            Err(22) => return Ok(cur), // EINVAL: not a symlink
            Err(e) => return Err(e),
        }
    }
    Err(40) // ELOOP
}

fn expand_backup_name(pattern: &[u8], path: &[u8]) -> Vec<u8> {
    if !pattern.contains(&b'*') {
        let mut out = path.to_vec();
        out.extend_from_slice(pattern);
        return out;
    }
    let mut out = Vec::new();
    for &b in pattern {
        if b == b'*' {
            out.extend_from_slice(path);
        } else {
            out.push(b);
        }
    }
    out
}

fn debug_dump_program(cmds: &[SedCmd], list: &[usize], out: &mut Vec<u8>, indent: usize) {
    for &cid in list {
        for _ in 0..indent {
            out.extend_from_slice(b"  ");
        }
        let cmd = &cmds[cid];
        match &cmd.kind {
            SedCmdKind::Label(lbl) => {
                out.push(b':');
                out.extend_from_slice(lbl);
                out.push(b'\n');
            }
            SedCmdKind::Block(inner) => {
                out.extend_from_slice(b"{\n");
                debug_dump_program(cmds, inner, out, indent + 1);
                for _ in 0..indent {
                    out.extend_from_slice(b"  ");
                }
                out.extend_from_slice(b"}\n");
            }
            SedCmdKind::Noop => {}
            _ => {
                out.extend_from_slice(b"<cmd>\n");
            }
        }
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut quiet = false;
    let mut ere = false;
    let mut separate = false;
    let mut sandbox = false;
    let mut posix_flag = false;
    let mut follow_symlinks = false;
    let mut debug_mode = false;
    let mut unbuffered = false;
    let mut delim = b'\n';
    let mut cli_line_len: Option<usize> = None;
    let mut in_place: Option<Vec<u8>> = None;
    let mut raw_chunks: Vec<(ChunkOrigin, Vec<u8>)> = Vec::new();
    let mut expr_counter = 0usize;

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SED_SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(err) => {
            if let Some(first_line_end) = err.stderr.iter().position(|&b| b == b'\n') {
                emit_stderr(sys, &err.stderr[..=first_line_end]);
            }
            return emit_usage(sys, program_name, true);
        }
    };

    for ev in parsed.events {
        match ev {
            OptEvent::Option { val, .. } if val == b'n' as i32 => quiet = true,
            OptEvent::Option { val, .. } if val == b'E' as i32 => ere = true,
            OptEvent::Option { val, .. } if val == b's' as i32 => separate = true,
            OptEvent::Option { val: 256, .. } => debug_mode = true,
            OptEvent::Option { val: 257, .. } => follow_symlinks = true,
            OptEvent::Option { val: 258, .. } => posix_flag = true,
            OptEvent::Option { val: 259, .. } => sandbox = true,
            OptEvent::Option { val, .. } if val == b'u' as i32 => unbuffered = true,
            OptEvent::Option { val, .. } if val == b'z' as i32 => delim = 0,
            OptEvent::Option { val, arg: Some(a) } if val == b'l' as i32 => {
                if let Some(n) = core::str::from_utf8(a).ok().and_then(|s| s.parse::<usize>().ok()) {
                    cli_line_len = Some(n);
                }
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'e' as i32 => {
                expr_counter += 1;
                raw_chunks.push((ChunkOrigin::Expr(expr_counter), a.to_vec()));
            }
            OptEvent::Option { val, arg: Some(p) } if val == b'f' as i32 => {
                let data = if p == b"-" {
                    read_all_stdin(sys)
                } else {
                    match sys.read_file(p) {
                        Ok(d) => d,
                        Err(e) => {
                            let mut msg = Vec::new();
                            msg.extend_from_slice(program_name);
                            msg.extend_from_slice(b": couldn't open file ");
                            msg.extend_from_slice(p);
                            msg.extend_from_slice(b": ");
                            append_strerror(&mut msg, e);
                            msg.push(b'\n');
                            emit_stderr(sys, &msg);
                            return 4;
                        }
                    }
                };
                raw_chunks.push((ChunkOrigin::File(p.to_vec()), data));
            }
            OptEvent::Option { val, arg } if val == b'i' as i32 => {
                in_place = Some(arg.map_or_else(Vec::new, |a| a.to_vec()));
                separate = true;
            }
            OptEvent::Option { val, .. } if val == b'b' as i32 => {}
            OptEvent::Help => return emit_usage(sys, program_name, false),
            OptEvent::Version => {
                let mut msg = Vec::new();
                msg.extend_from_slice(program_name);
                msg.push(b' ');
                msg.extend_from_slice(SED_VERSION_TAIL);
                return match write_stdout_checked(sys, program_name, &msg, 4) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Option { val, .. } if val == b'v' as i32 => {
                let mut msg = Vec::new();
                msg.extend_from_slice(program_name);
                msg.push(b' ');
                msg.extend_from_slice(SED_VERSION_TAIL);
                return match write_stdout_checked(sys, program_name, &msg, 4) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            _ => {}
        }
    }
    let operands = parsed.operands;

    let mut file_ops = &operands[..];
    if raw_chunks.is_empty() {
        let Some((first, rest)) = operands.split_first() else {
            return emit_usage(sys, program_name, true);
        };
        raw_chunks.push((ChunkOrigin::Expr(1), first.to_vec()));
        file_ops = rest;
    }

    if let Some((_, first_data)) = raw_chunks.first() {
        if first_data.starts_with(b"#n") {
            quiet = true;
        }
    }

    let mut full_script = Vec::new();
    let mut chunks = Vec::new();
    let mut expr_boundaries = Vec::new();
    for (i, (origin, data)) in raw_chunks.into_iter().enumerate() {
        if i > 0 {
            expr_boundaries.push(full_script.len());
            full_script.push(b'\n');
        }
        let start = full_script.len();
        full_script.extend_from_slice(&data);
        let end = full_script.len();
        chunks.push(ScriptChunk { origin, start, end });
    }
    let src_map = SourceMap { chunks };

    let mut cmds = Vec::new();
    let mut pos = 0usize;
    let mut last_compiled_regex = None;
    let mut warnings = Vec::new();
    let posix_warn = posix_flag || is_posixly_correct(sys);
    let parse_res = parse_script_block(
        &full_script,
        &mut pos,
        ere,
        sandbox,
        posix_flag,
        posix_warn,
        program_name,
        &mut warnings,
        &mut cmds,
        false,
        &mut last_compiled_regex,
        &expr_boundaries,
    );
    if !warnings.is_empty() {
        emit_stderr(sys, &warnings);
    }
    let top = match parse_res {
        Ok(t) => t,
        Err((cpos, msg)) => {
            let formatted = src_map.format_error(&full_script, program_name, cpos, msg);
            emit_stderr(sys, &formatted);
            return 1;
        }
    };
    let script = CompiledScript { cmds, top };

    if debug_mode {
        let mut dbg = Vec::from(b"SED PROGRAM:\n");
        debug_dump_program(&script.cmds, &script.top, &mut dbg, 1);
        if let Err(c) = write_stdout_checked(sys, program_name, &dbg, 4) {
            return c;
        }
    }

    let default_l_width = cli_line_len.unwrap_or_else(|| {
        sys.env_var(b"COLS")
            .and_then(|v| core::str::from_utf8(&v).ok().and_then(|s| s.parse::<usize>().ok()))
            .filter(|&n| n > 1)
            .map_or(70, |n| n - 1)
    });

    if let Some(ref bak_suffix) = in_place {
        if file_ops.is_empty() {
            let mut msg = Vec::new();
            msg.extend_from_slice(program_name);
            msg.extend_from_slice(b": no input files\n");
            emit_stderr(sys, &msg);
            return 4;
        }
        let mut exit_code = 0;
        let mut opened_writes = Vec::new();
        let mut read_cursors = Vec::new();
        for &orig_path in file_ops {
            let resolved_path = if follow_symlinks {
                match resolve_symlink_chain(sys, orig_path) {
                    Ok(p) => p,
                    Err(e) => {
                        let mut msg = Vec::new();
                        msg.extend_from_slice(program_name);
                        msg.extend_from_slice(b": couldn't readlink ");
                        msg.extend_from_slice(orig_path);
                        msg.extend_from_slice(b": ");
                        append_strerror(&mut msg, e);
                        msg.push(b'\n');
                        emit_stderr(sys, &msg);
                        return 4;
                    }
                }
            } else {
                orig_path.to_vec()
            };
            let path = resolved_path.as_slice();
            let st = match sys.stat(path, follow_symlinks) {
                Ok(s) => s,
                Err(e) => {
                    let mut msg = Vec::new();
                    msg.extend_from_slice(program_name);
                    msg.extend_from_slice(b": can't read ");
                    msg.extend_from_slice(path);
                    msg.extend_from_slice(b": ");
                    append_strerror(&mut msg, e);
                    msg.push(b'\n');
                    emit_stderr(sys, &msg);
                    return 4;
                }
            };
            if (st.mode & 0o170000) != 0o100000 {
                let is_term = if (st.mode & 0o170000) == 0o020000 {
                    if let Ok(fd) = sys.open_file_read(path) {
                        let tty = sys.is_tty(fd);
                        let _ = sys.close_fd(fd);
                        tty
                    } else {
                        false
                    }
                } else {
                    false
                };
                let mut msg = Vec::new();
                msg.extend_from_slice(program_name);
                msg.extend_from_slice(b": couldn't edit ");
                msg.extend_from_slice(path);
                if is_term {
                    msg.extend_from_slice(b": is a terminal\n");
                } else {
                    msg.extend_from_slice(b": not a regular file\n");
                }
                emit_stderr(sys, &msg);
                return 4;
            }
            let data = match sys.read_file(path) {
                Ok(d) => d,
                Err(e) => {
                    let mut msg = Vec::new();
                    msg.extend_from_slice(program_name);
                    msg.extend_from_slice(b": can't read ");
                    msg.extend_from_slice(path);
                    msg.extend_from_slice(b": ");
                    append_strerror(&mut msg, e);
                    msg.push(b'\n');
                    emit_stderr(sys, &msg);
                    return 4;
                }
            };
            let mut tmp_path = path.to_vec();
            tmp_path.extend_from_slice(b".sedtmp");
            let tmp_fd = match sys.open_create_mode(&tmp_path, st.mode & 0o7777, true, false) {
                Ok(fd) => fd,
                Err(e) => {
                    let mut msg = Vec::new();
                    msg.extend_from_slice(program_name);
                    msg.extend_from_slice(b": couldn't open temporary file ");
                    msg.extend_from_slice(&tmp_path);
                    msg.extend_from_slice(b": ");
                    append_strerror(&mut msg, e);
                    msg.push(b'\n');
                    emit_stderr(sys, &msg);
                    return 4;
                }
            };
            let records = split_records(&data, delim);
            let rec_to_file = vec![0usize; records.len()];
            let names = vec![path.to_vec()];
            let mut out = Vec::new();
            let mut vm = SedVm {
                sys,
                prog: program_name,
                quiet,
                posix: posix_flag,
                unbuffered: false,
                delim,
                default_l_width,
                cmds: script.cmds.clone(),
                top: script.top.clone(),
                hold: Vec::new(),
                last_regex: None,
                opened_writes: core::mem::take(&mut opened_writes),
                read_cursors: core::mem::take(&mut read_cursors),
            };
            let qcode = vm.run_stream(
                InputStream::Buffered {
                    records,
                    names,
                    rec_to_file,
                    idx: 0,
                },
                &mut out,
            );
            opened_writes = core::mem::take(&mut vm.opened_writes);
            read_cursors = core::mem::take(&mut vm.read_cursors);
            let _ = sys.write_fd(tmp_fd, &out);
            let _ = sys.close_fd(tmp_fd);
            let _ = sys.chmod_path(&tmp_path, st.mode & 0o7777);

            if !bak_suffix.is_empty() {
                let bak = expand_backup_name(bak_suffix, path);
                if bak.as_slice() != path {
                    if let Err(e) = sys.rename_noreplace(path, &bak, false) {
                        let _ = sys.unlink(&tmp_path);
                        let mut msg = Vec::new();
                        msg.extend_from_slice(program_name);
                        msg.extend_from_slice(b": cannot rename ");
                        msg.extend_from_slice(path);
                        msg.extend_from_slice(b" to ");
                        msg.extend_from_slice(&bak);
                        msg.extend_from_slice(b": ");
                        append_strerror(&mut msg, e);
                        msg.push(b'\n');
                        emit_stderr(sys, &msg);
                        return 4;
                    }
                }
            }
            if let Err(e) = sys.rename_noreplace(&tmp_path, path, false) {
                let _ = sys.unlink(&tmp_path);
                let mut msg = Vec::new();
                msg.extend_from_slice(program_name);
                msg.extend_from_slice(b": cannot rename ");
                msg.extend_from_slice(&tmp_path);
                msg.extend_from_slice(b" to ");
                msg.extend_from_slice(path);
                msg.extend_from_slice(b": ");
                append_strerror(&mut msg, e);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
                return 4;
            }
            if qcode != 0 {
                exit_code = qcode;
            }
        }
        return exit_code;
    }

    if separate && !file_ops.is_empty() {
        let mut out = Vec::new();
        let mut read_err_code = 0;
        let mut vm = SedVm {
            sys,
            prog: program_name,
            quiet,
            posix: posix_flag,
            unbuffered,
            delim,
            default_l_width,
            cmds: script.cmds,
            top: script.top,
            hold: Vec::new(),
            last_regex: None,
            opened_writes: Vec::new(),
            read_cursors: Vec::new(),
        };
        for &orig_path in file_ops {
            let (effective_name, data) = if orig_path == b"-" {
                (b"-".to_vec(), read_all_stdin(vm.sys))
            } else {
                let p = if follow_symlinks {
                    match resolve_symlink_chain(vm.sys, orig_path) {
                        Ok(r) => r,
                        Err(e) => {
                            let mut msg = Vec::new();
                            msg.extend_from_slice(program_name);
                            msg.extend_from_slice(b": couldn't readlink ");
                            msg.extend_from_slice(orig_path);
                            msg.extend_from_slice(b": ");
                            append_strerror(&mut msg, e);
                            msg.push(b'\n');
                            emit_stderr(vm.sys, &msg);
                            return 4;
                        }
                    }
                } else {
                    orig_path.to_vec()
                };
                match vm.sys.read_file(&p) {
                    Ok(d) => (p, d),
                    Err(e) => {
                        let mut msg = Vec::new();
                        msg.extend_from_slice(program_name);
                        msg.extend_from_slice(b": can't read ");
                        msg.extend_from_slice(&p);
                        msg.extend_from_slice(b": ");
                        append_strerror(&mut msg, e);
                        msg.push(b'\n');
                        emit_stderr(vm.sys, &msg);
                        read_err_code = 2;
                        continue;
                    }
                }
            };
            let records = split_records(&data, delim);
            let rec_to_file = vec![0usize; records.len()];
            let names = vec![effective_name];
            let qcode = vm.run_stream(
                InputStream::Buffered {
                    records,
                    names,
                    rec_to_file,
                    idx: 0,
                },
                &mut out,
            );
            if qcode != 0 {
                if let Err(c) = write_stdout_checked(sys, program_name, &out, 4) {
                    return c;
                }
                return qcode;
            }
            for c in &mut vm.cmds {
                c.active = false;
                c.plus_remaining = 0;
            }
        }
        if let Err(c) = write_stdout_checked(sys, program_name, &out, 4) {
            return c;
        }
        return finish_stdout(sys, program_name, read_err_code, 4);
    }

    if unbuffered && (file_ops.is_empty() || (file_ops.len() == 1 && file_ops[0] == b"-")) {
        let needs_last = script_uses_last_addr(&script.cmds);
        let mut out = Vec::new();
        let mut vm = SedVm {
            sys,
            prog: program_name,
            quiet,
            posix: posix_flag,
            unbuffered: true,
            delim,
            default_l_width,
            cmds: script.cmds,
            top: script.top,
            hold: Vec::new(),
            last_regex: None,
            opened_writes: Vec::new(),
            read_cursors: Vec::new(),
        };
        let code = vm.run_stream(
            InputStream::UnbufferedStdin {
                done: false,
                needs_last,
                cur: None,
                next: None,
                line_num: 0,
            },
            &mut out,
        );
        if !out.is_empty() {
            if let Err(c) = write_stdout_checked(sys, program_name, &out, 4) {
                return c;
            }
        }
        return finish_stdout(sys, program_name, code, 4);
    }

    let mut all_records = Vec::new();
    let mut rec_to_file = Vec::new();
    let mut names = Vec::new();
    let mut read_err_code = 0;
    if file_ops.is_empty() {
        let data = read_all_stdin(sys);
        let recs = split_records(&data, delim);
        rec_to_file.resize(recs.len(), 0);
        names.push(b"-".to_vec());
        all_records.extend(recs);
    } else {
        for &orig_path in file_ops {
            let (effective_name, data) = if orig_path == b"-" {
                (b"-".to_vec(), read_all_stdin(sys))
            } else {
                let p = if follow_symlinks {
                    match resolve_symlink_chain(sys, orig_path) {
                        Ok(r) => r,
                        Err(e) => {
                            let mut msg = Vec::new();
                            msg.extend_from_slice(program_name);
                            msg.extend_from_slice(b": couldn't readlink ");
                            msg.extend_from_slice(orig_path);
                            msg.extend_from_slice(b": ");
                            append_strerror(&mut msg, e);
                            msg.push(b'\n');
                            emit_stderr(sys, &msg);
                            return 4;
                        }
                    }
                } else {
                    orig_path.to_vec()
                };
                match sys.read_file(&p) {
                    Ok(d) => (p, d),
                    Err(e) => {
                        let mut msg = Vec::new();
                        msg.extend_from_slice(program_name);
                        msg.extend_from_slice(b": can't read ");
                        msg.extend_from_slice(&p);
                        msg.extend_from_slice(b": ");
                        append_strerror(&mut msg, e);
                        msg.push(b'\n');
                        emit_stderr(sys, &msg);
                        read_err_code = 2;
                        continue;
                    }
                }
            };
            let fidx = names.len();
            names.push(effective_name);
            let recs = split_records(&data, delim);
            rec_to_file.resize(all_records.len() + recs.len(), fidx);
            all_records.extend(recs);
        }
    }

    let mut out = Vec::new();
    let mut vm = SedVm {
        sys,
        prog: program_name,
        quiet,
        posix: posix_flag,
        unbuffered,
        delim,
        default_l_width,
        cmds: script.cmds,
        top: script.top,
        hold: Vec::new(),
        last_regex: None,
        opened_writes: Vec::new(),
        read_cursors: Vec::new(),
    };
    let mut code = if all_records.is_empty() && read_err_code != 0 {
        read_err_code
    } else {
        vm.run_stream(
            InputStream::Buffered {
                records: all_records,
                names,
                rec_to_file,
                idx: 0,
            },
            &mut out,
        )
    };
    if code == 0 && read_err_code != 0 {
        code = read_err_code;
    }
    if let Err(c) = write_stdout_checked(sys, program_name, &out, 4) {
        return c;
    }
    finish_stdout(sys, program_name, code, 4)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    fn run_sed_stdin(args: &[&[u8]], stdin_data: &[u8]) -> (i32, Vec<u8>, Vec<u8>) {
        let mut sys = MockSys::default();
        sys.stdin = stdin_data.to_vec();
        let code = run(b"sed", args, &mut sys);
        (code, sys.stdout.clone(), sys.stderr.clone())
    }

    #[test]
    fn runtime_last_executed_regex_recall_no_loop() {
        let (code, out, err) = run_sed_stdin(
            &[b"p;s/e/X/p;:x;s//Y/p;/f/bx"],
            b"eeefff\n",
        );
        assert_eq!(code, 0);
        assert!(err.is_empty());
        assert_eq!(
            out,
            b"eeefff\nXeefff\nXYefff\nXYeYff\nXYeYYf\nXYeYYY\nXYeYYY\n"
        );
    }

    #[test]
    fn ere_backref_anchor_and_posix_bre_star_star() {
        let (code, out, err) = run_sed_stdin(&[b"-E", b"s/^(.?)(.?).?\\2\\1$/X/"], b"ab\n");
        assert_eq!(code, 0);
        assert!(err.is_empty());
        assert_eq!(out, b"ab\n");

        let (code2, out2, _) = run_sed_stdin(&[b"-E", b"s/^(.?)(.?).?\\2\\1/X/"], b"ab\n");
        assert_eq!(code2, 0);
        assert_eq!(out2, b"Xb\n");

        let (code3, out3, _) = run_sed_stdin(&[b"s/1**//"], b"10\n11\n20\n");
        assert_eq!(code3, 0);
        assert_eq!(out3, b"0\n\n20\n");

        let (code4, _, err4) = run_sed_stdin(&[b"--posix", b"s/1**//"], b"10\n");
        assert_eq!(code4, 1);
        assert_eq!(
            err4,
            b"sed: -e expression #1, char 7: Invalid preceding regular expression\n"
        );
    }

    #[test]
    fn subst_options_multiline_and_replacements() {
        let (code, out, _) = run_sed_stdin(&[b"N;s/^./X/gm"], b"foo\nbar\n");
        assert_eq!(code, 0);
        assert_eq!(out, b"Xoo\nXar\n");

        let (code2, out2, _) = run_sed_stdin(&[b"N;s/^./X/g"], b"foo\nbar\n");
        assert_eq!(code2, 0);
        assert_eq!(out2, b"Xoo\nbar\n");

        let (code3, out3, _) = run_sed_stdin(&[b"-E", b"s/(.)(.)(.)/\\U\\1\\E\\2\\l\\3/"], b"abCde\n");
        assert_eq!(code3, 0);
        assert_eq!(out3, b"Abcde\n");

        let (code4, out4, _) = run_sed_stdin(&[b"--posix", b"s/./\\l&/"], b"A\n");
        assert_eq!(code4, 0);
        assert_eq!(out4, b"lA\n");
    }

    #[test]
    fn normalize_text_and_convert_numbers() {
        let (code, out, _) = run_sed_stdin(
            &[b"1s/./\\d13/;2s/./\\o377/;3s/./\\xce/;4s/./\\cA/;5s/./\\c\\\\/"],
            b"a\na\na\na\na\n",
        );
        assert_eq!(code, 0);
        assert_eq!(out, b"\r\n\xff\n\xce\n\x01\n\x1c\n");

        let (code2, _, err2) = run_sed_stdin(&[b"1s/./\\c\\d/"], b"a\n");
        assert_eq!(code2, 1);
        assert_eq!(
            err2,
            b"sed: -e expression #1, char 10: recursive escaping after \\c not allowed\n"
        );
    }

    #[test]
    fn compile_errors_and_posix_checks() {
        let (c1, _, e1) = run_sed_stdin(&[b":"], b"x\n");
        assert_eq!(c1, 1);
        assert_eq!(e1, b"sed: -e expression #1, char 1: \":\" lacks a label\n");

        let (c2, _, e2) = run_sed_stdin(&[b"s/abc/\\1/g"], b"");
        assert_eq!(c2, 1);
        assert_eq!(
            e2,
            b"sed: -e expression #1, char 10: invalid reference \\1 on `s' command's RHS\n"
        );

        let (c3, _, e3) = run_sed_stdin(&[b"--posix", b"s/abc/\\1/g"], b"");
        assert_eq!(c3, 0);
        assert!(e3.is_empty());

        let (c4, _, e4) = run_sed_stdin(&[b"//M,$p"], b"");
        assert_eq!(c4, 1);
        assert_eq!(
            e4,
            b"sed: -e expression #1, char 3: cannot specify modifiers on empty regexp\n"
        );

        let (c5, _, e5) = run_sed_stdin(&[b"--sandbox", b"s/^//wh"], b"a\n");
        assert_eq!(c5, 1);
        assert_eq!(
            e5,
            b"sed: -e expression #1, char 6: e/r/w commands disabled in sandbox mode\n"
        );
    }

    #[test]
    fn cmd_l_cmd_0r_cmd_r_and_inplace_suffix() {
        let mut sys = MockSys::default();
        sys.files.insert(b"in1".to_vec(), b"HELLO\nWORLD\n".to_vec());
        sys.files.insert(b"in2".to_vec(), b"1\n2\n3\n".to_vec());
        assert_eq!(run(b"sed", &[b"0rin1", b"in2"], &mut sys), 0);
        assert_eq!(sys.stdout, b"HELLO\nWORLD\n1\n2\n3\n");

        let mut sys_r = MockSys::default();
        sys_r.files.insert(b"a".to_vec(), b"x\ny\n".to_vec());
        sys_r.files.insert(b"b".to_vec(), b"1\n2\n".to_vec());
        assert_eq!(run(b"sed", &[b"-e", b"1Rb", b"-e", b"2Rb", b"a"], &mut sys_r), 0);
        assert_eq!(sys_r.stdout, b"x\n1\ny\n2\n");

        let (cl, outl, _) = run_sed_stdin(&[b"-n", b"l11"], b"0123456789012345\n");
        assert_eq!(cl, 0);
        assert_eq!(outl, b"0123456789\\\n012345$\n");

        let mut sys_i = MockSys::default();
        sys_i.files.insert(b"b".to_vec(), b"hi\n".to_vec());
        assert_eq!(run(b"sed", &[b"-i*.foo", b"=", b"b"], &mut sys_i), 0);
        assert_eq!(sys_i.read_file(b"b.foo").unwrap(), b"hi\n");
        assert_eq!(sys_i.read_file(b"b").unwrap(), b"1\nhi\n");
    }

    #[test]
    fn nulldata_posix_char_class_and_unbuffered() {
        let (cz, outz, _) = run_sed_stdin(&[b"-zn", b"l"], b"AB\0CD\nEF\n\0");
        assert_eq!(cz, 0);
        assert_eq!(outz, b"AB$\0CD\\nEF\\n$\0");

        let (cp, outp, _) = run_sed_stdin(&[b"--posix", b"s/\\t[\\t]\\t/X/"], b"\tt\t\n");
        assert_eq!(cp, 0);
        assert_eq!(outp, b"X\n");

        let mut sys_u = MockSys::default();
        sys_u.stdin = b"1\n2\n".to_vec();
        assert_eq!(run(b"sed", &[b"-u", b"1q"], &mut sys_u), 0);
        assert_eq!(sys_u.stdout, b"1\n");
        let mut rest = [0u8; 16];
        let n = sys_u.read_stdin(&mut rest).unwrap();
        assert_eq!(&rest[..n], b"2\n");
    }

    #[test]
    fn uniq_binary_xemacs_comment_n_and_follow_symlinks() {
        let (cu, outu, _) = run_sed_stdin(
            &[b"h;:b;$b;N;/^\\(.*\\)\\n\\1$/{g;bb;};$b;P;D"],
            b"a\na\nb\nc\nc\nd\n",
        );
        assert_eq!(cu, 0);
        assert_eq!(outu, b"a\nb\nc\nd\n");

        let (cb, outb, _) = run_sed_stdin(
            &[b"-n", b"s/^[^\\n]*\\n//;p"],
            b"abc\ndef\n",
        );
        assert_eq!(cb, 0);
        assert_eq!(outb, b"abc\ndef\n");

        let (cn1, outn1, _) = run_sed_stdin(&[b"-e", b"=", b"-e", b"#n"], b"x\n");
        assert_eq!(cn1, 0);
        assert_eq!(outn1, b"1\nx\n");

        let (cn2, outn2, _) = run_sed_stdin(&[b"-e", b"#n", b"-e", b"="], b"x\n");
        assert_eq!(cn2, 0);
        assert_eq!(outn2, b"1\n");

        let mut sys_sym = MockSys::default();
        sys_sym.files.insert(b"a".to_vec(), b"dummy\n".to_vec());
        sys_sym.symlinks.insert(b"la1".to_vec(), b"a".to_vec());
        sys_sym.symlinks.insert(b"la2".to_vec(), b"la1".to_vec());
        assert_eq!(
            run(b"sed", &[b"-n", b"--follow-symlinks", b"F", b"la1", b"la2"], &mut sys_sym),
            0
        );
        assert_eq!(sys_sym.stdout, b"a\na\n");

        let mut sys_pc = MockSys::default();
        sys_pc.env.push((b"POSIXLY_CORRECT".to_vec(), b"1".to_vec()));
        sys_pc.stdin = b"alpha\ngamma\n".to_vec();
        assert_eq!(run(b"sed", &[b"N;D"], &mut sys_pc), 0);
        assert_eq!(sys_pc.stdout, b"");
    }
}
