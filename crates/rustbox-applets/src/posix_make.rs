// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::{format_error, short_program_name};
use rustbox_sys::Sys;

use crate::common::{emit_stderr, finish_stdout, read_all_stdin, write_stdout_checked};

const MAKE_VERSION: &[u8] = b"make (rustbox POSIX.1-2024) 1.0\n";

const MAKE_HELP: &[u8] = b"\
Usage: make [options] [macro=value ...] [target ...]\n\
Options:\n\
  -C dir        Change to directory dir before reading makefiles\n\
  -e            Environment variables override makefile assignments\n\
  -f file       Read file as a makefile ('-' for stdin)\n\
  -i            Ignore errors from recipe commands\n\
  -j jobs       Maximum number of concurrent jobs\n\
  -k            Continue updating independent targets after an error\n\
  -n            Dry-run: print commands without executing them\n\
  -p            Print macro and target database\n\
  -q            Question mode: exit 0 if up-to-date, 1 if rebuild needed, 2 on error\n\
  -r            Clear suffix list and disable built-in inference rules\n\
  -s            Silent mode: do not echo commands\n\
  -S            Stop on first error (cancels -k)\n\
  -t            Touch targets instead of running recipes\n\
  --help        Display this help and exit\n\
  --version     Display version information and exit\n";

const MAX_EXPANSION_DEPTH: usize = 256;
const MAX_INCLUDE_DEPTH: usize = 64;

const DEFAULT_SUFFIXES: &[&[u8]] = &[b".o", b".c", b".s", b".sh", b".a"];

const SPECIAL_TARGETS: &[&[u8]] = &[
    b".PHONY",
    b".SUFFIXES",
    b".DEFAULT",
    b".PRECIOUS",
    b".SILENT",
    b".IGNORE",
    b".POSIX",
    b".NOTPARALLEL",
    b".WAIT",
    b".SCCS_GET",
];

#[derive(Clone, Debug)]
struct MakeOptions {
    chdir_dirs: Vec<Vec<u8>>,
    makefiles: Vec<Vec<u8>>,
    env_overrides: bool,
    ignore_errors: bool,
    jobs: usize,
    jobs_set: bool,
    keep_going: bool,
    dry_run: bool,
    print_db: bool,
    question: bool,
    no_builtin_rules: bool,
    silent: bool,
    touch: bool,
}

impl Default for MakeOptions {
    fn default() -> Self {
        Self {
            chdir_dirs: Vec::new(),
            makefiles: Vec::new(),
            env_overrides: false,
            ignore_errors: false,
            jobs: 1,
            jobs_set: false,
            keep_going: false,
            dry_run: false,
            print_db: false,
            question: false,
            no_builtin_rules: false,
            silent: false,
            touch: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MacroOrigin {
    Default,
    Env,
    Makefile,
    Cli,
}

impl MacroOrigin {
    fn rank(self, env_overrides: bool) -> u8 {
        match (self, env_overrides) {
            (Self::Default, _) => 0,
            (Self::Env, false) => 1,
            (Self::Makefile, false) => 2,
            (Self::Makefile, true) => 1,
            (Self::Env, true) => 2,
            (Self::Cli, _) => 3,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AssignOp {
    Delayed,          // =
    Immediate,        // := or ::=
    ImmediatePreserve,// :::=
    Conditional,      // ?=
    Append,           // +=
    Shell,            // !=
}

#[derive(Clone, Debug)]
struct MacroEntry {
    value: Vec<u8>,
    immediate: bool,
    origin: MacroOrigin,
}

#[derive(Clone, Debug, Default)]
struct AutoVars<'a> {
    target: &'a [u8],       // $@
    member: &'a [u8],       // $%
    first_prereq: &'a [u8], // $<
    newer_prereqs: &'a [u8],// $?
    all_prereqs: &'a [u8],  // $^
    all_prereqs_dup: &'a [u8], // $+
    stem: &'a [u8],         // $*
}

struct MacroTable {
    entries: BTreeMap<Vec<u8>, MacroEntry>,
    env_overrides: bool,
    cli_exports: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl MacroTable {
    fn new(env_overrides: bool) -> Self {
        Self {
            entries: BTreeMap::new(),
            env_overrides,
            cli_exports: BTreeMap::new(),
        }
    }

    fn can_assign(&self, name: &[u8], new_origin: MacroOrigin) -> bool {
        let Some(existing) = self.entries.get(name) else {
            return true;
        };
        new_origin.rank(self.env_overrides) >= existing.origin.rank(self.env_overrides)
    }

    fn set_raw(&mut self, name: Vec<u8>, value: Vec<u8>, immediate: bool, origin: MacroOrigin) {
        if !self.can_assign(&name, origin) {
            return;
        }
        if origin == MacroOrigin::Cli && name != b"MAKEFLAGS" && name != b"SHELL" {
            self.cli_exports.insert(name.clone(), value.clone());
        }
        self.entries.insert(
            name,
            MacroEntry {
                value,
                immediate,
                origin,
            },
        );
    }

    fn assign(
        &mut self,
        name: &[u8],
        op: AssignOp,
        rhs: &[u8],
        origin: MacroOrigin,
        sys: &mut dyn Sys,
    ) {
        if name.is_empty() || !self.can_assign(name, origin) {
            return;
        }
        match op {
            AssignOp::Delayed => {
                self.set_raw(name.to_vec(), rhs.to_vec(), false, origin);
            }
            AssignOp::Immediate => {
                let expanded = self.expand(rhs, &AutoVars::default(), 0, false);
                self.set_raw(name.to_vec(), expanded, true, origin);
            }
            AssignOp::ImmediatePreserve => {
                let expanded = self.expand(rhs, &AutoVars::default(), 0, true);
                self.set_raw(name.to_vec(), expanded, false, origin);
            }
            AssignOp::Conditional => {
                if !self.entries.contains_key(name) {
                    self.set_raw(name.to_vec(), rhs.to_vec(), false, origin);
                }
            }
            AssignOp::Append => {
                if let Some(existing) = self.entries.get(name).cloned() {
                    let mut combined = existing.value;
                    let rhs_val = if existing.immediate {
                        self.expand(rhs, &AutoVars::default(), 0, false)
                    } else {
                        rhs.to_vec()
                    };
                    if !combined.is_empty() && !rhs_val.is_empty() {
                        combined.push(b' ');
                    }
                    combined.extend_from_slice(&rhs_val);
                    self.set_raw(name.to_vec(), combined, existing.immediate, origin);
                } else {
                    self.set_raw(name.to_vec(), rhs.to_vec(), false, origin);
                }
            }
            AssignOp::Shell => {
                let cmd = self.expand(rhs, &AutoVars::default(), 0, false);
                let out = run_shell_capture(self, sys, &cmd);
                self.set_raw(name.to_vec(), out, true, origin);
            }
        }
    }

    fn get_expanded(&self, name: &[u8], auto: &AutoVars<'_>, depth: usize) -> Vec<u8> {
        if let Some(val) = lookup_auto_var(name, auto) {
            return val;
        }
        let Some(entry) = self.entries.get(name) else {
            return Vec::new();
        };
        if entry.immediate {
            entry.value.clone()
        } else {
            self.expand(&entry.value, auto, depth + 1, false)
        }
    }

    fn expand(
        &self,
        input: &[u8],
        auto: &AutoVars<'_>,
        depth: usize,
        preserve_dollar_dollar: bool,
    ) -> Vec<u8> {
        if depth >= MAX_EXPANSION_DEPTH {
            return input.to_vec();
        }
        let mut out = Vec::with_capacity(input.len());
        let mut i = 0usize;
        while i < input.len() {
            if input[i] != b'$' {
                out.push(input[i]);
                i += 1;
                continue;
            }
            if i + 1 >= input.len() {
                i += 1;
                continue;
            }
            let next = input[i + 1];
            if next == b'$' {
                if preserve_dollar_dollar {
                    out.extend_from_slice(b"$$");
                } else {
                    out.push(b'$');
                }
                i += 2;
                continue;
            }
            if next == b'(' || next == b'{' {
                let open = next;
                let close = if open == b'(' { b')' } else { b'}' };
                if let Some(end) = find_matching_delim(input, i + 2, open, close) {
                    let inner = &input[i + 2..end];
                    let val = self.eval_braced_macro(inner, auto, depth);
                    out.extend_from_slice(&val);
                    i = end + 1;
                    continue;
                }
                out.push(b'$');
                i += 1;
                continue;
            }
            if is_ascii_blank(next) || next == b'\n' {
                i += 2;
                continue;
            }
            let val = self.get_expanded(&[next], auto, depth);
            out.extend_from_slice(&val);
            i += 2;
        }
        out
    }

    fn eval_braced_macro(&self, inner: &[u8], auto: &AutoVars<'_>, depth: usize) -> Vec<u8> {
        if let Some(colon_pos) = find_top_level_byte(inner, b':') {
            let name_raw = &inner[..colon_pos];
            let subst_raw = &inner[colon_pos + 1..];
            let name = self.expand(name_raw, auto, depth + 1, false);
            let subst = self.expand(subst_raw, auto, depth + 1, false);
            let val = self.get_expanded(&name, auto, depth);
            if let Some(eq_pos) = subst.iter().position(|&b| b == b'=') {
                let lhs = &subst[..eq_pos];
                let rhs = &subst[eq_pos + 1..];
                return apply_macro_substitution(&val, lhs, rhs);
            }
            return val;
        }
        let name = self.expand(inner, auto, depth + 1, false);
        self.get_expanded(&name, auto, depth)
    }

    fn build_child_env(&self, sys: &dyn Sys) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut map: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        for (k, v) in sys.env_vars() {
            map.insert(k, v);
        }
        if let Some(mf) = self.entries.get(b"MAKEFLAGS".as_slice()) {
            let expanded = if mf.immediate {
                mf.value.clone()
            } else {
                self.expand(&mf.value, &AutoVars::default(), 0, false)
            };
            map.insert(b"MAKEFLAGS".to_vec(), expanded);
        }
        if !self.env_overrides {
            if let Some(curdir) = self.entries.get(b"CURDIR".as_slice()) {
                if map.contains_key(b"CURDIR".as_slice()) {
                    let expanded = if curdir.immediate {
                        curdir.value.clone()
                    } else {
                        self.expand(&curdir.value, &AutoVars::default(), 0, false)
                    };
                    map.insert(b"CURDIR".to_vec(), expanded);
                }
            }
        }
        for (k, v) in &self.cli_exports {
            map.insert(k.clone(), v.clone());
        }
        for (k, entry) in &self.entries {
            if k == b"SHELL" {
                continue;
            }
            if map.contains_key(k) && entry.origin != MacroOrigin::Default {
                if !self.env_overrides || entry.origin != MacroOrigin::Makefile {
                    let expanded = if entry.immediate {
                        entry.value.clone()
                    } else {
                        self.expand(&entry.value, &AutoVars::default(), 0, false)
                    };
                    map.insert(k.clone(), expanded);
                }
            }
        }
        map.into_iter().collect()
    }
}

fn find_matching_delim(data: &[u8], start: usize, open: u8, close: u8) -> Option<usize> {
    let mut depth = 1usize;
    let mut i = start;
    while i < data.len() {
        let b = data[i];
        if b == b'$' && i + 1 < data.len() {
            if data[i + 1] == b'$' {
                i += 2;
                continue;
            }
            if data[i + 1] == open {
                depth += 1;
                i += 2;
                continue;
            }
        } else if b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn find_top_level_byte(data: &[u8], needle: u8) -> Option<usize> {
    let mut paren_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut i = 0usize;
    while i < data.len() {
        let b = data[i];
        if b == b'$' && i + 1 < data.len() {
            if data[i + 1] == b'(' {
                paren_depth += 1;
                i += 2;
                continue;
            }
            if data[i + 1] == b'{' {
                brace_depth += 1;
                i += 2;
                continue;
            }
            if data[i + 1] == b'$' {
                i += 2;
                continue;
            }
        }
        if paren_depth > 0 && b == b')' {
            paren_depth -= 1;
        } else if brace_depth > 0 && b == b'}' {
            brace_depth -= 1;
        } else if paren_depth == 0 && brace_depth == 0 && b == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn apply_macro_substitution(val: &[u8], lhs: &[u8], rhs: &[u8]) -> Vec<u8> {
    let words = split_words(val);
    let mut out = Vec::new();
    let pct_lhs = lhs.iter().position(|&b| b == b'%');
    for (idx, word) in words.iter().enumerate() {
        if idx > 0 {
            out.push(b' ');
        }
        if let Some(pct) = pct_lhs {
            let prefix = &lhs[..pct];
            let suffix = &lhs[pct + 1..];
            if word.len() >= prefix.len() + suffix.len()
                && word.starts_with(prefix)
                && word.ends_with(suffix)
            {
                let stem = &word[prefix.len()..word.len() - suffix.len()];
                if let Some(rpct) = rhs.iter().position(|&b| b == b'%') {
                    out.extend_from_slice(&rhs[..rpct]);
                    out.extend_from_slice(stem);
                    out.extend_from_slice(&rhs[rpct + 1..]);
                } else {
                    out.extend_from_slice(rhs);
                }
            } else {
                out.extend_from_slice(word);
            }
        } else if word.ends_with(lhs) {
            out.extend_from_slice(&word[..word.len() - lhs.len()]);
            out.extend_from_slice(rhs);
        } else {
            out.extend_from_slice(word);
        }
    }
    out
}

fn lookup_auto_var(name: &[u8], auto: &AutoVars<'_>) -> Option<Vec<u8>> {
    if name.len() == 1 {
        return match name[0] {
            b'@' => Some(auto.target.to_vec()),
            b'%' => Some(auto.member.to_vec()),
            b'<' => Some(auto.first_prereq.to_vec()),
            b'?' => Some(auto.newer_prereqs.to_vec()),
            b'^' => Some(auto.all_prereqs.to_vec()),
            b'+' => Some(auto.all_prereqs_dup.to_vec()),
            b'*' => Some(auto.stem.to_vec()),
            _ => None,
        };
    }
    if name.len() == 2 && (name[1] == b'D' || name[1] == b'F') {
        let base = lookup_auto_var(&[name[0]], auto)?;
        let is_dir = name[1] == b'D';
        let words = split_words(&base);
        let mut out = Vec::new();
        for (idx, w) in words.iter().enumerate() {
            if idx > 0 {
                out.push(b' ');
            }
            if is_dir {
                out.extend_from_slice(path_dir_part(w));
            } else {
                out.extend_from_slice(path_file_part(w));
            }
        }
        return Some(out);
    }
    None
}

fn path_dir_part(p: &[u8]) -> &[u8] {
    match p.iter().rposition(|&b| b == b'/') {
        Some(0) => b"/",
        Some(pos) => &p[..pos],
        None => b".",
    }
}

fn path_file_part(p: &[u8]) -> &[u8] {
    match p.iter().rposition(|&b| b == b'/') {
        Some(pos) => &p[pos + 1..],
        None => p,
    }
}

fn is_ascii_blank(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn trim_blanks(s: &[u8]) -> &[u8] {
    let start = s.iter().position(|&b| !is_ascii_blank(b)).unwrap_or(s.len());
    let end = s
        .iter()
        .rposition(|&b| !is_ascii_blank(b))
        .map(|p| p + 1)
        .unwrap_or(start);
    &s[start..end]
}

fn trim_leading_blanks(s: &[u8]) -> &[u8] {
    let start = s.iter().position(|&b| !is_ascii_blank(b)).unwrap_or(s.len());
    &s[start..]
}

fn split_words(s: &[u8]) -> Vec<&[u8]> {
    let mut words = Vec::new();
    let mut i = 0usize;
    while i < s.len() {
        while i < s.len() && (is_ascii_blank(s[i]) || s[i] == b'\n') {
            i += 1;
        }
        if i >= s.len() {
            break;
        }
        let start = i;
        while i < s.len() && !is_ascii_blank(s[i]) && s[i] != b'\n' {
            i += 1;
        }
        words.push(&s[start..i]);
    }
    words
}

fn join_words(words: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (idx, w) in words.iter().enumerate() {
        if idx > 0 {
            out.push(b' ');
        }
        out.extend_from_slice(w);
    }
    out
}

fn parse_archive_member(name: &[u8]) -> Option<(&[u8], &[u8])> {
    let open = name.iter().position(|&b| b == b'(')?;
    if !name.ends_with(b")") || open == 0 {
        return None;
    }
    let lib = &name[..open];
    let member = &name[open + 1..name.len() - 1];
    if member.is_empty() {
        return None;
    }
    Some((lib, member))
}

#[derive(Clone, Debug, Default)]
struct RuleBlock {
    prereqs: Vec<Vec<u8>>,
    recipes: Vec<Vec<u8>>,
    has_recipes: bool,
}

#[derive(Clone, Debug, Default)]
struct TargetRecord {
    single: Option<RuleBlock>,
    double_colon: Vec<RuleBlock>,
}

struct MakeDb {
    targets: BTreeMap<Vec<u8>, TargetRecord>,
    target_order: Vec<Vec<u8>>,
    default_target: Option<Vec<u8>>,
    suffixes: Vec<Vec<u8>>,
    inference_rules: BTreeMap<Vec<u8>, Vec<Vec<u8>>>,
    inference_order: Vec<Vec<u8>>,
    default_recipes: Vec<Vec<u8>>,
    phony_targets: BTreeSet<Vec<u8>>,
    silent_targets: BTreeSet<Vec<u8>>,
    silent_all: bool,
    ignore_targets: BTreeSet<Vec<u8>>,
    ignore_all: bool,
    precious_targets: BTreeSet<Vec<u8>>,
    precious_all: bool,
    not_parallel: bool,
}

impl MakeDb {
    fn new(no_builtin_rules: bool) -> Self {
        let mut db = Self {
            targets: BTreeMap::new(),
            target_order: Vec::new(),
            default_target: None,
            suffixes: Vec::new(),
            inference_rules: BTreeMap::new(),
            inference_order: Vec::new(),
            default_recipes: Vec::new(),
            phony_targets: BTreeSet::new(),
            silent_targets: BTreeSet::new(),
            silent_all: false,
            ignore_targets: BTreeSet::new(),
            ignore_all: false,
            precious_targets: BTreeSet::new(),
            precious_all: false,
            not_parallel: false,
        };
        if !no_builtin_rules {
            for s in DEFAULT_SUFFIXES {
                db.suffixes.push(s.to_vec());
            }
            db.set_inference_rule(b".c.o".to_vec(), vec![b"$(CC) $(CFLAGS) -c $<".to_vec()]);
            db.set_inference_rule(
                b".c".to_vec(),
                vec![b"$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<".to_vec()],
            );
            db.set_inference_rule(b".s.o".to_vec(), vec![b"$(AS) $(ASFLAGS) -o $@ $<".to_vec()]);
            db.set_inference_rule(b".s".to_vec(), vec![b"$(AS) $(ASFLAGS) -o $@ $<".to_vec()]);
            db.set_inference_rule(
                b".sh".to_vec(),
                vec![b"cp $< $@ && chmod a+x $@".to_vec()],
            );
            db.set_inference_rule(
                b".c.a".to_vec(),
                vec![
                    b"$(CC) $(CFLAGS) -c $<".to_vec(),
                    b"$(AR) $(ARFLAGS) $@ $*.o".to_vec(),
                    b"$(RM) $*.o".to_vec(),
                ],
            );
        }
        db
    }

    fn set_inference_rule(&mut self, name: Vec<u8>, recipes: Vec<Vec<u8>>) {
        if !self.inference_rules.contains_key(&name) {
            self.inference_order.push(name.clone());
        }
        self.inference_rules.insert(name, recipes);
    }

    fn ensure_target_entry(&mut self, name: &[u8]) -> &mut TargetRecord {
        if !self.targets.contains_key(name) {
            self.target_order.push(name.to_vec());
        }
        self.targets.entry(name.to_vec()).or_default()
    }

    fn is_inference_rule_name(&self, name: &[u8]) -> bool {
        if !name.starts_with(b".") || name.contains(&b'/') {
            return false;
        }
        if SPECIAL_TARGETS.iter().any(|&s| s == name) {
            return false;
        }
        for s1 in &self.suffixes {
            if name == s1.as_slice() {
                return true;
            }
            for s2 in &self.suffixes {
                if name.len() == s1.len() + s2.len()
                    && name.starts_with(s1)
                    && name.ends_with(s2)
                {
                    return true;
                }
            }
        }
        false
    }
}

#[derive(Clone, Copy, Debug)]
enum ActiveRuleTarget {
    None,
    Single,
    Double,
    Inference,
    DefaultTarget,
}

enum LogicalLine {
    NonRecipe(Vec<u8>),
    Recipe(Vec<u8>),
}

fn ends_with_odd_backslashes(line: &[u8]) -> bool {
    let mut count = 0usize;
    for &b in line.iter().rev() {
        if b == b'\\' {
            count += 1;
        } else {
            break;
        }
    }
    (count % 2) == 1
}

fn split_physical_lines(data: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut start = 0usize;
    for (idx, &b) in data.iter().enumerate() {
        if b == b'\n' {
            let mut end = idx;
            if end > start && data[end - 1] == b'\r' {
                end -= 1;
            }
            lines.push(&data[start..end]);
            start = idx + 1;
        }
    }
    if start < data.len() {
        let mut end = data.len();
        if end > start && data[end - 1] == b'\r' {
            end -= 1;
        }
        lines.push(&data[start..end]);
    }
    lines
}

fn strip_comment_outside_recipe(line: &[u8]) -> (&[u8], bool) {
    for (idx, &b) in line.iter().enumerate() {
        if b == b'#' {
            return (&line[..idx], true);
        }
    }
    (line, false)
}

fn is_include_keyword(line: &[u8]) -> bool {
    let t = trim_leading_blanks(line);
    if let Some(rest) = t.strip_prefix(b"include") {
        return rest.is_empty() || is_ascii_blank(rest[0]);
    }
    if let Some(rest) = t.strip_prefix(b"-include") {
        return rest.is_empty() || is_ascii_blank(rest[0]);
    }
    false
}

fn tokenize_logical_lines(data: &[u8]) -> Vec<LogicalLine> {
    let phys = split_physical_lines(data);
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut in_rule_block = false;

    while i < phys.len() {
        let first = phys[i];
        if first.starts_with(b"\t") && in_rule_block {
            let mut buf = first[1..].to_vec();
            while ends_with_odd_backslashes(&buf) && i + 1 < phys.len() {
                i += 1;
                buf.push(b'\n');
                let next = phys[i];
                if next.starts_with(b"\t") {
                    buf.extend_from_slice(&next[1..]);
                } else {
                    buf.extend_from_slice(next);
                }
            }
            out.push(LogicalLine::Recipe(buf));
            i += 1;
            continue;
        }

        let trimmed_first = trim_blanks(first);
        if trimmed_first.is_empty() {
            i += 1;
            continue;
        }

        let (no_comment, saw_hash) = strip_comment_outside_recipe(first);
        if saw_hash && trim_blanks(no_comment).is_empty() {
            let mut cur = first;
            while ends_with_odd_backslashes(cur) && i + 1 < phys.len() {
                i += 1;
                cur = phys[i];
            }
            i += 1;
            continue;
        }

        if first.starts_with(b"\t") && !in_rule_block {
            let mut buf = first[1..].to_vec();
            while ends_with_odd_backslashes(&buf) && i + 1 < phys.len() {
                i += 1;
                buf.push(b'\n');
                let next = phys[i];
                if next.starts_with(b"\t") {
                    buf.extend_from_slice(&next[1..]);
                } else {
                    buf.extend_from_slice(next);
                }
            }
            out.push(LogicalLine::Recipe(buf));
            i += 1;
            continue;
        }

        let mut buf = Vec::new();
        let mut cur_line = first;
        let is_inc = is_include_keyword(cur_line);
        let mut in_comment = false;
        loop {
            if !in_comment {
                let (part, hash_found) = strip_comment_outside_recipe(cur_line);
                if hash_found {
                    buf.extend_from_slice(part);
                    in_comment = true;
                } else if ends_with_odd_backslashes(part) && i + 1 < phys.len() {
                    buf.extend_from_slice(&part[..part.len() - 1]);
                    buf.push(b' ');
                    i += 1;
                    cur_line = trim_leading_blanks(phys[i]);
                    continue;
                } else {
                    buf.extend_from_slice(part);
                    break;
                }
            }
            if ends_with_odd_backslashes(cur_line) && i + 1 < phys.len() {
                i += 1;
                cur_line = phys[i];
                continue;
            }
            break;
        }
        let _ = is_inc;
        let trimmed = trim_blanks(&buf);
        if !trimmed.is_empty() {
            // Update rule block tracking heuristically for subsequent `\t` lines;
            // non-macro lines that contain a rule colon start a rule block.
            in_rule_block = line_starts_rule_block(trimmed);
            out.push(LogicalLine::NonRecipe(trimmed.to_vec()));
        }
        i += 1;
    }
    out
}

enum LineKind<'a> {
    Assign {
        name: &'a [u8],
        op: AssignOp,
        rhs: &'a [u8],
    },
    Rule {
        targets: &'a [u8],
        double_colon: bool,
        rest: &'a [u8],
    },
}

fn scan_assign_or_rule(line: &[u8]) -> Option<LineKind<'_>> {
    let mut paren_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut i = 0usize;
    while i < line.len() {
        let b = line[i];
        if b == b'$' && i + 1 < line.len() {
            if line[i + 1] == b'(' {
                paren_depth += 1;
                i += 2;
                continue;
            }
            if line[i + 1] == b'{' {
                brace_depth += 1;
                i += 2;
                continue;
            }
            if line[i + 1] == b'$' {
                i += 2;
                continue;
            }
        }
        if paren_depth > 0 && b == b')' {
            paren_depth -= 1;
            i += 1;
            continue;
        }
        if brace_depth > 0 && b == b'}' {
            brace_depth -= 1;
            i += 1;
            continue;
        }
        if paren_depth == 0 && brace_depth == 0 {
            if line[i..].starts_with(b":::=") {
                return Some(LineKind::Assign {
                    name: trim_blanks(&line[..i]),
                    op: AssignOp::ImmediatePreserve,
                    rhs: trim_leading_blanks(&line[i + 4..]),
                });
            }
            if line[i..].starts_with(b"::=") {
                return Some(LineKind::Assign {
                    name: trim_blanks(&line[..i]),
                    op: AssignOp::Immediate,
                    rhs: trim_leading_blanks(&line[i + 3..]),
                });
            }
            if line[i..].starts_with(b":=") {
                return Some(LineKind::Assign {
                    name: trim_blanks(&line[..i]),
                    op: AssignOp::Immediate,
                    rhs: trim_leading_blanks(&line[i + 2..]),
                });
            }
            if line[i..].starts_with(b"?=") {
                return Some(LineKind::Assign {
                    name: trim_blanks(&line[..i]),
                    op: AssignOp::Conditional,
                    rhs: trim_leading_blanks(&line[i + 2..]),
                });
            }
            if line[i..].starts_with(b"+=") {
                return Some(LineKind::Assign {
                    name: trim_blanks(&line[..i]),
                    op: AssignOp::Append,
                    rhs: trim_leading_blanks(&line[i + 2..]),
                });
            }
            if line[i..].starts_with(b"!=") {
                return Some(LineKind::Assign {
                    name: trim_blanks(&line[..i]),
                    op: AssignOp::Shell,
                    rhs: trim_leading_blanks(&line[i + 2..]),
                });
            }
            if b == b'=' {
                return Some(LineKind::Assign {
                    name: trim_blanks(&line[..i]),
                    op: AssignOp::Delayed,
                    rhs: trim_leading_blanks(&line[i + 1..]),
                });
            }
            if line[i..].starts_with(b"::") {
                return Some(LineKind::Rule {
                    targets: trim_blanks(&line[..i]),
                    double_colon: true,
                    rest: &line[i + 2..],
                });
            }
            if b == b':' {
                return Some(LineKind::Rule {
                    targets: trim_blanks(&line[..i]),
                    double_colon: false,
                    rest: &line[i + 1..],
                });
            }
        }
        i += 1;
    }
    None
}

fn line_starts_rule_block(line: &[u8]) -> bool {
    if is_include_keyword(line) {
        return false;
    }
    matches!(scan_assign_or_rule(line), Some(LineKind::Rule { .. }))
}

struct ParserState {
    active_kind: ActiveRuleTarget,
    active_targets: Vec<Vec<u8>>,
    active_inference: Option<Vec<u8>>,
    active_double_indices: Vec<(Vec<u8>, usize)>,
}

impl ParserState {
    fn new() -> Self {
        Self {
            active_kind: ActiveRuleTarget::None,
            active_targets: Vec::new(),
            active_inference: None,
            active_double_indices: Vec::new(),
        }
    }
}

fn parse_makefile_bytes(
    prog: &[u8],
    data: &[u8],
    db: &mut MakeDb,
    macros: &mut MacroTable,
    sys: &mut dyn Sys,
    include_depth: usize,
) -> Result<(), i32> {
    if include_depth > MAX_INCLUDE_DEPTH {
        emit_stderr(
            sys,
            &format_error(prog, None, b"include nesting depth exceeded"),
        );
        return Err(2);
    }

    let logical = tokenize_logical_lines(data);
    let mut state = ParserState::new();

    for item in logical {
        match item {
            LogicalLine::Recipe(cmd) => match state.active_kind {
                ActiveRuleTarget::None => {
                    if !trim_blanks(&cmd).is_empty() {
                        emit_stderr(
                            sys,
                            &format_error(prog, None, b"recipe commences before first target"),
                        );
                        return Err(2);
                    }
                }
                ActiveRuleTarget::Single => {
                    for t in &state.active_targets {
                        if let Some(rec) = db.targets.get_mut(t) {
                            if let Some(single) = rec.single.as_mut() {
                                if !single.has_recipes {
                                    single.recipes.clear();
                                    single.has_recipes = true;
                                }
                                single.recipes.push(cmd.clone());
                            }
                        }
                    }
                }
                ActiveRuleTarget::Double => {
                    for (t, idx) in &state.active_double_indices {
                        if let Some(rec) = db.targets.get_mut(t) {
                            if let Some(block) = rec.double_colon.get_mut(*idx) {
                                block.has_recipes = true;
                                block.recipes.push(cmd.clone());
                            }
                        }
                    }
                }
                ActiveRuleTarget::Inference => {
                    if let Some(inf) = &state.active_inference {
                        let entry = db.inference_rules.entry(inf.clone()).or_default();
                        entry.push(cmd);
                    }
                }
                ActiveRuleTarget::DefaultTarget => {
                    db.default_recipes.push(cmd);
                }
            },
            LogicalLine::NonRecipe(line) => {
                if let Some((optional, rest)) = parse_include_directive(&line) {
                    state.active_kind = ActiveRuleTarget::None;
                    let expanded = macros.expand(rest, &AutoVars::default(), 0, false);
                    for inc_path in split_words(&expanded) {
                        match sys.read_file(inc_path) {
                            Ok(inc_bytes) => {
                                parse_makefile_bytes(
                                    prog,
                                    &inc_bytes,
                                    db,
                                    macros,
                                    sys,
                                    include_depth + 1,
                                )?;
                            }
                            Err(errno) => {
                                if !optional {
                                    let mut msg = Vec::from(&b"cannot open include file '"[..]);
                                    msg.extend_from_slice(inc_path);
                                    msg.push(b'\'');
                                    emit_stderr(sys, &format_error(prog, Some(errno), &msg));
                                    return Err(2);
                                }
                            }
                        }
                    }
                    continue;
                }

                let Some(kind) = scan_assign_or_rule(&line) else {
                    // Expand line in case the whole line came from a macro
                    let expanded = macros.expand(&line, &AutoVars::default(), 0, false);
                    let trimmed = trim_blanks(&expanded);
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Some(exp_kind) = scan_assign_or_rule(trimmed) {
                        handle_parsed_line(prog, exp_kind, db, macros, sys, &mut state)?;
                        continue;
                    }
                    emit_stderr(
                        sys,
                        &format_error(prog, None, b"missing separator in makefile"),
                    );
                    return Err(2);
                };
                handle_parsed_line(prog, kind, db, macros, sys, &mut state)?;
            }
        }
    }

    Ok(())
}

fn parse_include_directive(line: &[u8]) -> Option<(bool, &[u8])> {
    let t = trim_leading_blanks(line);
    if let Some(rest) = t.strip_prefix(b"include") {
        if rest.is_empty() || is_ascii_blank(rest[0]) {
            return Some((false, trim_leading_blanks(rest)));
        }
    }
    if let Some(rest) = t.strip_prefix(b"-include") {
        if rest.is_empty() || is_ascii_blank(rest[0]) {
            return Some((true, trim_leading_blanks(rest)));
        }
    }
    None
}

fn handle_parsed_line(
    prog: &[u8],
    kind: LineKind<'_>,
    db: &mut MakeDb,
    macros: &mut MacroTable,
    sys: &mut dyn Sys,
    state: &mut ParserState,
) -> Result<(), i32> {
    match kind {
        LineKind::Assign { name, op, rhs } => {
            state.active_kind = ActiveRuleTarget::None;
            let expanded_name = macros.expand(name, &AutoVars::default(), 0, false);
            let clean_name = trim_blanks(&expanded_name);
            if clean_name.is_empty() {
                emit_stderr(sys, &format_error(prog, None, b"empty variable name"));
                return Err(2);
            }
            macros.assign(clean_name, op, rhs, MacroOrigin::Makefile, sys);
        }
        LineKind::Rule {
            targets,
            double_colon,
            rest,
        } => {
            let (prereqs_raw, inline_cmd) = match find_top_level_byte(rest, b';') {
                Some(semi) => (&rest[..semi], Some(trim_leading_blanks(&rest[semi + 1..]))),
                None => (rest, None),
            };
            let targets_exp = macros.expand(targets, &AutoVars::default(), 0, false);
            let prereqs_exp = macros.expand(prereqs_raw, &AutoVars::default(), 0, false);
            let target_words: Vec<Vec<u8>> =
                split_words(&targets_exp).into_iter().map(|w| w.to_vec()).collect();
            let prereq_words: Vec<Vec<u8>> =
                split_words(&prereqs_exp).into_iter().map(|w| w.to_vec()).collect();

            if target_words.is_empty() {
                emit_stderr(sys, &format_error(prog, None, b"missing target"));
                return Err(2);
            }

            if target_words.len() == 1 && SPECIAL_TARGETS.iter().any(|&s| s == target_words[0].as_slice()) {
                handle_special_target(&target_words[0], &prereq_words, inline_cmd, db, state);
                return Ok(());
            }

            if target_words.len() == 1 && prereq_words.is_empty() && db.is_inference_rule_name(&target_words[0]) {
                let inf_name = target_words[0].clone();
                let mut recipes = Vec::new();
                if let Some(cmd) = inline_cmd {
                    if !cmd.is_empty() {
                        recipes.push(cmd.to_vec());
                    }
                }
                db.set_inference_rule(inf_name.clone(), recipes);
                state.active_kind = ActiveRuleTarget::Inference;
                state.active_inference = Some(inf_name);
                return Ok(());
            }

            if db.default_target.is_none() {
                db.default_target = Some(target_words[0].clone());
            }

            if double_colon {
                let mut indices = Vec::with_capacity(target_words.len());
                let mut recipes = Vec::new();
                let mut has_recipes = false;
                if let Some(cmd) = inline_cmd {
                    has_recipes = true;
                    if !cmd.is_empty() {
                        recipes.push(cmd.to_vec());
                    }
                }
                for t in &target_words {
                    let rec = db.ensure_target_entry(t);
                    let idx = rec.double_colon.len();
                    rec.double_colon.push(RuleBlock {
                        prereqs: prereq_words.clone(),
                        recipes: recipes.clone(),
                        has_recipes,
                    });
                    indices.push((t.clone(), idx));
                }
                state.active_kind = ActiveRuleTarget::Double;
                state.active_double_indices = indices;
            } else {
                let has_inline = inline_cmd.is_some();
                let inline_vec = inline_cmd.map(|c| c.to_vec());
                for t in &target_words {
                    let rec = db.ensure_target_entry(t);
                    let single = rec.single.get_or_insert_with(RuleBlock::default);
                    single.prereqs.extend(prereq_words.iter().cloned());
                    if has_inline {
                        single.recipes.clear();
                        single.has_recipes = true;
                        if let Some(c) = &inline_vec {
                            if !c.is_empty() {
                                single.recipes.push(c.clone());
                            }
                        }
                    } else {
                        single.has_recipes = false;
                    }
                }
                state.active_kind = ActiveRuleTarget::Single;
                state.active_targets = target_words;
            }
        }
    }
    Ok(())
}

fn handle_special_target(
    name: &[u8],
    prereqs: &[Vec<u8>],
    inline_cmd: Option<&[u8]>,
    db: &mut MakeDb,
    state: &mut ParserState,
) {
    state.active_kind = ActiveRuleTarget::None;
    match name {
        b".PHONY" => {
            for p in prereqs {
                db.phony_targets.insert(p.clone());
            }
        }
        b".SUFFIXES" => {
            if prereqs.is_empty() {
                db.suffixes.clear();
            } else {
                for p in prereqs {
                    db.suffixes.push(p.clone());
                }
            }
        }
        b".DEFAULT" => {
            db.default_recipes.clear();
            if let Some(cmd) = inline_cmd {
                if !cmd.is_empty() {
                    db.default_recipes.push(cmd.to_vec());
                }
            }
            state.active_kind = ActiveRuleTarget::DefaultTarget;
        }
        b".SILENT" => {
            if prereqs.is_empty() {
                db.silent_all = true;
            } else {
                for p in prereqs {
                    db.silent_targets.insert(p.clone());
                }
            }
        }
        b".IGNORE" => {
            if prereqs.is_empty() {
                db.ignore_all = true;
            } else {
                for p in prereqs {
                    db.ignore_targets.insert(p.clone());
                }
            }
        }
        b".PRECIOUS" => {
            if prereqs.is_empty() {
                db.precious_all = true;
            } else {
                for p in prereqs {
                    db.precious_targets.insert(p.clone());
                }
            }
        }
        b".NOTPARALLEL" => {
            db.not_parallel = true;
        }
        _ => {}
    }
}

fn run_shell_capture(macros: &MacroTable, sys: &mut dyn Sys, cmd: &[u8]) -> Vec<u8> {
    let shell = macros.get_expanded(b"SHELL", &AutoVars::default(), 0);
    let shell_bin = if shell.is_empty() {
        b"/bin/sh".as_slice()
    } else {
        shell.as_slice()
    };
    let child_env = macros.build_child_env(sys);
    let env_refs: Vec<(&[u8], &[u8])> = child_env
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_slice()))
        .collect();
    let argv = [shell_bin, b"-c", cmd];
    let Ok((_rc, stdout, _stderr)) =
        sys.fork_exec_stdio(shell_bin, &argv, Some(&env_refs), None, true, false, None)
    else {
        return Vec::new();
    };
    // POSIX EXT#78: remove leading whitespace, single trailing '\n', replace remaining '\n' with ' '.
    let mut start = 0usize;
    while start < stdout.len() && (is_ascii_blank(stdout[start]) || stdout[start] == b'\n') {
        start += 1;
    }
    let mut slice = &stdout[start..];
    if slice.ends_with(b"\n") {
        slice = &slice[..slice.len() - 1];
    }
    let mut out = Vec::with_capacity(slice.len());
    for &b in slice {
        if b == b'\n' {
            out.push(b' ');
        } else {
            out.push(b);
        }
    }
    out
}

#[derive(Clone, Copy, Debug)]
struct BuildOutcome {
    mtime: Option<(i64, i64)>,
    rebuilt: bool,
    virtual_newer: bool,
    failed: bool,
}

struct BuildEngine<'a> {
    prog: &'a [u8],
    opts: &'a MakeOptions,
    db: &'a MakeDb,
    macros: &'a MacroTable,
    sys: &'a mut dyn Sys,
    vpath: Vec<Vec<u8>>,
    visiting: Vec<Vec<u8>>,
    built: BTreeMap<Vec<u8>, BuildOutcome>,
    any_error: bool,
    question_needs_rebuild: bool,
}

impl<'a> BuildEngine<'a> {
    fn new(
        prog: &'a [u8],
        opts: &'a MakeOptions,
        db: &'a MakeDb,
        macros: &'a MacroTable,
        sys: &'a mut dyn Sys,
    ) -> Self {
        let vpath_val = macros.get_expanded(b"VPATH", &AutoVars::default(), 0);
        let mut vpath = Vec::new();
        for seg in vpath_val.split(|&b| b == b':' || is_ascii_blank(b)) {
            if !seg.is_empty() {
                vpath.push(seg.to_vec());
            }
        }
        Self {
            prog,
            opts,
            db,
            macros,
            sys,
            vpath,
            visiting: Vec::new(),
            built: BTreeMap::new(),
            any_error: false,
            question_needs_rebuild: false,
        }
    }

    fn stat_path(&self, path: &[u8]) -> Option<(Vec<u8>, (i64, i64))> {
        if let Ok(st) = self.sys.stat(path, true) {
            return Some((path.to_vec(), (st.mtime_sec, st.mtime_nsec)));
        }
        if !path.starts_with(b"/") {
            for dir in &self.vpath {
                let mut cand = dir.clone();
                if !cand.ends_with(b"/") {
                    cand.push(b'/');
                }
                cand.extend_from_slice(path);
                if let Ok(st) = self.sys.stat(&cand, true) {
                    return Some((cand, (st.mtime_sec, st.mtime_nsec)));
                }
            }
        }
        None
    }

    fn find_inference_match(
        &self,
        target: &[u8],
    ) -> Option<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<Vec<u8>>)> {
        // Double-suffix inference rule: target ends with s1 in .SUFFIXES
        for s1 in &self.db.suffixes {
            if target.len() > s1.len() && target.ends_with(s1) {
                let stem = &target[..target.len() - s1.len()];
                for s2 in &self.db.suffixes {
                    let mut rule_name = Vec::with_capacity(s2.len() + s1.len());
                    rule_name.extend_from_slice(s2);
                    rule_name.extend_from_slice(s1);
                    if let Some(recipes) = self.db.inference_rules.get(&rule_name) {
                        if recipes.is_empty() {
                            continue;
                        }
                        let mut src = Vec::with_capacity(stem.len() + s2.len());
                        src.extend_from_slice(stem);
                        src.extend_from_slice(s2);
                        if let Some((resolved, _)) = self.stat_path(&src) {
                            return Some((src, resolved, stem.to_vec(), recipes.clone()));
                        }
                        if self.db.targets.contains_key(&src) {
                            return Some((src.clone(), src, stem.to_vec(), recipes.clone()));
                        }
                    }
                }
            }
        }
        // Single-suffix inference rule
        for s2 in &self.db.suffixes {
            if let Some(recipes) = self.db.inference_rules.get(s2) {
                if recipes.is_empty() {
                    continue;
                }
                let mut src = Vec::with_capacity(target.len() + s2.len());
                src.extend_from_slice(target);
                src.extend_from_slice(s2);
                if let Some((resolved, _)) = self.stat_path(&src) {
                    return Some((src, resolved, target.to_vec(), recipes.clone()));
                }
                if self.db.targets.contains_key(&src) {
                    return Some((src.clone(), src, target.to_vec(), recipes.clone()));
                }
            }
        }
        None
    }

    fn infer_stem(&self, target: &[u8]) -> Vec<u8> {
        for s in &self.db.suffixes {
            if target.len() > s.len() && target.ends_with(s) {
                return target[..target.len() - s.len()].to_vec();
            }
        }
        target.to_vec()
    }

    fn ensure_target(&mut self, target: &[u8], allow_inference: bool) -> Result<BuildOutcome, i32> {
        if let Some(&outcome) = self.built.get(target) {
            return if outcome.failed { Err(2) } else { Ok(outcome) };
        }
        if self.visiting.iter().any(|v| v.as_slice() == target) {
            let mut msg = Vec::from(&b"circular dependency detected for '"[..]);
            msg.extend_from_slice(target);
            msg.push(b'\'');
            emit_stderr(self.sys, &format_error(self.prog, None, &msg));
            self.any_error = true;
            return Err(2);
        }

        self.visiting.push(target.to_vec());
        let res = self.build_target_inner(target, allow_inference);
        self.visiting.pop();

        match res {
            Ok(outcome) => {
                self.built.insert(target.to_vec(), outcome);
                Ok(outcome)
            }
            Err(code) => {
                self.built.insert(
                    target.to_vec(),
                    BuildOutcome {
                        mtime: None,
                        rebuilt: false,
                        virtual_newer: false,
                        failed: true,
                    },
                );
                Err(code)
            }
        }
    }

    fn build_target_inner(
        &mut self,
        target: &[u8],
        allow_inference: bool,
    ) -> Result<BuildOutcome, i32> {
        let record = self.db.targets.get(target).cloned();
        if let Some(rec) = &record {
            if !rec.double_colon.is_empty() && rec.single.is_none() {
                return self.build_double_colon(target, &rec.double_colon);
            }
        }

        let explicit_single = record.and_then(|r| r.single);
        let mut prereqs: Vec<Vec<u8>> = explicit_single
            .as_ref()
            .map(|r| r.prereqs.clone())
            .unwrap_or_default();
        let mut recipes: Vec<Vec<u8>> = explicit_single
            .as_ref()
            .map(|r| r.recipes.clone())
            .unwrap_or_default();
        let has_explicit_rule = explicit_single.is_some();
        let has_explicit_recipes = explicit_single
            .as_ref()
            .map(|r| !r.recipes.is_empty() || r.has_recipes)
            .unwrap_or(false);

        let mut inferred_src: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = None;
        let mut used_default = false;

        if !has_explicit_recipes && allow_inference {
            if let Some((src_name, resolved, stem, inf_recipes)) = self.find_inference_match(target)
            {
                recipes = inf_recipes;
                inferred_src = Some((src_name, resolved, stem));
            }
        }

        let target_stat_initial = self.stat_path(target);
        let is_phony = self.db.phony_targets.contains(target);

        if !has_explicit_recipes
            && inferred_src.is_none()
            && !self.db.default_recipes.is_empty()
            && target_stat_initial.is_none()
        {
            recipes = self.db.default_recipes.clone();
            used_default = true;
        }

        // If target does not exist and has no rule/inference/.DEFAULT/prereqs -> error.
        if !is_phony
            && target_stat_initial.is_none()
            && !has_explicit_rule
            && inferred_src.is_none()
            && !used_default
        {
            let mut msg = Vec::from(&b"*** No rule to make target '"[..]);
            msg.extend_from_slice(target);
            msg.push(b'\'');
            emit_stderr(self.sys, &format_error(self.prog, None, &msg));
            self.any_error = true;
            return Err(2);
        }

        // Put inferred prerequisite first for dependency processing.
        let mut all_deps = Vec::new();
        if let Some((ref src_name, _, _)) = inferred_src {
            all_deps.push((src_name.clone(), false));
        }
        for p in &prereqs {
            if p != b".WAIT" {
                all_deps.push((p.clone(), true));
            }
        }
        // Keep `prereqs` only for explicit vs inferred ordering in $^/$+
        let _ = &mut prereqs;

        let mut dep_failed = false;
        let mut dep_outcomes: Vec<(Vec<u8>, Vec<u8>, BuildOutcome)> = Vec::new();
        for (dep, dep_allow_inf) in &all_deps {
            match self.ensure_target(dep, *dep_allow_inf) {
                Ok(out) => {
                    let resolved = self
                        .stat_path(dep)
                        .map(|(r, _)| r)
                        .unwrap_or_else(|| dep.clone());
                    dep_outcomes.push((dep.clone(), resolved, out));
                }
                Err(code) => {
                    dep_failed = true;
                    if !self.opts.keep_going {
                        return Err(code);
                    }
                }
            }
        }
        if dep_failed {
            return Err(2);
        }

        let target_stat = self.stat_path(target);
        let target_mtime = target_stat.as_ref().map(|(_, m)| *m);

        let mut newer_list: Vec<Vec<u8>> = Vec::new();
        let mut newer_seen = BTreeSet::new();
        let mut any_prereq_newer = false;
        let mut any_prereq_rebuilt = false;
        for (dep_name, resolved, out) in &dep_outcomes {
            if out.rebuilt {
                any_prereq_rebuilt = true;
            }
            let dep_is_phony = self.db.phony_targets.contains(dep_name);
            let is_newer = if is_phony || dep_is_phony || out.rebuilt || out.virtual_newer {
                true
            } else {
                match (target_mtime, out.mtime) {
                    (None, _) => true,
                    (Some(tm), Some(pm)) => pm > tm,
                    (Some(_), None) => true,
                }
            };
            if is_newer {
                any_prereq_newer = true;
                if newer_seen.insert(resolved.clone()) {
                    newer_list.push(resolved.clone());
                }
            }
        }

        let out_of_date = is_phony || target_mtime.is_none() || any_prereq_newer;
        if !out_of_date {
            return Ok(BuildOutcome {
                mtime: target_mtime,
                rebuilt: false,
                virtual_newer: false,
                failed: false,
            });
        }

        // Build automatic variable lists.
        let mut all_unique = Vec::new();
        let mut seen = BTreeSet::new();
        let mut all_dup = Vec::new();
        for (_, resolved, _) in &dep_outcomes {
            all_dup.push(resolved.clone());
            if seen.insert(resolved.clone()) {
                all_unique.push(resolved.clone());
            }
        }

        let (at_val, pct_val) = match parse_archive_member(target) {
            Some((lib, mem)) => (lib, mem),
            None => (target, b"".as_slice()),
        };
        let first_prereq = if let Some((_, ref resolved, _)) = inferred_src {
            resolved.clone()
        } else if used_default {
            target.to_vec()
        } else {
            dep_outcomes
                .first()
                .map(|(_, r, _)| r.clone())
                .unwrap_or_default()
        };
        let stem = if let Some((_, _, ref s)) = inferred_src {
            s.clone()
        } else {
            self.infer_stem(target)
        };
        let newer_joined = join_words(&newer_list);
        let unique_joined = join_words(&all_unique);
        let dup_joined = join_words(&all_dup);
        let auto = AutoVars {
            target: at_val,
            member: pct_val,
            first_prereq: &first_prereq,
            newer_prereqs: &newer_joined,
            all_prereqs: &unique_joined,
            all_prereqs_dup: &dup_joined,
            stem: &stem,
        };

        if self.opts.question {
            self.question_needs_rebuild = true;
            for line in &recipes {
                if recipe_has_plus(line) {
                    self.run_recipe_line(target, line, &auto)?;
                }
            }
            return Ok(BuildOutcome {
                mtime: target_mtime,
                rebuilt: false,
                virtual_newer: true,
                failed: false,
            });
        }

        if self.opts.touch {
            for line in &recipes {
                if recipe_has_plus(line) {
                    self.run_recipe_line(target, line, &auto)?;
                }
            }
            if !is_phony && (!recipes.is_empty() || all_deps.is_empty()) {
                self.touch_target(target)?;
            }
            let updated_mtime = self.stat_path(target).map(|(_, m)| m);
            return Ok(BuildOutcome {
                mtime: updated_mtime,
                rebuilt: true,
                virtual_newer: updated_mtime.is_none(),
                failed: false,
            });
        }

        if recipes.is_empty() {
            // Target rule with no commands: e.g. `all: foo bar`
            let updated_mtime = self.stat_path(target).map(|(_, m)| m);
            return Ok(BuildOutcome {
                mtime: updated_mtime,
                rebuilt: any_prereq_rebuilt,
                virtual_newer: updated_mtime.is_none() || any_prereq_rebuilt,
                failed: false,
            });
        }

        for line in &recipes {
            self.run_recipe_line(target, line, &auto)?;
        }

        let updated_mtime = self.stat_path(target).map(|(_, m)| m);
        Ok(BuildOutcome {
            mtime: updated_mtime,
            rebuilt: true,
            virtual_newer: updated_mtime.is_none(),
            failed: false,
        })
    }

    fn build_double_colon(
        &mut self,
        target: &[u8],
        blocks: &[RuleBlock],
    ) -> Result<BuildOutcome, i32> {
        let is_phony = self.db.phony_targets.contains(target);
        let mut any_ran = false;
        let mut dep_failed = false;

        for block in blocks {
            let mut dep_outcomes = Vec::new();
            for p in &block.prereqs {
                if p == b".WAIT" {
                    continue;
                }
                match self.ensure_target(p, true) {
                    Ok(out) => {
                        let resolved = self
                            .stat_path(p)
                            .map(|(r, _)| r)
                            .unwrap_or_else(|| p.clone());
                        dep_outcomes.push((p.clone(), resolved, out));
                    }
                    Err(code) => {
                        dep_failed = true;
                        if !self.opts.keep_going {
                            return Err(code);
                        }
                    }
                }
            }
            if dep_failed {
                continue;
            }

            let target_mtime = self.stat_path(target).map(|(_, m)| m);
            let mut newer_list = Vec::new();
            let mut newer_seen = BTreeSet::new();
            let mut any_newer = false;
            for (dep_name, resolved, out) in &dep_outcomes {
                let dep_is_phony = self.db.phony_targets.contains(dep_name);
                let is_newer = if is_phony || dep_is_phony || out.rebuilt || out.virtual_newer {
                    true
                } else {
                    match (target_mtime, out.mtime) {
                        (None, _) => true,
                        (Some(tm), Some(pm)) => pm > tm,
                        (Some(_), None) => true,
                    }
                };
                if is_newer {
                    any_newer = true;
                    if newer_seen.insert(resolved.clone()) {
                        newer_list.push(resolved.clone());
                    }
                }
            }

            let should_run =
                is_phony || target_mtime.is_none() || any_newer || block.prereqs.is_empty();
            if !should_run {
                continue;
            }

            let mut all_unique = Vec::new();
            let mut seen = BTreeSet::new();
            let mut all_dup = Vec::new();
            for (_, resolved, _) in &dep_outcomes {
                all_dup.push(resolved.clone());
                if seen.insert(resolved.clone()) {
                    all_unique.push(resolved.clone());
                }
            }
            let (at_val, pct_val) = match parse_archive_member(target) {
                Some((lib, mem)) => (lib, mem),
                None => (target, b"".as_slice()),
            };
            let first_prereq = dep_outcomes
                .first()
                .map(|(_, r, _)| r.clone())
                .unwrap_or_default();
            let stem = self.infer_stem(target);
            let newer_joined = join_words(&newer_list);
            let unique_joined = join_words(&all_unique);
            let dup_joined = join_words(&all_dup);
            let auto = AutoVars {
                target: at_val,
                member: pct_val,
                first_prereq: &first_prereq,
                newer_prereqs: &newer_joined,
                all_prereqs: &unique_joined,
                all_prereqs_dup: &dup_joined,
                stem: &stem,
            };

            if self.opts.question {
                self.question_needs_rebuild = true;
                for line in &block.recipes {
                    if recipe_has_plus(line) {
                        self.run_recipe_line(target, line, &auto)?;
                    }
                }
                continue;
            }
            if self.opts.touch {
                for line in &block.recipes {
                    if recipe_has_plus(line) {
                        self.run_recipe_line(target, line, &auto)?;
                    }
                }
                if !is_phony && (!block.recipes.is_empty() || block.prereqs.is_empty()) {
                    self.touch_target(target)?;
                    any_ran = true;
                }
                continue;
            }
            for line in &block.recipes {
                self.run_recipe_line(target, line, &auto)?;
                any_ran = true;
            }
        }

        if dep_failed {
            return Err(2);
        }
        let updated_mtime = self.stat_path(target).map(|(_, m)| m);
        Ok(BuildOutcome {
            mtime: updated_mtime,
            rebuilt: any_ran,
            virtual_newer: any_ran && updated_mtime.is_none(),
            failed: false,
        })
    }

    fn touch_target(&mut self, target: &[u8]) -> Result<(), i32> {
        let silent =
            self.opts.silent || self.db.silent_all || self.db.silent_targets.contains(target);
        if !silent {
            let mut line = Vec::from(&b"touch "[..]);
            line.extend_from_slice(target);
            line.push(b'\n');
            write_stdout_checked(self.sys, self.prog, &line, 2)?;
        }
        match self.sys.utimensat_path(None, Some(target), None, false) {
            Ok(()) => Ok(()),
            Err(2) => {
                let fd = self
                    .sys
                    .open_create_mode(target, 0o666, false, false)
                    .map_err(|e| {
                        emit_stderr(self.sys, &format_error(self.prog, Some(e), target));
                        self.any_error = true;
                        2
                    })?;
                let _ = self.sys.close_fd(fd);
                let _ = self.sys.utimensat_path(None, Some(target), None, false);
                Ok(())
            }
            Err(95) => Ok(()),
            Err(e) => {
                emit_stderr(self.sys, &format_error(self.prog, Some(e), target));
                self.any_error = true;
                Err(2)
            }
        }
    }

    fn run_recipe_line(
        &mut self,
        target: &[u8],
        raw_line: &[u8],
        auto: &AutoVars<'_>,
    ) -> Result<(), i32> {
        let uses_make_macro = line_expands_make(raw_line);
        let expanded = self.macros.expand(raw_line, auto, 0, false);

        let mut has_at = false;
        let mut has_dash = false;
        let mut has_plus = false;
        let mut idx = 0usize;
        while idx < expanded.len() {
            match expanded[idx] {
                b'@' => has_at = true,
                b'-' => has_dash = true,
                b'+' => has_plus = true,
                b' ' | b'\t' => {}
                _ => break,
            }
            idx += 1;
        }
        let cmd = &expanded[idx..];
        if trim_blanks(cmd).is_empty() {
            return Ok(());
        }

        let silent = (has_at && !self.opts.dry_run)
            || self.opts.silent
            || self.db.silent_all
            || self.db.silent_targets.contains(target);
        let ignore = has_dash
            || self.opts.ignore_errors
            || self.db.ignore_all
            || self.db.ignore_targets.contains(target);
        let force_exec = has_plus || uses_make_macro;

        if !silent {
            let mut out = cmd.to_vec();
            out.push(b'\n');
            write_stdout_checked(self.sys, self.prog, &out, 2)?;
        }

        if self.opts.dry_run && !force_exec {
            return Ok(());
        }

        let shell = self.macros.get_expanded(b"SHELL", &AutoVars::default(), 0);
        let shell_bin = if shell.is_empty() {
            b"/bin/sh".as_slice()
        } else {
            shell.as_slice()
        };
        let sh_flag = if ignore {
            b"-c".as_slice()
        } else {
            b"-ec".as_slice()
        };
        let child_env = self.macros.build_child_env(self.sys);
        let env_refs: Vec<(&[u8], &[u8])> = child_env
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_slice()))
            .collect();
        let argv = [shell_bin, sh_flag, cmd];

        match self
            .sys
            .fork_exec_stdio(shell_bin, &argv, Some(&env_refs), None, false, false, None)
        {
            Ok((0, _, _)) => Ok(()),
            Ok((rc, _, _)) => {
                if ignore {
                    let msg = format!(
                        "{}: [{}] Error {} (ignored)\n",
                        StringLossy(short_program_name(self.prog)),
                        StringLossy(target),
                        rc
                    );
                    emit_stderr(self.sys, msg.as_bytes());
                    Ok(())
                } else {
                    let msg = format!(
                        "{}: *** [{}] Error {}\n",
                        StringLossy(short_program_name(self.prog)),
                        StringLossy(target),
                        rc
                    );
                    emit_stderr(self.sys, msg.as_bytes());
                    self.any_error = true;
                    Err(2)
                }
            }
            Err(errno) => {
                if ignore {
                    Ok(())
                } else {
                    emit_stderr(self.sys, &format_error(self.prog, Some(errno), shell_bin));
                    self.any_error = true;
                    Err(2)
                }
            }
        }
    }
}

struct StringLossy<'a>(&'a [u8]);

impl core::fmt::Display for StringLossy<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for &b in self.0 {
            if b.is_ascii() && !b.is_ascii_control() {
                f.write_str(core::str::from_utf8(&[b]).unwrap_or("?"))?;
            } else {
                write!(f, "\\x{:02x}", b)?;
            }
        }
        Ok(())
    }
}

fn recipe_has_plus(raw_line: &[u8]) -> bool {
    for &b in raw_line {
        match b {
            b'+' => return true,
            b'@' | b'-' | b' ' | b'\t' => continue,
            _ => return false,
        }
    }
    false
}

fn line_expands_make(raw_line: &[u8]) -> bool {
    raw_line.windows(7).any(|w| w == b"$(MAKE)" || w == b"${MAKE}")
}

fn parse_positive_usize(s: &[u8]) -> Option<usize> {
    if s.is_empty() {
        return None;
    }
    let mut val = 0usize;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as usize)?;
    }
    if val == 0 {
        None
    } else {
        Some(val)
    }
}

fn split_macro_assign_arg(arg: &[u8]) -> Option<(&[u8], AssignOp, &[u8])> {
    let eq_pos = arg.iter().position(|&b| b == b'=')?;
    if eq_pos == 0 {
        return None;
    }
    let rhs = &arg[eq_pos + 1..];
    if eq_pos >= 3 && &arg[eq_pos - 3..eq_pos] == b":::" {
        let name = trim_blanks(&arg[..eq_pos - 3]);
        return (!name.is_empty()).then_some((name, AssignOp::ImmediatePreserve, rhs));
    }
    if eq_pos >= 2 && &arg[eq_pos - 2..eq_pos] == b"::" {
        let name = trim_blanks(&arg[..eq_pos - 2]);
        return (!name.is_empty()).then_some((name, AssignOp::Immediate, rhs));
    }
    if eq_pos >= 1 {
        let op_char = arg[eq_pos - 1];
        let op = match op_char {
            b':' => Some(AssignOp::Immediate),
            b'?' => Some(AssignOp::Conditional),
            b'+' => Some(AssignOp::Append),
            b'!' => Some(AssignOp::Shell),
            _ => None,
        };
        if let Some(op) = op {
            let name = trim_blanks(&arg[..eq_pos - 1]);
            return (!name.is_empty()).then_some((name, op, rhs));
        }
    }
    let name = trim_blanks(&arg[..eq_pos]);
    (!name.is_empty()).then_some((name, AssignOp::Delayed, rhs))
}

fn apply_short_flag(
    prog: &[u8],
    ch: u8,
    rest_inline: &[u8],
    next_arg: Option<&[u8]>,
    opts: &mut MakeOptions,
    sys: &mut dyn Sys,
) -> Result<(bool, bool), i32> {
    // Returns (consumed_rest_inline, consumed_next_arg)
    match ch {
        b'C' => {
            if !rest_inline.is_empty() {
                opts.chdir_dirs.push(rest_inline.to_vec());
                Ok((true, false))
            } else if let Some(dir) = next_arg {
                opts.chdir_dirs.push(dir.to_vec());
                Ok((false, true))
            } else {
                emit_stderr(
                    sys,
                    &format_error(prog, None, b"option requires an argument -- 'C'"),
                );
                Err(2)
            }
        }
        b'f' => {
            if !rest_inline.is_empty() {
                opts.makefiles.push(rest_inline.to_vec());
                Ok((true, false))
            } else if let Some(file) = next_arg {
                opts.makefiles.push(file.to_vec());
                Ok((false, true))
            } else {
                emit_stderr(
                    sys,
                    &format_error(prog, None, b"option requires an argument -- 'f'"),
                );
                Err(2)
            }
        }
        b'j' => {
            let val_bytes = if !rest_inline.is_empty() {
                rest_inline
            } else if let Some(arg) = next_arg {
                arg
            } else {
                emit_stderr(
                    sys,
                    &format_error(prog, None, b"option requires an argument -- 'j'"),
                );
                return Err(2);
            };
            let Some(n) = parse_positive_usize(val_bytes) else {
                emit_stderr(
                    sys,
                    &format_error(prog, None, b"the '-j' option requires a positive integer argument"),
                );
                return Err(2);
            };
            opts.jobs = n;
            opts.jobs_set = true;
            Ok((!rest_inline.is_empty(), rest_inline.is_empty()))
        }
        b'e' => {
            opts.env_overrides = true;
            Ok((false, false))
        }
        b'i' => {
            opts.ignore_errors = true;
            Ok((false, false))
        }
        b'k' => {
            opts.keep_going = true;
            Ok((false, false))
        }
        b'n' => {
            opts.dry_run = true;
            Ok((false, false))
        }
        b'p' => {
            opts.print_db = true;
            Ok((false, false))
        }
        b'q' => {
            opts.question = true;
            Ok((false, false))
        }
        b'r' => {
            opts.no_builtin_rules = true;
            Ok((false, false))
        }
        b's' => {
            opts.silent = true;
            Ok((false, false))
        }
        b'S' => {
            opts.keep_going = false;
            Ok((false, false))
        }
        b't' => {
            opts.touch = true;
            Ok((false, false))
        }
        _ => {
            let msg = format!("invalid option -- '{}'", ch as char);
            emit_stderr(sys, &format_error(prog, None, msg.as_bytes()));
            Err(2)
        }
    }
}

fn parse_makeflags_str(
    prog: &[u8],
    raw: &[u8],
    opts: &mut MakeOptions,
    cli_assigns: &mut Vec<(Vec<u8>, AssignOp, Vec<u8>)>,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    let tokens = split_words(raw);
    if tokens.is_empty() {
        return Ok(());
    }
    let mut idx = 0usize;
    let mut end_opts = false;
    // POSIX format 1: leading bare option letters without '-' (not containing '=')
    if !tokens[0].starts_with(b"-") && !tokens[0].contains(&b'=') {
        let cluster = tokens[0];
        let mut cidx = 0usize;
        while cidx < cluster.len() {
            let ch = cluster[cidx];
            let rest = &cluster[cidx + 1..];
            let next = tokens.get(idx + 1).copied();
            let (used_rest, used_next) = apply_short_flag(prog, ch, rest, next, opts, sys)?;
            if used_next {
                idx += 1;
            }
            if used_rest {
                break;
            }
            cidx += 1;
        }
        idx += 1;
    }

    while idx < tokens.len() {
        let tok = tokens[idx];
        if !end_opts && tok == b"--" {
            end_opts = true;
            idx += 1;
            continue;
        }
        if !end_opts && tok.len() > 1 && tok[0] == b'-' && tok[1] != b'-' {
            let cluster = &tok[1..];
            let mut cidx = 0usize;
            while cidx < cluster.len() {
                let ch = cluster[cidx];
                let rest = &cluster[cidx + 1..];
                let next = tokens.get(idx + 1).copied();
                let (used_rest, used_next) = apply_short_flag(prog, ch, rest, next, opts, sys)?;
                if used_next {
                    idx += 1;
                }
                if used_rest {
                    break;
                }
                cidx += 1;
            }
            idx += 1;
            continue;
        }
        if let Some((name, op, rhs)) = split_macro_assign_arg(tok) {
            cli_assigns.push((name.to_vec(), op, rhs.to_vec()));
        }
        idx += 1;
    }
    Ok(())
}

fn build_makeflags_value(opts: &MakeOptions, cli_assigns: &[(Vec<u8>, AssignOp, Vec<u8>)]) -> Vec<u8> {
    let mut flags = Vec::new();
    if opts.env_overrides {
        flags.push(b'e');
    }
    if opts.ignore_errors {
        flags.push(b'i');
    }
    if opts.keep_going {
        flags.push(b'k');
    }
    if opts.dry_run {
        flags.push(b'n');
    }
    if opts.question {
        flags.push(b'q');
    }
    if opts.no_builtin_rules {
        flags.push(b'r');
    }
    if opts.silent {
        flags.push(b's');
    }
    if opts.touch {
        flags.push(b't');
    }

    let mut out = Vec::new();
    if !flags.is_empty() {
        out.extend_from_slice(&flags);
    }
    if opts.jobs_set && opts.jobs > 1 {
        if !out.is_empty() {
            out.push(b' ');
        }
        out.extend_from_slice(format!("-j{}", opts.jobs).as_bytes());
    }
    let has_assigns = cli_assigns
        .iter()
        .any(|(n, _, _)| n.as_slice() != b"MAKEFLAGS");
    if has_assigns {
        if !out.is_empty() {
            out.push(b' ');
        }
        out.extend_from_slice(b"--");
        for (name, op, rhs) in cli_assigns {
            if name == b"MAKEFLAGS" {
                continue;
            }
            out.push(b' ');
            out.extend_from_slice(name);
            let op_bytes: &[u8] = match op {
                AssignOp::Delayed => b"=",
                AssignOp::Immediate => b":=",
                AssignOp::ImmediatePreserve => b":::=",
                AssignOp::Conditional => b"?=",
                AssignOp::Append => b"+=",
                AssignOp::Shell => b"!=",
            };
            out.extend_from_slice(op_bytes);
            out.extend_from_slice(rhs);
        }
    }
    out
}

fn resolve_make_program(program_name: &[u8], sys: &dyn Sys) -> Vec<u8> {
    if program_name.contains(&b'/') && !program_name.starts_with(b"/") {
        if let Ok(cwd) = sys.getcwd() {
            if !cwd.is_empty() {
                let mut full = cwd;
                if !full.ends_with(b"/") {
                    full.push(b'/');
                }
                full.extend_from_slice(program_name);
                return full;
            }
        }
    }
    if program_name.is_empty() {
        b"make".to_vec()
    } else {
        program_name.to_vec()
    }
}

fn print_database(
    prog: &[u8],
    db: &MakeDb,
    macros: &MacroTable,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    let mut out = Vec::new();
    out.extend_from_slice(b"# Macros\n");
    for (name, entry) in &macros.entries {
        out.extend_from_slice(name);
        out.extend_from_slice(if entry.immediate { b" := " } else { b" = " });
        out.extend_from_slice(&entry.value);
        out.push(b'\n');
    }

    out.extend_from_slice(b"\n# Suffixes\n.SUFFIXES:");
    for s in &db.suffixes {
        out.push(b' ');
        out.extend_from_slice(s);
    }
    out.push(b'\n');

    out.extend_from_slice(b"\n# Inference rules\n");
    for inf_name in &db.inference_order {
        if let Some(recipes) = db.inference_rules.get(inf_name) {
            if recipes.is_empty() {
                continue;
            }
            out.extend_from_slice(inf_name);
            out.extend_from_slice(b":\n");
            for r in recipes {
                out.push(b'\t');
                out.extend_from_slice(r);
                out.push(b'\n');
            }
        }
    }

    out.extend_from_slice(b"\n# Targets\n");
    if !db.phony_targets.is_empty() {
        out.extend_from_slice(b".PHONY:");
        for p in &db.phony_targets {
            out.push(b' ');
            out.extend_from_slice(p);
        }
        out.push(b'\n');
    }
    for name in &db.target_order {
        if let Some(rec) = db.targets.get(name) {
            if let Some(single) = &rec.single {
                out.extend_from_slice(name);
                out.push(b':');
                for p in &single.prereqs {
                    out.push(b' ');
                    out.extend_from_slice(p);
                }
                out.push(b'\n');
                for r in &single.recipes {
                    out.push(b'\t');
                    out.extend_from_slice(r);
                    out.push(b'\n');
                }
            }
            for block in &rec.double_colon {
                out.extend_from_slice(name);
                out.extend_from_slice(b"::");
                for p in &block.prereqs {
                    out.push(b' ');
                    out.extend_from_slice(p);
                }
                out.push(b'\n');
                for r in &block.recipes {
                    out.push(b'\t');
                    out.extend_from_slice(r);
                    out.push(b'\n');
                }
            }
        }
    }
    write_stdout_checked(sys, prog, &out, 2)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut opts = MakeOptions::default();
    let mut cli_assigns: Vec<(Vec<u8>, AssignOp, Vec<u8>)> = Vec::new();
    let mut targets: Vec<Vec<u8>> = Vec::new();

    if let Some(mf_env) = sys.env_var(b"MAKEFLAGS") {
        if !mf_env.is_empty() {
            if let Err(code) = parse_makeflags_str(
                program_name,
                &mf_env,
                &mut opts,
                &mut cli_assigns,
                sys,
            ) {
                return code;
            }
        }
    }

    let mut idx = 0usize;
    let mut end_opts = false;
    while idx < args.len() {
        let arg = args[idx];
        if !end_opts && arg == b"--" {
            end_opts = true;
            idx += 1;
            continue;
        }
        if !end_opts && arg == b"--help" {
            if write_stdout_checked(sys, program_name, MAKE_HELP, 2).is_err() {
                return 2;
            }
            return finish_stdout(sys, program_name, 0, 2);
        }
        if !end_opts && arg == b"--version" {
            if write_stdout_checked(sys, program_name, MAKE_VERSION, 2).is_err() {
                return 2;
            }
            return finish_stdout(sys, program_name, 0, 2);
        }
        if !end_opts && arg.starts_with(b"--") {
            let mut msg = Vec::from(&b"unrecognized option '"[..]);
            msg.extend_from_slice(arg);
            msg.push(b'\'');
            emit_stderr(sys, &format_error(program_name, None, &msg));
            return 2;
        }
        if !end_opts && arg.len() > 1 && arg[0] == b'-' {
            let cluster = &arg[1..];
            let mut cidx = 0usize;
            while cidx < cluster.len() {
                let ch = cluster[cidx];
                let rest = &cluster[cidx + 1..];
                let next = args.get(idx + 1).copied();
                match apply_short_flag(program_name, ch, rest, next, &mut opts, sys) {
                    Ok((used_rest, used_next)) => {
                        if used_next {
                            idx += 1;
                        }
                        if used_rest {
                            break;
                        }
                    }
                    Err(code) => return code,
                }
                cidx += 1;
            }
            idx += 1;
            continue;
        }
        if let Some((name, op, rhs)) = split_macro_assign_arg(arg) {
            cli_assigns.push((name.to_vec(), op, rhs.to_vec()));
        } else {
            targets.push(arg.to_vec());
        }
        idx += 1;
    }

    for dir in &opts.chdir_dirs {
        if let Err(errno) = sys.chdir(dir) {
            emit_stderr(sys, &format_error(program_name, Some(errno), dir));
            return 2;
        }
    }

    let mut macros = MacroTable::new(opts.env_overrides);

    // Built-in default macros.
    let make_prog = resolve_make_program(program_name, sys);
    macros.set_raw(b"MAKE".to_vec(), make_prog, true, MacroOrigin::Default);
    macros.set_raw(b"SHELL".to_vec(), b"/bin/sh".to_vec(), true, MacroOrigin::Default);
    let curdir = sys.getcwd().unwrap_or_else(|_| b".".to_vec());
    macros.set_raw(b"CURDIR".to_vec(), curdir, true, MacroOrigin::Default);
    macros.set_raw(b"CC".to_vec(), b"cc".to_vec(), false, MacroOrigin::Default);
    macros.set_raw(b"CFLAGS".to_vec(), b"-O".to_vec(), false, MacroOrigin::Default);
    macros.set_raw(b"LDFLAGS".to_vec(), Vec::new(), false, MacroOrigin::Default);
    macros.set_raw(b"AS".to_vec(), b"as".to_vec(), false, MacroOrigin::Default);
    macros.set_raw(b"ASFLAGS".to_vec(), Vec::new(), false, MacroOrigin::Default);
    macros.set_raw(b"AR".to_vec(), b"ar".to_vec(), false, MacroOrigin::Default);
    macros.set_raw(b"ARFLAGS".to_vec(), b"-rv".to_vec(), false, MacroOrigin::Default);
    macros.set_raw(b"RM".to_vec(), b"rm -f".to_vec(), false, MacroOrigin::Default);

    // Environment variables (SHELL is never imported; CURDIR only imported if -e).
    for (k, v) in sys.env_vars() {
        if k == b"SHELL" {
            continue;
        }
        if k == b"CURDIR" && !opts.env_overrides {
            continue;
        }
        macros.set_raw(k, v, true, MacroOrigin::Env);
    }

    // Command-line / MAKEFLAGS macro assignments.
    for (name, op, rhs) in &cli_assigns {
        macros.assign(name, *op, rhs, MacroOrigin::Cli, sys);
    }

    let makeflags_val = build_makeflags_value(&opts, &cli_assigns);
    if !makeflags_val.is_empty() || macros.entries.contains_key(b"MAKEFLAGS".as_slice()) {
        macros.set_raw(
            b"MAKEFLAGS".to_vec(),
            makeflags_val,
            true,
            MacroOrigin::Default,
        );
    }

    let mut db = MakeDb::new(opts.no_builtin_rules);
    let mut found_makefile = false;

    if !opts.makefiles.is_empty() {
        for mf in &opts.makefiles {
            let bytes = if mf == b"-" {
                match read_all_stdin(sys) {
                    Ok(b) => b,
                    Err(errno) => {
                        emit_stderr(sys, &format_error(program_name, Some(errno), b"-"));
                        return 2;
                    }
                }
            } else {
                match sys.read_file(mf) {
                    Ok(b) => b,
                    Err(errno) => {
                        emit_stderr(sys, &format_error(program_name, Some(errno), mf));
                        return 2;
                    }
                }
            };
            found_makefile = true;
            if let Err(code) = parse_makefile_bytes(program_name, &bytes, &mut db, &mut macros, sys, 0) {
                return code;
            }
        }
    } else {
        for cand in [b"makefile".as_slice(), b"Makefile".as_slice()] {
            match sys.read_file(cand) {
                Ok(bytes) => {
                    found_makefile = true;
                    if let Err(code) =
                        parse_makefile_bytes(program_name, &bytes, &mut db, &mut macros, sys, 0)
                    {
                        return code;
                    }
                    break;
                }
                Err(2) => continue,
                Err(errno) => {
                    emit_stderr(sys, &format_error(program_name, Some(errno), cand));
                    return 2;
                }
            }
        }
    }

    if opts.print_db {
        if let Err(code) = print_database(program_name, &db, &macros, sys) {
            return code;
        }
    }

    if targets.is_empty() {
        if let Some(def) = &db.default_target {
            targets.push(def.clone());
        } else {
            if !found_makefile {
                emit_stderr(
                    sys,
                    &format_error(
                        program_name,
                        None,
                        b"*** No targets specified and no makefile found",
                    ),
                );
            } else {
                emit_stderr(sys, &format_error(program_name, None, b"*** No targets"));
            }
            return 2;
        }
    }

    let mut engine = BuildEngine::new(program_name, &opts, &db, &macros, sys);
    let mut build_err = false;
    for t in &targets {
        if engine.ensure_target(t, true).is_err() {
            build_err = true;
            if !opts.keep_going {
                break;
            }
        }
    }

    let exit_code = if build_err || engine.any_error {
        2
    } else if opts.question && engine.question_needs_rebuild {
        1
    } else {
        0
    };

    finish_stdout(sys, program_name, exit_code, 2)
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

    #[derive(Clone, Debug)]
    struct ExecRecord {
        file: Vec<u8>,
        argv: Vec<Vec<u8>>,
        env: Option<Vec<(Vec<u8>, Vec<u8>)>>,
    }

    struct MakeTestSys {
        inner: MockSys,
        exec_log: Vec<ExecRecord>,
        shell_handlers: Vec<(Vec<u8>, i32, Vec<u8>)>, // (substring, exit_code, stdout)
        create_on_exec: BTreeMap<Vec<u8>, (Vec<u8>, i64, i64)>, // cmd substring -> (path, sec, nsec)
        fail_on_cmd: BTreeMap<Vec<u8>, i32>,
        touched: Vec<Vec<u8>>,
        chdirs: Vec<Vec<u8>>,
    }

    impl MakeTestSys {
        fn new() -> Self {
            let mut inner = MockSys::default();
            inner.cwd = b"/work".to_vec();
            Self {
                inner,
                exec_log: Vec::new(),
                shell_handlers: Vec::new(),
                create_on_exec: BTreeMap::new(),
                fail_on_cmd: BTreeMap::new(),
                touched: Vec::new(),
                chdirs: Vec::new(),
            }
        }

        fn add_file(&mut self, path: &[u8], content: &[u8], mtime_sec: i64, mtime_nsec: i64) {
            self.inner.files.insert(path.to_vec(), content.to_vec());
            self.inner.stats.insert(
                path.to_vec(),
                FileStat {
                    mode: 0o100644,
                    size: content.len() as i64,
                    mtime_sec,
                    mtime_nsec,
                    ..Default::default()
                },
            );
        }
    }

    impl Sys for MakeTestSys {
        fn write_stdout(&mut self, data: &[u8]) -> Result<(), i32> {
            self.inner.write_stdout(data)
        }
        fn write_stderr(&mut self, data: &[u8]) -> Result<(), i32> {
            self.inner.write_stderr(data)
        }
        fn flush_stdout(&mut self) -> Result<(), i32> {
            self.inner.flush_stdout()
        }
        fn is_tty(&self, fd: i32) -> bool {
            self.inner.is_tty(fd)
        }
        fn tty_name(&self, fd: i32) -> Result<Vec<u8>, i32> {
            self.inner.tty_name(fd)
        }
        fn link(&mut self, oldpath: &[u8], newpath: &[u8]) -> Result<(), i32> {
            self.inner.link(oldpath, newpath)
        }
        fn unlink(&mut self, path: &[u8]) -> Result<(), i32> {
            self.inner.unlink(path)
        }
        fn read_file(&self, path: &[u8]) -> Result<Vec<u8>, i32> {
            if path.starts_with(b"/") || self.inner.cwd == b"/work" {
                self.inner.read_file(path)
            } else {
                let mut joined = self.inner.cwd.clone();
                if !joined.ends_with(b"/") {
                    joined.push(b'/');
                }
                joined.extend_from_slice(path);
                self.inner.read_file(&joined).or_else(|_| self.inner.read_file(path))
            }
        }
        fn geteuid(&self) -> u32 {
            self.inner.geteuid()
        }
        fn env_vars(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
            self.inner.env_vars()
        }
        fn env_var(&self, name: &[u8]) -> Option<Vec<u8>> {
            self.inner.env_var(name)
        }
        fn uname(&self) -> Result<UtsName, i32> {
            self.inner.uname()
        }
        fn sethostname(&mut self, name: &[u8]) -> Result<(), i32> {
            self.inner.sethostname(name)
        }
        fn get_niceness(&self) -> Result<i32, i32> {
            self.inner.get_niceness()
        }
        fn set_niceness(&mut self, niceval: i32) -> Result<(), i32> {
            self.inner.set_niceness(niceval)
        }
        fn execvp(&mut self, file: &[u8], argv: &[&[u8]]) -> i32 {
            self.inner.execvp(file, argv)
        }
        fn nproc(&self, all: bool) -> usize {
            self.inner.nproc(all)
        }
        fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, i32> {
            self.inner.readlink(path)
        }
        fn lstat_kind(&self, path: &[u8]) -> Result<FileKind, i32> {
            self.inner.lstat_kind(path)
        }
        fn getcwd(&self) -> Result<Vec<u8>, i32> {
            self.inner.getcwd()
        }
        fn nanosleep(&self, secs: u64, nsecs: u32) -> Result<(), i32> {
            self.inner.nanosleep(secs, nsecs)
        }
        fn sync_all(&mut self) {
            self.inner.sync_all()
        }
        fn sync_file(&mut self, path: &[u8], mode: SyncMode) -> Result<(), (SyncStep, i32)> {
            self.inner.sync_file(path, mode)
        }
        fn clock_realtime_sec(&self) -> Result<i64, i32> {
            self.inner.clock_realtime_sec()
        }
        fn process_exists(&self, pid: i32) -> bool {
            self.inner.process_exists(pid)
        }
        fn get_umask(&mut self) -> u32 {
            self.inner.get_umask()
        }
        fn mkfifo(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
            self.inner.mkfifo(path, mode)
        }
        fn mknod(&mut self, path: &[u8], kind_and_mode: u32, dev: u64) -> Result<(), i32> {
            self.inner.mknod(path, kind_and_mode, dev)
        }
        fn lchmod(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
            self.inner.lchmod(path, mode)
        }
        fn read_stdin(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
            self.inner.read_stdin(buf)
        }
        fn stat(&self, path: &[u8], follow_symlinks: bool) -> Result<FileStat, i32> {
            self.inner.stat(path, follow_symlinks)
        }
        fn statfs_namelen(&self, path: &[u8]) -> Result<usize, i32> {
            self.inner.statfs_namelen(path)
        }
        fn getuid(&self) -> u32 {
            self.inner.getuid()
        }
        fn getgid(&self) -> u32 {
            self.inner.getgid()
        }
        fn getegid(&self) -> u32 {
            self.inner.getegid()
        }
        fn getgroups(&self) -> Result<Vec<u32>, i32> {
            self.inner.getgroups()
        }
        fn getrandom(&mut self, buf: &mut [u8]) -> Result<(), i32> {
            self.inner.getrandom(buf)
        }
        fn create_file_excl(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
            self.inner.create_file_excl(path, mode)
        }
        fn mkdir(&mut self, path: &[u8], mode: u32) -> Result<(), i32> {
            self.inner.mkdir(path, mode)
        }
        fn rmdir(&mut self, path: &[u8]) -> Result<(), i32> {
            self.inner.rmdir(path)
        }
        fn open_truncate_target(&mut self, path: &[u8], no_create: bool) -> Result<i32, i32> {
            self.inner.open_truncate_target(path, no_create)
        }
        fn fstat_fd(&self, fd: i32) -> Result<FileStat, i32> {
            self.inner.fstat_fd(fd)
        }
        fn lseek_end(&self, fd: i32) -> Result<i64, i32> {
            self.inner.lseek_end(fd)
        }
        fn ftruncate_fd(&mut self, fd: i32, size: i64) -> Result<(), i32> {
            self.inner.ftruncate_fd(fd, size)
        }
        fn close_fd(&mut self, fd: i32) -> Result<(), i32> {
            self.inner.close_fd(fd)
        }
        fn execvp_with_env(
            &mut self,
            file: &[u8],
            argv: &[&[u8]],
            env_overrides: &[(&[u8], &[u8])],
        ) -> i32 {
            self.inner.execvp_with_env(file, argv, env_overrides)
        }
        fn kill_signal(&mut self, pid: i32, sig: i32) -> Result<(), i32> {
            self.inner.kill_signal(pid, sig)
        }
        fn ignore_signal(&mut self, sig: i32) {
            self.inner.ignore_signal(sig)
        }
        fn open_file_read(&mut self, path: &[u8]) -> Result<i32, i32> {
            self.inner.open_file_read(path)
        }
        fn read_fd(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
            self.inner.read_fd(fd, buf)
        }
        fn open_write_target(&mut self, path: &[u8], append: bool) -> Result<i32, i32> {
            self.inner.open_write_target(path, append)
        }
        fn write_fd(&mut self, fd: i32, data: &[u8]) -> Result<(), i32> {
            self.inner.write_fd(fd, data)
        }
        fn utimensat_path(
            &mut self,
            _fd: Option<i32>,
            path: Option<&[u8]>,
            _times: Option<[(i64, i64); 2]>,
            _no_deref: bool,
        ) -> Result<(), i32> {
            if let Some(p) = path {
                if !self.inner.files.contains_key(p) && !self.inner.stats.contains_key(p) {
                    return Err(2);
                }
                self.touched.push(p.to_vec());
            }
            Ok(())
        }
        fn clock_realtime_timespec(&self) -> Result<(i64, i64), i32> {
            self.inner.clock_realtime_timespec()
        }
        fn clock_boottime_timespec(&self) -> Result<(i64, i64), i32> {
            self.inner.clock_boottime_timespec()
        }
        fn chroot_dir(&mut self, path: &[u8]) -> Result<(), i32> {
            self.inner.chroot_dir(path)
        }
        fn chdir(&mut self, path: &[u8]) -> Result<(), i32> {
            if path == b"/nonexistent" {
                return Err(2);
            }
            self.chdirs.push(path.to_vec());
            self.inner.cwd = path.to_vec();
            Ok(())
        }
        fn setuid(&mut self, uid: u32) -> Result<(), i32> {
            self.inner.setuid(uid)
        }
        fn setgid(&mut self, gid: u32) -> Result<(), i32> {
            self.inner.setgid(gid)
        }
        fn setgroups(&mut self, gids: &[u32]) -> Result<(), i32> {
            self.inner.setgroups(gids)
        }
        fn lseek_cur(&self, fd: i32) -> Result<i64, i32> {
            self.inner.lseek_cur(fd)
        }
        fn lseek_set(&self, fd: i32, offset: i64) -> Result<i64, i32> {
            self.inner.lseek_set(fd, offset)
        }
        fn stdout_is_append(&self) -> bool {
            self.inner.stdout_is_append()
        }
        fn run_with_timeout(
            &mut self,
            command: &[u8],
            argv: &[&[u8]],
            timeout: Option<(u64, u32)>,
            kill_after: Option<(u64, u32)>,
            term_signal: i32,
            foreground: bool,
            verbose_term_msg: Option<&[u8]>,
            verbose_kill_msg: Option<&[u8]>,
        ) -> TimeoutOutcome {
            self.inner.run_with_timeout(
                command,
                argv,
                timeout,
                kill_after,
                term_signal,
                foreground,
                verbose_term_msg,
                verbose_kill_msg,
            )
        }
        fn linkat_follow(&mut self, o: &[u8], n: &[u8], f: bool) -> Result<(), i32> {
            self.inner.linkat_follow(o, n, f)
        }
        fn symlink(&mut self, t: &[u8], l: &[u8]) -> Result<(), i32> {
            self.inner.symlink(t, l)
        }
        fn rename_noreplace(&mut self, o: &[u8], n: &[u8], nr: bool) -> Result<(), i32> {
            self.inner.rename_noreplace(o, n, nr)
        }
        fn euidaccess(&self, p: &[u8], m: u32) -> Result<(), i32> {
            self.inner.euidaccess(p, m)
        }
        fn read_dir(&self, p: &[u8]) -> Result<Vec<(Vec<u8>, u8)>, i32> {
            self.inner.read_dir(p)
        }
        fn open_shred_write(&mut self, p: &[u8], f: bool) -> Result<i32, i32> {
            self.inner.open_shred_write(p, f)
        }
        fn open_dir_readonly(&mut self, p: &[u8]) -> Result<i32, i32> {
            self.inner.open_dir_readonly(p)
        }
        fn fsync_fd(&mut self, fd: i32, d: bool) -> Result<(), i32> {
            self.inner.fsync_fd(fd, d)
        }
        fn statfs_info(&self, p: &[u8]) -> Result<StatFsInfo, i32> {
            self.inner.statfs_info(p)
        }
        fn chmod_path(&mut self, p: &[u8], m: u32) -> Result<(), i32> {
            self.inner.chmod_path(p, m)
        }
        fn open_dd_output(
            &mut self,
            p: &[u8],
            c: bool,
            e: bool,
            t: bool,
            a: bool,
        ) -> Result<i32, i32> {
            self.inner.open_dd_output(p, c, e, t, a)
        }
        fn run_filter_pipe(&mut self, s: &[u8], f: &[u8], i: &[u8]) -> Result<i32, i32> {
            self.inner.run_filter_pipe(s, f, i)
        }
        fn chown_path(
            &mut self,
            p: &[u8],
            u: Option<u32>,
            g: Option<u32>,
            d: bool,
        ) -> Result<(), i32> {
            self.inner.chown_path(p, u, g, d)
        }
        fn open_nohup_out(&mut self, p: &[u8]) -> Result<i32, i32> {
            self.inner.open_nohup_out(p)
        }
        fn dup2_fd(&mut self, o: i32, n: i32) -> Result<(), i32> {
            self.inner.dup2_fd(o, n)
        }
        fn cpu_avx_support(&self) -> (bool, bool) {
            self.inner.cpu_avx_support()
        }
        fn rename_exchange(&mut self, o: &[u8], n: &[u8]) -> Result<(), i32> {
            self.inner.rename_exchange(o, n)
        }
        fn open_create_mode(
            &mut self,
            p: &[u8],
            m: u32,
            t: bool,
            e: bool,
        ) -> Result<i32, i32> {
            self.inner.open_create_mode(p, m, t, e)
        }
        fn execvp_env_full(
            &mut self,
            f: &[u8],
            a: &[&[u8]],
            e: &[(&[u8], &[u8])],
            ds: &[i32],
            is: &[i32],
            bs: &[i32],
        ) -> i32 {
            self.inner.execvp_env_full(f, a, e, ds, is, bs)
        }
        fn tcgetattr_fd(&self, fd: i32) -> Result<TermiosState, i32> {
            self.inner.tcgetattr_fd(fd)
        }
        fn tcsetattr_fd(&mut self, fd: i32, d: bool, s: &TermiosState) -> Result<(), i32> {
            self.inner.tcsetattr_fd(fd, d, s)
        }
        fn tiocgwinsz_fd(&self, fd: i32) -> Result<(u16, u16), i32> {
            self.inner.tiocgwinsz_fd(fd)
        }
        fn tiocswinsz_fd(&mut self, fd: i32, r: u16, c: u16) -> Result<(), i32> {
            self.inner.tiocswinsz_fd(fd, r, c)
        }
        fn fadvise_fd(&mut self, fd: i32, o: i64, l: i64, a: i32) -> Result<(), i32> {
            self.inner.fadvise_fd(fd, o, l, a)
        }
        fn reboot_cad(&mut self, h: bool) -> Result<(), i32> {
            self.inner.reboot_cad(h)
        }
        fn setpgid_self(&mut self, f: bool) -> Result<(), (&'static [u8], i32)> {
            self.inner.setpgid_self(f)
        }
        fn setsid_exec(
            &mut self,
            ff: bool,
            wc: bool,
            ct: bool,
            f: &[u8],
            a: &[&[u8]],
        ) -> Result<i32, (&'static [u8], i32)> {
            self.inner.setsid_exec(ff, wc, ct, f, a)
        }
        fn open_file_rdwr(&mut self, p: &[u8]) -> Result<i32, i32> {
            self.inner.open_file_rdwr(p)
        }
        fn pread_fd(&mut self, fd: i32, b: &mut [u8], o: i64) -> Result<usize, i32> {
            self.inner.pread_fd(fd, b, o)
        }
        fn fchmod_fd(&mut self, fd: i32, m: u32) -> Result<(), i32> {
            self.inner.fchmod_fd(fd, m)
        }
        fn pivot_root_paths(&mut self, n: &[u8], p: &[u8]) -> Result<(), i32> {
            self.inner.pivot_root_paths(n, p)
        }
        fn blkpg_part(&mut self, fd: i32, o: i32, p: i32, s: i64, l: i64) -> Result<(), i32> {
            self.inner.blkpg_part(fd, o, p, s, l)
        }
        fn fsfreeze_fd(&mut self, fd: i32, f: bool) -> Result<(), i32> {
            self.inner.fsfreeze_fd(fd, f)
        }
        fn getpriority_who(&self, w: i32, who: u32) -> Result<i32, i32> {
            self.inner.getpriority_who(w, who)
        }
        fn setpriority_who(&mut self, w: i32, who: u32, p: i32) -> Result<(), i32> {
            self.inner.setpriority_who(w, who, p)
        }
        fn ioprio_get(&self, w: i32, who: i32) -> Result<i32, i32> {
            self.inner.ioprio_get(w, who)
        }
        fn ioprio_set(&mut self, w: i32, who: i32, i: i32) -> Result<(), i32> {
            self.inner.ioprio_set(w, who, i)
        }
        fn copy_file_range_fd(
            &mut self,
            fi: i32,
            oi: &mut i64,
            fo: i32,
            oo: &mut i64,
            l: usize,
        ) -> Result<usize, i32> {
            self.inner.copy_file_range_fd(fi, oi, fo, oo, l)
        }
        fn mount_move(&mut self, s: &[u8], t: &[u8]) -> Result<(), i32> {
            self.inner.mount_move(s, t)
        }
        fn umount_flags(&mut self, t: &[u8], f: i32) -> Result<(), i32> {
            self.inner.umount_flags(t, f)
        }
        fn cleanup_old_root_if_initramfs(&mut self, c: i32) -> Result<(), i32> {
            self.inner.cleanup_old_root_if_initramfs(c)
        }
        fn execv_direct(&mut self, f: &[u8], a: &[&[u8]]) -> i32 {
            self.inner.execv_direct(f, a)
        }
        fn access_exec(&self, p: &[u8]) -> Result<(), i32> {
            self.inner.access_exec(p)
        }
        fn raw_ioctl(
            &mut self,
            fd: i32,
            s: bool,
            rm: i32,
            bma: u64,
            bmi: u64,
        ) -> Result<(u64, u64), i32> {
            self.inner.raw_ioctl(fd, s, rm, bma, bmi)
        }
        fn floppy_get_prm(&self, fd: i32) -> Result<FloppyParam, i32> {
            self.inner.floppy_get_prm(fd)
        }
        fn floppy_format_beg_end(&mut self, fd: i32, b: bool) -> Result<(), i32> {
            self.inner.floppy_format_beg_end(fd, b)
        }
        fn floppy_format_track(&mut self, fd: i32, h: u32, t: u32) -> Result<(), i32> {
            self.inner.floppy_format_track(fd, h, t)
        }
        fn getpid(&self) -> i32 {
            self.inner.getpid()
        }
        fn sched_getaffinity_bytes(&self, p: i32, m: &mut [u8]) -> Result<usize, i32> {
            self.inner.sched_getaffinity_bytes(p, m)
        }
        fn sched_setaffinity_bytes(&mut self, p: i32, m: &[u8]) -> Result<(), i32> {
            self.inner.sched_setaffinity_bytes(p, m)
        }
        fn sched_getattr_pid(&self, p: i32) -> Result<SchedUclampAttr, i32> {
            self.inner.sched_getattr_pid(p)
        }
        fn sched_setattr_pid(&mut self, p: i32, a: &SchedUclampAttr) -> Result<(), i32> {
            self.inner.sched_setattr_pid(p, a)
        }
        fn pidfd_open_pid(&self, p: i32) -> Result<i32, i32> {
            self.inner.pidfd_open_pid(p)
        }
        fn fstatfs_type(&self, fd: i32) -> Result<u64, i32> {
            self.inner.fstatfs_type(fd)
        }
        fn pidfd_ns_ioctl(&self, p: i32, c: u64) -> Result<i32, i32> {
            self.inner.pidfd_ns_ioctl(p, c)
        }
        fn timerfd_open_monotonic(&mut self, s: i64, n: i64) -> Result<i32, (&'static [u8], i32)> {
            self.inner.timerfd_open_monotonic(s, n)
        }
        fn epoll_create_cloexec(&mut self) -> Result<i32, i32> {
            self.inner.epoll_create_cloexec()
        }
        fn epoll_add_in(&mut self, e: i32, f: i32, t: u64) -> Result<(), i32> {
            self.inner.epoll_add_in(e, f, t)
        }
        fn epoll_del_fd(&mut self, e: i32, f: i32) -> Result<(), i32> {
            self.inner.epoll_del_fd(e, f)
        }
        fn epoll_wait_one(&mut self, e: i32) -> Result<u64, i32> {
            self.inner.epoll_wait_one(e)
        }
        fn sysv_shmget(&mut self, k: i32, s: usize, f: i32) -> Result<i32, i32> {
            self.inner.sysv_shmget(k, s, f)
        }
        fn sysv_msgget(&mut self, k: i32, f: i32) -> Result<i32, i32> {
            self.inner.sysv_msgget(k, f)
        }
        fn sysv_semget(&mut self, k: i32, n: i32, f: i32) -> Result<i32, i32> {
            self.inner.sysv_semget(k, n, f)
        }
        fn posix_mq_create(&mut self, n: &[u8], m: u32) -> Result<(), i32> {
            self.inner.posix_mq_create(n, m)
        }
        fn swapoff_path(&mut self, p: &[u8]) -> Result<(), i32> {
            self.inner.swapoff_path(p)
        }
        fn fcntl_pipe_getsz(&self, fd: i32) -> Result<i32, i32> {
            self.inner.fcntl_pipe_getsz(fd)
        }
        fn fcntl_pipe_setsz(&mut self, fd: i32, s: i32) -> Result<i32, i32> {
            self.inner.fcntl_pipe_setsz(fd, s)
        }
        fn ioctl_fionread(&self, fd: i32) -> Result<i32, i32> {
            self.inner.ioctl_fionread(fd)
        }
        fn open_blkdiscard_fd(&mut self, p: &[u8], f: bool) -> Result<i32, i32> {
            self.inner.open_blkdiscard_fd(p, f)
        }
        fn blkdev_geometry(&self, fd: i32) -> Result<(u64, i32), (&'static [u8], i32)> {
            self.inner.blkdev_geometry(fd)
        }
        fn blkdev_discard_range(&mut self, fd: i32, a: u8, s: u64, l: u64) -> Result<(), i32> {
            self.inner.blkdev_discard_range(fd, a, s, l)
        }
        fn open_tunelp_fd(&mut self, p: &[u8]) -> Result<i32, i32> {
            self.inner.open_tunelp_fd(p)
        }
        fn ioctl_int_out(&self, fd: i32, r: u64, i: i32) -> Result<(i32, i32), i32> {
            self.inner.ioctl_int_out(fd, r, i)
        }
        fn ioctl_val(&mut self, fd: i32, r: u64, v: i64) -> Result<i32, i32> {
            self.inner.ioctl_val(fd, r, v)
        }
        fn faccessat_nofollow(&self, p: &[u8]) -> Result<(), i32> {
            self.inner.faccessat_nofollow(p)
        }
        fn acquire_pwd_lock(&mut self) -> Result<i32, i32> {
            self.inner.acquire_pwd_lock()
        }
        fn run_editor_wait(&mut self, e: &[u8], a0: &[u8], f: &[u8]) -> Result<i32, i32> {
            self.inner.run_editor_wait(e, a0, f)
        }
        fn run_pty_replay(
            &mut self,
            s: &[u8],
            c: Option<&[u8]>,
            e: bool,
            st: &[(u64, u32, Vec<u8>)],
        ) -> Result<i32, (&'static [u8], i32)> {
            self.inner.run_pty_replay(s, c, e, st)
        }
        fn prctl_sched_core(&mut self, c: i32, p: i32, s: i32) -> Result<u64, i32> {
            self.inner.prctl_sched_core(c, p, s)
        }
        fn open_wr_only_existing(&mut self, p: &[u8]) -> Result<i32, i32> {
            self.inner.open_wr_only_existing(p)
        }
        fn open_tty_wr_nonblock(&mut self, p: &[u8]) -> Result<i32, i32> {
            self.inner.open_tty_wr_nonblock(p)
        }
        fn read_zcat_file(&mut self, p: &[u8]) -> Result<Vec<u8>, i32> {
            self.inner.read_zcat_file(p)
        }
        fn set_stdin_nonblock(&mut self, e: bool, r: Option<i32>) -> Result<i32, i32> {
            self.inner.set_stdin_nonblock(e, r)
        }
        fn blkpr_ioctl(
            &mut self,
            fd: i32,
            ci: u8,
            k: u64,
            ok: u64,
            pt: u32,
            fl: u32,
        ) -> Result<i32, i32> {
            self.inner.blkpr_ioctl(fd, ci, k, ok, pt, fl)
        }
        fn ldattach_run(
            &mut self,
            dev: &[u8],
            ldisc: i32,
            speed: i32,
            bits: u8,
            parity: u8,
            stop: u8,
            set_iflag: u32,
            clr_iflag: u32,
            intro: Option<&[u8]>,
            pause_secs: u32,
            gsm_mtu: u32,
            debug: bool,
            prog_name: &[u8],
        ) -> Result<(), (u8, i32)> {
            self.inner.ldattach_run(
                dev,
                ldisc,
                speed,
                bits,
                parity,
                stop,
                set_iflag,
                clr_iflag,
                intro,
                pause_secs,
                gsm_mtu,
                debug,
                prog_name,
            )
        }
        fn open_ro_flags(&mut self, p: &[u8], nb: bool) -> Result<i32, i32> {
            self.inner.open_ro_flags(p, nb)
        }
        fn blockdev_ioctl_typed(
            &mut self,
            fd: i32,
            ioc: u64,
            k: u8,
            iv: i64,
            np: bool,
        ) -> Result<u64, i32> {
            self.inner.blockdev_ioctl_typed(fd, ioc, k, iv, np)
        }
        fn blkdev_get_size_bytes(&self, fd: i32) -> Result<u64, i32> {
            self.inner.blkdev_get_size_bytes(fd)
        }
        fn open_flock_file(&mut self, p: &[u8], mk: u8) -> Result<(i32, u8), i32> {
            self.inner.open_flock_file(p, mk)
        }
        fn acquire_file_lock(
            &mut self,
            fd: i32,
            u: bool,
            op: i32,
            nb: bool,
            s: i64,
            l: i64,
            t: Option<(i64, i64)>,
        ) -> Result<(), i32> {
            self.inner.acquire_file_lock(fd, u, op, nb, s, l, t)
        }
        fn fork_exec_wait_flock(
            &mut self,
            c: Option<i32>,
            cmd: &[u8],
            argv: &[&[u8]],
            p: &[u8],
        ) -> Result<i32, i32> {
            self.inner.fork_exec_wait_flock(c, cmd, argv, p)
        }
        fn page_size(&self) -> usize {
            self.inner.page_size()
        }
        fn open_fallocate_file(&mut self, p: &[u8], c: bool) -> Result<i32, i32> {
            self.inner.open_fallocate_file(p, c)
        }
        fn fallocate_fd(
            &mut self,
            fd: i32,
            m: i32,
            o: i64,
            l: i64,
            pm: bool,
        ) -> Result<(), i32> {
            self.inner.fallocate_fd(fd, m, o, l, pm)
        }
        fn lseek_whence(&self, fd: i32, o: i64, w: i32) -> Result<i64, i32> {
            self.inner.lseek_whence(fd, o, w)
        }
        fn cachestat_fd(&self, fd: i32) -> Result<[u64; 5], i32> {
            self.inner.cachestat_fd(fd)
        }
        fn mincore_resident_pages(
            &self,
            fd: i32,
            fs: u64,
            ps: usize,
        ) -> Result<u64, (u8, i32)> {
            self.inner.mincore_resident_pages(fd, fs, ps)
        }
        fn sched_get_prio_range(&self, p: i32) -> Result<(i32, i32), i32> {
            self.inner.sched_get_prio_range(p)
        }
        fn sched_getscheduler_pid(&self, p: i32) -> Result<(i32, i32), (u8, i32)> {
            self.inner.sched_getscheduler_pid(p)
        }
        fn sched_setscheduler_pid(&mut self, p: i32, pol: i32, pr: i32) -> Result<(), i32> {
            self.inner.sched_setscheduler_pid(p, pol, pr)
        }
        fn open_rfkill(&mut self, r: bool, nb: bool) -> Result<i32, (u8, i32)> {
            self.inner.open_rfkill(r, nb)
        }
        fn personality_syscall(&mut self, p: u64) -> Result<i32, i32> {
            self.inner.personality_syscall(p)
        }
        fn open_blkzone_dev(&mut self, p: &[u8], w: bool, e: bool) -> Result<i32, i32> {
            self.inner.open_blkzone_dev(p, w, e)
        }
        fn blkzone_report_ioctl(
            &self,
            fd: i32,
            s: u64,
            n: u32,
        ) -> Result<Vec<BlkZoneInfo>, i32> {
            self.inner.blkzone_report_ioctl(fd, s, n)
        }
        fn blkzone_range_ioctl(
            &mut self,
            fd: i32,
            op: u8,
            s: u64,
            n: u64,
        ) -> Result<(), i32> {
            self.inner.blkzone_range_ioctl(fd, op, s, n)
        }
        fn sysv_ipc_rmid(&mut self, k: u8, id: i32) -> Result<(), i32> {
            self.inner.sysv_ipc_rmid(k, id)
        }
        fn sysv_ipc_maxid(&self, k: u8) -> Result<i32, i32> {
            self.inner.sysv_ipc_maxid(k)
        }
        fn sysv_ipc_stat_id(&self, k: u8, i: i32) -> Result<(i32, i32), i32> {
            self.inner.sysv_ipc_stat_id(k, i)
        }
        fn posix_ipc_unlink(&mut self, k: u8, n: &[u8]) -> Result<(), i32> {
            self.inner.posix_ipc_unlink(k, n)
        }
        fn fitrim_ioctl(&mut self, fd: i32, s: u64, l: u64, ml: u64) -> Result<u64, i32> {
            self.inner.fitrim_ioctl(fd, s, l, ml)
        }
        fn prlimit64_call(
            &mut self,
            p: i32,
            r: i32,
            nl: Option<(u64, u64)>,
        ) -> Result<(u64, u64), i32> {
            self.inner.prlimit64_call(p, r, nl)
        }
        fn rtc_read_time(&self, fd: i32) -> Result<RtcDateTime, i32> {
            self.inner.rtc_read_time(fd)
        }
        fn rtc_wkalm_rd(&self, fd: i32) -> Result<RtcWkalm, i32> {
            self.inner.rtc_wkalm_rd(fd)
        }
        fn rtc_wkalm_set(&mut self, fd: i32, e: bool, dt: &RtcDateTime) -> Result<(), i32> {
            self.inner.rtc_wkalm_set(fd, e, dt)
        }
        fn rtc_alarm_set(&mut self, fd: i32, dt: &RtcDateTime, a: bool) -> Result<(), i32> {
            self.inner.rtc_alarm_set(fd, dt, a)
        }
        fn wdctl_read_info(&self, fd: i32) -> Result<WatchdogDevInfo, (&'static [u8], i32)> {
            self.inner.wdctl_read_info(fd)
        }
        fn wdctl_set_timeout(&mut self, fd: i32, t: i32) -> Result<i32, i32> {
            self.inner.wdctl_set_timeout(fd, t)
        }
        fn wdctl_set_pretimeout(&mut self, fd: i32, p: i32) -> Result<i32, i32> {
            self.inner.wdctl_set_pretimeout(fd, p)
        }
        fn wdctl_set_options(&mut self, fd: i32, f: i32) -> Result<(), i32> {
            self.inner.wdctl_set_options(fd, f)
        }
        fn wdctl_keepalive(&mut self, fd: i32) -> Result<(), i32> {
            self.inner.wdctl_keepalive(fd)
        }
        fn kill_sigqueue(&mut self, p: i32, s: i32, v: i32) -> Result<(), i32> {
            self.inner.kill_sigqueue(p, s, v)
        }
        fn pidfd_send_sig(&mut self, pf: i32, s: i32, v: Option<i32>) -> Result<(), i32> {
            self.inner.pidfd_send_sig(pf, s, v)
        }
        fn enosys_environ_addr(&self) -> u64 {
            self.inner.enosys_environ_addr()
        }
        fn enosys_exec(&mut self, b: &[u8], f: &[u8], a: &[&[u8]]) -> (u8, i32) {
            self.inner.enosys_exec(b, f, a)
        }
        fn sysv_ipc_ctl_buf(&self, k: u8, i: i32, c: i32) -> Result<(i32, [u8; 256]), i32> {
            self.inner.sysv_ipc_ctl_buf(k, i, c)
        }
        fn clock_gettime_id(&self, c: i32) -> Result<(i64, i64), i32> {
            self.inner.clock_gettime_id(c)
        }
        fn clock_getres_id(&self, c: i32) -> Result<(i64, i64), i32> {
            self.inner.clock_getres_id(c)
        }
        fn unix_stream_call_uuidd(
            &mut self,
            sp: &[u8],
            r: &[u8],
            m: usize,
        ) -> Result<Vec<u8>, (&'static [u8], i32)> {
            self.inner.unix_stream_call_uuidd(sp, r, m)
        }
        fn tioclinux_ioctl(&mut self, fd: i32, a: &mut [u8]) -> Result<i32, i32> {
            self.inner.tioclinux_ioctl(fd, a)
        }
        fn klogctl_call(&mut self, s: i32, l: i32) -> Result<i32, i32> {
            self.inner.klogctl_call(s, l)
        }
        fn unix_socket_connect(&mut self, s: &[u8], m: u8) -> Result<i32, i32> {
            self.inner.unix_socket_connect(s, m)
        }
        fn setns_fd(&mut self, fd: i32, n: i32) -> Result<(), i32> {
            self.inner.setns_fd(fd, n)
        }
        fn fchdir_fd(&mut self, fd: i32) -> Result<(), i32> {
            self.inner.fchdir_fd(fd)
        }
        fn fork_exec_wait_ns(
            &mut self,
            f: &[u8],
            a: &[&[u8]],
            e: Option<&[(&[u8], &[u8])]>,
        ) -> Result<i32, (u8, i32)> {
            self.inner.fork_exec_wait_ns(f, a, e)
        }
        fn prctl_op(&mut self, o: i32, a2: u64, a3: u64, a4: u64, a5: u64) -> Result<i32, i32> {
            self.inner.prctl_op(o, a2, a3, a4, a5)
        }
        fn prctl_get_pdeathsig(&self) -> Result<i32, i32> {
            self.inner.prctl_get_pdeathsig()
        }
        fn getresuid_ids(&self) -> Result<(u32, u32, u32), i32> {
            self.inner.getresuid_ids()
        }
        fn getresgid_ids(&self) -> Result<(u32, u32, u32), i32> {
            self.inner.getresgid_ids()
        }
        fn setresuid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> {
            self.inner.setresuid_ids(r, e, s)
        }
        fn setresgid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> {
            self.inner.setresgid_ids(r, e, s)
        }
        fn capget_v3(&self, p: i32) -> Result<[(u32, u32, u32); 2], i32> {
            self.inner.capget_v3(p)
        }
        fn capset_v3(&mut self, d: [(u32, u32, u32); 2]) -> Result<(), i32> {
            self.inner.capset_v3(d)
        }
        fn mount_fs(
            &mut self,
            s: Option<&[u8]>,
            t: &[u8],
            f: Option<&[u8]>,
            fl: u64,
            d: Option<&[u8]>,
        ) -> Result<(), i32> {
            self.inner.mount_fs(s, t, f, fl, d)
        }
        fn klogctl_read_buf(&mut self, s: i32, b: &mut [u8]) -> Result<usize, i32> {
            self.inner.klogctl_read_buf(s, b)
        }
        fn swapon_path(&mut self, p: &[u8], f: i32) -> Result<(), i32> {
            self.inner.swapon_path(p, f)
        }
        fn unshare_flags(&mut self, f: i32) -> Result<(), i32> {
            self.inner.unshare_flags(f)
        }
        fn run_pty_script(
            &mut self,
            s: &[u8],
            c: Option<&[u8]>,
            ea: Option<&[&[u8]]>,
            ec: bool,
            of: Option<i32>,
            mb: Option<u64>,
            fl: bool,
        ) -> Result<(i32, bool), (&'static [u8], i32)> {
            self.inner.run_pty_script(s, c, ea, ec, of, mb, fl)
        }
        fn xattr_list(&self, p: &[u8], f: bool) -> Result<Vec<Vec<u8>>, i32> {
            self.inner.xattr_list(p, f)
        }
        fn xattr_get(&self, p: &[u8], n: &[u8], f: bool) -> Result<Vec<u8>, i32> {
            self.inner.xattr_get(p, n, f)
        }
        fn xattr_set(
            &mut self,
            p: &[u8],
            n: &[u8],
            v: &[u8],
            fl: i32,
            f: bool,
        ) -> Result<(), i32> {
            self.inner.xattr_set(p, n, v, fl, f)
        }
        fn xattr_remove(&mut self, p: &[u8], n: &[u8], f: bool) -> Result<(), i32> {
            self.inner.xattr_remove(p, n, f)
        }
        fn netlink_dump_routes(&self, f: u8) -> Result<Vec<NetlinkRoute>, i32> {
            self.inner.netlink_dump_routes(f)
        }
        fn fork_exec_capture(
            &mut self,
            f: &[u8],
            a: &[&[u8]],
            eo: &[(&[u8], &[u8])],
            cs: bool,
            ss: bool,
        ) -> Result<(i32, Vec<u8>), i32> {
            self.inner.fork_exec_capture(f, a, eo, cs, ss)
        }

        fn fork_exec_stdio(
            &mut self,
            file: &[u8],
            argv: &[&[u8]],
            env_exact: Option<&[(&[u8], &[u8])]>,
            _stdin_data: Option<&[u8]>,
            _capture_stdout: bool,
            _capture_stderr: bool,
            _cwd: Option<&[u8]>,
        ) -> Result<(i32, Vec<u8>, Vec<u8>), i32> {
            let cmd = argv.last().copied().unwrap_or(b"");
            self.exec_log.push(ExecRecord {
                file: file.to_vec(),
                argv: argv.iter().map(|a| a.to_vec()).collect(),
                env: env_exact.map(|e| e.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect()),
            });
            for (pat, (path, sec, nsec)) in &self.create_on_exec.clone() {
                if cmd.windows(pat.len()).any(|w| w == pat.as_slice()) {
                    self.add_file(path, b"built", *sec, *nsec);
                }
            }
            for (pat, rc) in &self.fail_on_cmd {
                if cmd.windows(pat.len()).any(|w| w == pat.as_slice()) {
                    return Ok((*rc, Vec::new(), Vec::new()));
                }
            }
            for (pat, rc, out) in &self.shell_handlers {
                if cmd.windows(pat.len()).any(|w| w == pat.as_slice()) {
                    return Ok((*rc, out.clone(), Vec::new()));
                }
            }
            Ok((0, Vec::new(), Vec::new()))
        }
    }

    fn run_make(sys: &mut MakeTestSys, args: &[&[u8]]) -> i32 {
        run(b"make", args, sys)
    }

    #[test]
    fn test_macro_expansion_immediate_append_and_subst() {
        let mut sys = MakeTestSys::new();
        let mf = b"\
A = hello\n\
B := $(A) world\n\
A = changed\n\
C = foo\n\
C += bar\n\
SRCS = a.c b.c dir/c.c keep.h\n\
OBJS = $(SRCS:.c=.o)\n\
POBJS = $(SRCS:%.c=build/%.o)\n\
D :::= $(A) $$Z\n\
all:\n\
\t@echo B=$(B) C=$(C) OBJS=$(OBJS) POBJS=$(POBJS) D=$(D)\n";
        sys.add_file(b"Makefile", mf, 10, 0);

        let rc = run_make(&mut sys, &[]);
        assert_eq!(rc, 0);
        assert_eq!(sys.exec_log.len(), 1);
        let cmd = &sys.exec_log[0].argv[2];
        assert_eq!(
            cmd,
            b"echo B=hello world C=foo bar OBJS=a.o b.o dir/c.o keep.h POBJS=build/a.o build/b.o build/dir/c.o keep.h D=changed $Z"
        );
    }

    #[test]
    fn test_macro_shell_conditional_and_precedence() {
        let mut sys = MakeTestSys::new();
        sys.inner.env.push((b"ENVVAR".to_vec(), b"from_env".to_vec()));
        sys.shell_handlers
            .push((b"uname_cmd".to_vec(), 0, b"  linux\nnext\n".to_vec()));
        let mf = b"\
ENVVAR = from_mk\n\
ENVVAR ?= fallback\n\
NEWVAR ?= set_here\n\
SH != uname_cmd\n\
CLI = overridden_attempt\n\
all:\n\
\t@echo $(ENVVAR):$(NEWVAR):$(SH):$(CLI)\n";
        sys.add_file(b"Makefile", mf, 10, 0);

        // Normal precedence: makefile > env, cli > makefile
        let rc = run_make(&mut sys, &[b"CLI=from_cli"]);
        assert_eq!(rc, 0);
        assert_eq!(sys.exec_log.len(), 2);
        assert_eq!(sys.exec_log[0].argv[2], b"uname_cmd");
        assert_eq!(
            sys.exec_log[1].argv[2],
            b"echo from_mk:set_here:linux next:from_cli"
        );
        let cli_env = sys.exec_log[1].env.as_ref().unwrap();
        assert!(cli_env.iter().any(|(k, v)| k == b"CLI" && v == b"from_cli"));

        // With -e: env > makefile
        let mut sys_e = MakeTestSys::new();
        sys_e.inner.env.push((b"ENVVAR".to_vec(), b"from_env".to_vec()));
        sys_e.shell_handlers
            .push((b"uname_cmd".to_vec(), 0, b"  linux\nnext\n".to_vec()));
        sys_e.add_file(b"Makefile", mf, 10, 0);
        let rc_e = run_make(&mut sys_e, &[b"-e", b"CLI=from_cli"]);
        assert_eq!(rc_e, 0);
        assert_eq!(sys_e.exec_log.len(), 2);
        assert_eq!(
            sys_e.exec_log[1].argv[2],
            b"echo from_env:set_here:linux next:from_cli"
        );
    }

    #[test]
    fn test_dag_rebuild_ordering_and_nanosec_mtime() {
        let mut sys = MakeTestSys::new();
        let mf = b"\
app: mid.o\n\
\tlink $@ $^\n\
mid.o: leaf.c\n\
\tcompile $< -o $@\n";
        sys.add_file(b"Makefile", mf, 1, 0);
        sys.add_file(b"leaf.c", b"int main(){}", 10, 500);
        sys.add_file(b"mid.o", b"obj", 10, 400); // older by nsec!
        sys.add_file(b"app", b"bin", 10, 450);

        let rc = run_make(&mut sys, &[]);
        assert_eq!(rc, 0);
        assert_eq!(sys.exec_log.len(), 2);
        assert_eq!(sys.exec_log[0].argv[2], b"compile leaf.c -o mid.o");
        assert_eq!(sys.exec_log[1].argv[2], b"link app mid.o");
        // Verify stdout echoed commands
        assert_eq!(
            sys.inner.stdout,
            b"compile leaf.c -o mid.o\nlink app mid.o\n"
        );
    }

    #[test]
    fn test_up_to_date_skips_rebuild() {
        let mut sys = MakeTestSys::new();
        let mf = b"\
app: mid.o\n\
\tlink $@ $^\n\
mid.o: leaf.c\n\
\tcompile $< -o $@\n";
        sys.add_file(b"Makefile", mf, 1, 0);
        sys.add_file(b"leaf.c", b"int main(){}", 10, 100);
        sys.add_file(b"mid.o", b"obj", 10, 200);
        sys.add_file(b"app", b"bin", 10, 300);

        let rc = run_make(&mut sys, &[]);
        assert_eq!(rc, 0);
        assert!(sys.exec_log.is_empty());
    }

    #[test]
    fn test_phony_target_always_runs_even_if_file_exists() {
        let mut sys = MakeTestSys::new();
        let mf = b"\
.PHONY: clean\n\
clean:\n\
\trm -f app\n";
        sys.add_file(b"Makefile", mf, 1, 0);
        sys.add_file(b"clean", b"decoy", 999999, 0);

        let rc = run_make(&mut sys, &[b"clean"]);
        assert_eq!(rc, 0);
        assert_eq!(sys.exec_log.len(), 1);
        assert_eq!(sys.exec_log[0].argv[2], b"rm -f app");
    }

    #[test]
    fn test_builtin_c_to_o_inference_and_dash_r() {
        let mut sys = MakeTestSys::new();
        let mf = b"prog: foo.o\n\t$(CC) -o $@ $^\n";
        sys.add_file(b"Makefile", mf, 1, 0);
        sys.add_file(b"foo.c", b"int x;", 20, 0);

        let rc = run_make(&mut sys, &[]);
        assert_eq!(rc, 0);
        assert_eq!(sys.exec_log.len(), 2);
        assert_eq!(sys.exec_log[0].argv[2], b"cc -O -c foo.c");
        assert_eq!(sys.exec_log[1].argv[2], b"cc -o prog foo.o");

        // With -r, built-in .c.o inference is disabled so foo.o has no rule.
        let mut sys_r = MakeTestSys::new();
        sys_r.add_file(b"Makefile", mf, 1, 0);
        sys_r.add_file(b"foo.c", b"int x;", 20, 0);
        let rc_r = run_make(&mut sys_r, &[b"-r"]);
        assert_eq!(rc_r, 2);
    }

    #[test]
    fn test_dry_run_n_and_plus_prefix_and_at_prefix() {
        let mut sys = MakeTestSys::new();
        let mf = b"\
all:\n\
\t@echo silent_normally\n\
\t+echo forced_plus\n";
        sys.add_file(b"Makefile", mf, 1, 0);

        let rc = run_make(&mut sys, &[b"-n"]);
        assert_eq!(rc, 0);
        // Under -n, @ does NOT suppress stdout, and only + executes.
        assert_eq!(sys.inner.stdout, b"echo silent_normally\necho forced_plus\n");
        assert_eq!(sys.exec_log.len(), 1);
        assert_eq!(sys.exec_log[0].argv[2], b"echo forced_plus");
    }

    #[test]
    fn test_question_mode_q_exit_codes() {
        let mut sys_old = MakeTestSys::new();
        let mf = b"out: in\n\tcp in out\n";
        sys_old.add_file(b"Makefile", mf, 1, 0);
        sys_old.add_file(b"in", b"1", 20, 0);
        sys_old.add_file(b"out", b"0", 10, 0);
        assert_eq!(run_make(&mut sys_old, &[b"-q"]), 1);
        assert!(sys_old.exec_log.is_empty());

        let mut sys_cur = MakeTestSys::new();
        sys_cur.add_file(b"Makefile", mf, 1, 0);
        sys_cur.add_file(b"in", b"1", 10, 0);
        sys_cur.add_file(b"out", b"1", 20, 0);
        assert_eq!(run_make(&mut sys_cur, &[b"-q"]), 0);

        let mut sys_err = MakeTestSys::new();
        sys_err.add_file(b"Makefile", mf, 1, 0);
        // `in` is missing and has no rule -> error 2
        assert_eq!(run_make(&mut sys_err, &[b"-q"]), 2);
    }

    #[test]
    fn test_keep_going_k_and_stop_s() {
        let mut sys = MakeTestSys::new();
        let mf = b"\
all: bad good\n\
bad:\n\
\tfail_cmd\n\
good:\n\
\tok_cmd\n";
        sys.add_file(b"Makefile", mf, 1, 0);
        sys.fail_on_cmd.insert(b"fail_cmd".to_vec(), 1);

        // With -k: `good` still executes even though `bad` failed, and `all` does not run.
        let rc = run_make(&mut sys, &[b"-k"]);
        assert_eq!(rc, 2);
        assert_eq!(sys.exec_log.len(), 2);
        assert_eq!(sys.exec_log[0].argv[2], b"fail_cmd");
        assert_eq!(sys.exec_log[1].argv[2], b"ok_cmd");

        // With -k -S: -S negates -k, stops after `bad`.
        let mut sys_s = MakeTestSys::new();
        sys_s.add_file(b"Makefile", mf, 1, 0);
        sys_s.fail_on_cmd.insert(b"fail_cmd".to_vec(), 1);
        let rc_s = run_make(&mut sys_s, &[b"-k", b"-S"]);
        assert_eq!(rc_s, 2);
        assert_eq!(sys_s.exec_log.len(), 1);
        assert_eq!(sys_s.exec_log[0].argv[2], b"fail_cmd");
    }

    #[test]
    fn test_cycle_detection() {
        let mut sys = MakeTestSys::new();
        let mf = b"a: b\n\techo a\nb: a\n\techo b\n";
        sys.add_file(b"Makefile", mf, 1, 0);
        let rc = run_make(&mut sys, &[]);
        assert_eq!(rc, 2);
        assert!(sys.inner.stderr.windows(8).any(|w| w == b"circular"));
    }

    #[test]
    fn test_vpath_include_continuations_and_auto_dir_file() {
        let mut sys = MakeTestSys::new();
        sys.add_file(b"inc.mk", b"VPATH = src\n", 1, 0);
        sys.add_file(b"src/hello.c", b"void f(){}", 20, 0);
        let mf = b"\
include inc.mk\n\
out: hello.c \\\n\
\t# trailing comment\n\
\tcc $(<D)/$(<F) \\\n\
\t-o $(@F)\n";
        sys.add_file(b"makefile", mf, 1, 0);

        let rc = run_make(&mut sys, &[]);
        assert_eq!(rc, 0);
        assert_eq!(sys.exec_log.len(), 1);
        assert_eq!(sys.exec_log[0].argv[2], b"cc src/hello.c \\\n-o out");
    }

    #[test]
    fn test_double_colon_touch_ignore_and_chdir() {
        let mut sys = MakeTestSys::new();
        let mf = b"\
sub::\n\
\t-bad_cmd\n\
sub::\n\
\techo two\n";
        sys.add_file(b"/other/Makefile", mf, 1, 0);

        let rc = run_make(&mut sys, &[b"-C", b"/other", b"-s"]);
        assert_eq!(rc, 0);
        assert_eq!(sys.chdirs, vec![b"/other".to_vec()]);
        assert_eq!(sys.exec_log.len(), 2);
        assert_eq!(sys.exec_log[0].argv[1], b"-c"); // '-' disables -e
        assert_eq!(sys.exec_log[1].argv[1], b"-ec");

        // -t touch existing target with commands
        let mut sys_t = MakeTestSys::new();
        sys_t.add_file(b"Makefile", b"t: s\n\tbuild\n", 1, 0);
        sys_t.add_file(b"s", b"src", 20, 0);
        sys_t.add_file(b"t", b"old", 10, 0);
        assert_eq!(run_make(&mut sys_t, &[b"-t"]), 0);
        assert_eq!(sys_t.touched, vec![b"t".to_vec()]);
        assert_eq!(sys_t.inner.stdout, b"touch t\n");
    }

    #[test]
    fn test_stdin_makefile_and_print_db_and_makeflags() {
        let mut sys = MakeTestSys::new();
        sys.inner.env.push((b"MAKEFLAGS".to_vec(), b"is".to_vec()));
        sys.inner.stdin = b"FOO = bar\nall:\n\techo $(FOO)\n".to_vec();
        let rc = run_make(&mut sys, &[b"-f", b"-", b"-p"]);
        assert_eq!(rc, 0);
        assert_eq!(sys.exec_log.len(), 1);
        assert_eq!(sys.exec_log[0].file, b"/bin/sh");
        let env = sys.exec_log[0].env.as_ref().unwrap();
        assert!(env.iter().any(|(k, v)| k == b"MAKEFLAGS" && v == b"is"));
        // -s from MAKEFLAGS suppressed command echo; -p printed DB
        assert!(sys.inner.stdout.windows(8).any(|w| w == b"# Macros"));
        assert!(sys.inner.stdout.windows(9).any(|w| w == b"FOO = bar"));
        // -i from MAKEFLAGS caused sh -c instead of sh -ec
        assert_eq!(sys.exec_log[0].argv[1], b"-c");
    }

    #[test]
    fn test_help_version_and_missing_makefile() {
        let mut sys_h = MakeTestSys::new();
        assert_eq!(run_make(&mut sys_h, &[b"--help"]), 0);
        assert!(sys_h.inner.stdout.windows(11).any(|w| w == b"Usage: make"));

        let mut sys_v = MakeTestSys::new();
        assert_eq!(run_make(&mut sys_v, &[b"--version"]), 0);
        assert!(sys_v.inner.stdout.windows(4).any(|w| w == b"make"));

        let mut sys_missing = MakeTestSys::new();
        assert_eq!(run_make(&mut sys_missing, &[b"-f", b"no_such.mk"]), 2);
    }

    #[test]
    fn test_custom_suffixes_default_rule_and_auto_vars() {
        let mut sys = MakeTestSys::new();
        let mf = b"\
.SUFFIXES:\n\
.SUFFIXES: .y .x\n\
.x.y:\n\
\txtoy $< $@ $*\n\
.DEFAULT:\n\
\tdef_cmd $<\n\
final: out.y a.dep b.dep a.dep\n\
\tlink $@ $^ | $+ | $? | $$\n";
        sys.add_file(b"Makefile", mf, 1, 0);
        sys.add_file(b"out.x", b"x", 20, 0);
        sys.add_file(b"a.dep", b"a", 15, 0);
        sys.add_file(b"b.dep", b"b", 5, 0);
        sys.add_file(b"final", b"old", 10, 0);

        let rc = run_make(&mut sys, &[]);
        assert_eq!(rc, 0);
        assert_eq!(sys.exec_log.len(), 2);
        assert_eq!(sys.exec_log[0].argv[2], b"xtoy out.x out.y out");
        assert_eq!(
            sys.exec_log[1].argv[2],
            b"link final out.y a.dep b.dep | out.y a.dep b.dep a.dep | out.y a.dep | $"
        );
    }
}
