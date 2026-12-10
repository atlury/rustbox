// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::append_strerror;
use rustbox_core::getopt::{GetoptMode, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::limits::ResourceBudget;
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::{QuotingStyle, quote_with_style};
use rustbox_core::text_diff::{DiffOp, diff_by, split_lines_no_eol};
use rustbox_sys::{AT_FDCWD, Sys};

use crate::common::{
    current_locale, emit_stderr, finish_stdout, is_posixly_correct, write_stdout_checked,
};
use crate::safe_fs::{
    STRICT_BENEATH_FLAGS, atomic_replace_in_dir, create_temp_excl_in_dir, open_beneath_nofollow,
    split_parent_and_leaf, validate_relative_beneath_path, walk_open_beneath_dir,
};

const PATCH_VERSION: &[u8] = b"patch (rustbox) 2.8\n";

const PATCH_HELP: &[u8] = b"\
 [OPTION]... [ORIGFILE [PATCHFILE]]

Apply a unified, context, normal, or Git diff file to an original.

  -p NUM, --strip=NUM         Strip NUM leading components from file names.
  -F LINES, --fuzz=LINES      Set max fuzz factor for inexact context matching.
  -l, --ignore-whitespace     Ignore horizontal whitespace differences.
  -c, --context               Interpret patch as a context diff.
  -n, --normal                Interpret patch as a normal diff.
  -u, --unified               Interpret patch as a unified diff.
  -N, --forward               Ignore patches that appear reversed/already applied.
  -R, --reverse               Assume patches were created with old and new swapped.
  -i FILE, --input=FILE       Read patch from FILE instead of stdin.
  -o FILE, --output=FILE      Write patched output to FILE ('-' for stdout).
  -r FILE, --reject-file=FILE Write rejected hunks to FILE ('-' to discard).
      --merge[=STYLE]         Emit inline conflict markers ('merge' or 'diff3').
  -E, --remove-empty-files    Remove output files that become empty.
  -b, --backup                Back up the original file before modifying.
  -B PFX, --prefix=PFX        Prepend PFX to backup file names.
  -Y PFX, --basename-prefix=PFX  Prepend PFX to backup file basenames.
  -z SFX, --suffix=SFX        Append SFX to backup file names (default '.orig').
  -d DIR, --directory=DIR     Change working directory to DIR first.
  -f, --force                 Never prompt; assume unreversed.
  -t, --batch                 Never prompt; skip reversed patches.
  -s, --quiet, --silent       Suppress informational messages.
      --verbose               Print detailed progress.
      --dry-run               Check patch application without modifying files.
      --binary                Disable CRLF line-ending stripping.
  -v, --version               Print version information and exit.
      --help                  Display this help and exit.
";

const EISDIR: i32 = 21;
const ELOOP: i32 = 40;
const EFBIG: i32 = 27;

const OPT_MERGE: i32 = 256;
const OPT_DRY_RUN: i32 = 257;
const OPT_VERBOSE: i32 = 258;
const OPT_BINARY: i32 = 259;
const OPT_BACKUP_IF_MISMATCH: i32 = 260;
const OPT_NO_BACKUP_IF_MISMATCH: i32 = 261;
const OPT_POSIX: i32 = 262;
const OPT_QUOTING_STYLE: i32 = 263;
const OPT_REJECT_FORMAT: i32 = 264;
const OPT_READ_ONLY: i32 = 265;

const PATCH_SPECS: [OptSpec<'static>; 33] = [
    OptSpec::req("strip", b'p'),
    OptSpec::req("fuzz", b'F'),
    OptSpec::flag("ignore-whitespace", b'l'),
    OptSpec::flag("context", b'c'),
    OptSpec::flag("normal", b'n'),
    OptSpec::flag("unified", b'u'),
    OptSpec::flag("forward", b'N'),
    OptSpec::flag("reverse", b'R'),
    OptSpec::req("input", b'i'),
    OptSpec::req("output", b'o'),
    OptSpec::req("reject-file", b'r'),
    OptSpec::long_opt("merge", OPT_MERGE),
    OptSpec::flag("remove-empty-files", b'E'),
    OptSpec::flag("backup", b'b'),
    OptSpec::long_flag("backup-if-mismatch", OPT_BACKUP_IF_MISMATCH),
    OptSpec::long_flag("no-backup-if-mismatch", OPT_NO_BACKUP_IF_MISMATCH),
    OptSpec::req("version-control", b'V'),
    OptSpec::req("prefix", b'B'),
    OptSpec::req("basename-prefix", b'Y'),
    OptSpec::req("suffix", b'z'),
    OptSpec::flag("batch", b't'),
    OptSpec::flag("force", b'f'),
    OptSpec::flag("quiet", b's'),
    OptSpec::long_flag("silent", b's' as i32),
    OptSpec::long_flag("verbose", OPT_VERBOSE),
    OptSpec::long_flag("dry-run", OPT_DRY_RUN),
    OptSpec::long_flag("posix", OPT_POSIX),
    OptSpec::req("directory", b'd'),
    OptSpec::long_req("quoting-style", OPT_QUOTING_STYLE),
    OptSpec::long_req("reject-format", OPT_REJECT_FORMAT),
    OptSpec::long_flag("binary", OPT_BINARY),
    OptSpec::long_req("read-only", OPT_READ_ONLY),
    OptSpec::flag("version", b'v'),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum ForcedFormat {
    Auto,
    Unified,
    Context,
    Normal,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MergeStyle {
    TwoWay,
    Diff3,
}

#[derive(Clone)]
struct PatchLine {
    text: Vec<u8>,
    has_nl: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HunkOp {
    Context,
    Delete,
    Insert,
}

#[derive(Clone)]
struct HunkLine {
    op: HunkOp,
    text: Vec<u8>,
    has_nl: bool,
}

#[derive(Clone)]
struct Hunk {
    old_start: usize,
    old_count: usize,
    new_start: usize,
    new_count: usize,
    func_ctx: Vec<u8>,
    lines: Vec<HunkLine>,
    had_crlf: bool,
}

impl Hunk {
    fn reversed(&self) -> Self {
        let lines = self
            .lines
            .iter()
            .map(|l| HunkLine {
                op: match l.op {
                    HunkOp::Context => HunkOp::Context,
                    HunkOp::Delete => HunkOp::Insert,
                    HunkOp::Insert => HunkOp::Delete,
                },
                text: l.text.clone(),
                has_nl: l.has_nl,
            })
            .collect();
        Self {
            old_start: self.new_start,
            old_count: self.new_count,
            new_start: self.old_start,
            new_count: self.old_count,
            func_ctx: self.func_ctx.clone(),
            lines,
            had_crlf: self.had_crlf,
        }
    }

    fn without_cr(&self) -> Self {
        let lines = self
            .lines
            .iter()
            .map(|l| {
                let text = l.text.strip_suffix(b"\r").unwrap_or(&l.text).to_vec();
                HunkLine {
                    op: l.op,
                    text,
                    has_nl: l.has_nl,
                }
            })
            .collect();
        Self {
            old_start: self.old_start,
            old_count: self.old_count,
            new_start: self.new_start,
            new_count: self.new_count,
            func_ctx: self.func_ctx.clone(),
            lines,
            had_crlf: false,
        }
    }
}

#[derive(Default)]
struct FilePatch {
    old_name: Option<Vec<u8>>,
    new_name: Option<Vec<u8>>,
    index_name: Option<Vec<u8>>,
    git_old: Option<Vec<u8>>,
    git_new: Option<Vec<u8>>,
    rename_from: Option<Vec<u8>>,
    rename_to: Option<Vec<u8>>,
    copy_from: Option<Vec<u8>>,
    copy_to: Option<Vec<u8>>,
    is_new_file: bool,
    is_deleted_file: bool,
    new_mode: Option<u32>,
    hunks: Vec<Hunk>,
}

fn emit_fatal(sys: &mut dyn Sys, prog: &[u8], body: &[u8]) -> i32 {
    let mut msg = Vec::with_capacity(prog.len() + body.len() + 9);
    push_bytes!(msg, prog, b": **** ", body, b'\n');
    emit_stderr(sys, &msg);
    2
}

fn emit_fatal_errno(sys: &mut dyn Sys, prog: &[u8], prefix: &[u8], path: &[u8], err: i32, loc: LocaleKind) -> i32 {
    let mut body = Vec::new();
    let qp = quote_with_style(path, QuotingStyle::Shell, loc);
    push_bytes!(body, prefix, b' ', &qp);
    append_strerror(&mut body, err);
    emit_fatal(sys, prog, &body)
}

fn parse_usize_bytes(s: &[u8]) -> Option<usize> {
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
    Some(val)
}

fn parse_octal_mode(s: &[u8]) -> Option<u32> {
    let trimmed = trim_ascii_ws(s);
    if trimmed.is_empty() {
        return None;
    }
    let mut val = 0u32;
    for &b in trimmed {
        if !(b'0'..=b'7').contains(&b) {
            return None;
        }
        val = val.checked_mul(8)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(val & 0o7777)
}

fn trim_ascii_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if matches!(b, b' ' | b'\t' | b'\r') {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if matches!(b, b' ' | b'\t' | b'\r') {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn unquote_header_path(raw: &[u8]) -> Vec<u8> {
    let s = trim_ascii_ws(raw);
    if s.starts_with(b"\"") {
        let mut out = Vec::new();
        let mut i = 1usize;
        while i < s.len() && s[i] != b'"' {
            if s[i] == b'\\' && i + 1 < s.len() {
                i += 1;
                match s[i] {
                    b'n' => out.push(b'\n'),
                    b't' => out.push(b'\t'),
                    b'r' => out.push(b'\r'),
                    b'\\' => out.push(b'\\'),
                    b'"' => out.push(b'"'),
                    d if (b'0'..=b'7').contains(&d) => {
                        let mut v = d - b'0';
                        let mut cnt = 1;
                        while cnt < 3 && i + 1 < s.len() && (b'0'..=b'7').contains(&s[i + 1]) {
                            i += 1;
                            v = v.wrapping_mul(8).wrapping_add(s[i] - b'0');
                            cnt += 1;
                        }
                        out.push(v);
                    }
                    other => out.push(other),
                }
            } else {
                out.push(s[i]);
            }
            i += 1;
        }
        return out;
    }
    let end = s
        .iter()
        .position(|&b| b == b'\t')
        .unwrap_or_else(|| {
            // Also strip trailing timestamp separated by two spaces if unquoted, or stop at whitespace if no spaces in path
            s.iter().position(|&b| b == b' ' || b == b'\r').unwrap_or(s.len())
        });
    s[..end].to_vec()
}

fn parse_git_diff_names(rest: &[u8]) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    let s = trim_ascii_ws(rest);
    if s.starts_with(b"\"") {
        let a = unquote_header_path(s);
        // find closing quote of first arg
        let mut i = 1usize;
        while i < s.len() && s[i] != b'"' {
            if s[i] == b'\\' {
                i += 1;
            }
            i += 1;
        }
        let rem = if i + 1 < s.len() { trim_ascii_ws(&s[i + 1..]) } else { &[] };
        let b = if rem.is_empty() { None } else { Some(unquote_header_path(rem)) };
        return (Some(a), b);
    }
    let parts: Vec<&[u8]> = s.split(|&b| b == b' ').filter(|p| !p.is_empty()).collect();
    if parts.len() == 2 {
        (Some(parts[0].to_vec()), Some(parts[1].to_vec()))
    } else if parts.len() >= 2 {
        let mid = parts.len() / 2;
        let a = parts[..mid].join(&b' ');
        let b = parts[mid..].join(&b' ');
        (Some(a), Some(b))
    } else {
        (None, None)
    }
}

fn strip_path_components(path: &[u8], strip: Option<usize>) -> Option<Vec<u8>> {
    if path == b"/dev/null" {
        return None;
    }
    match strip {
        None => {
            let base = match path.iter().rposition(|&b| b == b'/') {
                Some(idx) => &path[idx + 1..],
                None => path,
            };
            if base.is_empty() { None } else { Some(base.to_vec()) }
        }
        Some(0) => {
            if path.is_empty() { None } else { Some(path.to_vec()) }
        }
        Some(n) => {
            let mut idx = 0usize;
            let mut stripped = 0usize;
            while idx < path.len() && stripped < n {
                if let Some(rel) = path[idx..].iter().position(|&b| b == b'/') {
                    idx += rel;
                    while idx < path.len() && path[idx] == b'/' {
                        idx += 1;
                    }
                    stripped += 1;
                } else {
                    return None;
                }
            }
            if stripped < n || idx >= path.len() {
                None
            } else {
                Some(path[idx..].to_vec())
            }
        }
    }
}

struct RawLines<'a> {
    lines: Vec<(&'a [u8], bool)>,
}

impl<'a> RawLines<'a> {
    fn from_bytes(data: &'a [u8]) -> Self {
        if data.is_empty() {
            return Self { lines: Vec::new() };
        }
        let mut lines = Vec::new();
        let mut start = 0usize;
        for (i, &b) in data.iter().enumerate() {
            if b == b'\n' {
                lines.push((&data[start..i], true));
                start = i + 1;
            }
        }
        if start < data.len() {
            lines.push((&data[start..], false));
        }
        Self { lines }
    }
}

fn is_no_newline_marker(line: &[u8]) -> bool {
    line.starts_with(b"\\ ")
}

fn parse_range_pair(spec: &[u8]) -> Option<(usize, usize)> {
    if let Some(comma) = spec.iter().position(|&b| b == b',') {
        let s = parse_usize_bytes(&spec[..comma])?;
        let c = parse_usize_bytes(&spec[comma + 1..])?;
        Some((s, c))
    } else {
        let s = parse_usize_bytes(spec)?;
        Some((s, 1))
    }
}

fn parse_unified_header(line: &[u8]) -> Option<(usize, usize, usize, usize, Vec<u8>)> {
    let rest = line.strip_prefix(b"@@ -")?;
    let sp = rest.iter().position(|&b| b == b' ')?;
    let (old_s, old_c) = parse_range_pair(&rest[..sp])?;
    let after_old = rest[sp + 1..].strip_prefix(b"+")?;
    let end_at = after_old.windows(3).position(|w| w == b" @@")?;
    let (new_s, new_c) = parse_range_pair(&after_old[..end_at])?;
    let tail = after_old[end_at + 3..].strip_suffix(b"\r").unwrap_or(&after_old[end_at + 3..]);
    let func = tail.strip_prefix(b" ").unwrap_or(tail).to_vec();
    Some((old_s, old_c, new_s, new_c, func))
}

fn parse_context_range_hdr<'a>(line: &'a [u8], marker: &[u8]) -> Option<(usize, usize)> {
    let inner = line.strip_suffix(b"\r").unwrap_or(line);
    let s = inner.strip_prefix(marker)?.strip_suffix(b" ****").or_else(|| inner.strip_prefix(marker)?.strip_suffix(b" ----"))?;
    let s = trim_ascii_ws(s);
    if let Some(comma) = s.iter().position(|&b| b == b',') {
        let a = parse_usize_bytes(&s[..comma])?;
        let b = parse_usize_bytes(&s[comma + 1..])?;
        if b < a {
            return Some((a, 0));
        }
        Some((a, b - a + 1))
    } else {
        let a = parse_usize_bytes(s)?;
        Some((a, if a == 0 { 0 } else { 1 }))
    }
}

fn parse_normal_cmd(line: &[u8]) -> Option<(usize, usize, u8, usize, usize, bool)> {
    let had_cr = line.ends_with(b"\r");
    let clean = line.strip_suffix(b"\r").unwrap_or(line);
    let op_pos = clean.iter().position(|&b| matches!(b, b'a' | b'c' | b'd'))?;
    let op = clean[op_pos];
    let parse_norm_rng = |s: &[u8]| -> Option<(usize, usize)> {
        if let Some(c) = s.iter().position(|&b| b == b',') {
            let a = parse_usize_bytes(&s[..c])?;
            let b = parse_usize_bytes(&s[c + 1..])?;
            if b < a {
                return None;
            }
            Some((a, b - a + 1))
        } else {
            let a = parse_usize_bytes(s)?;
            Some((a, 1))
        }
    };
    let (mut os, mut oc) = parse_norm_rng(&clean[..op_pos])?;
    let (mut ns, mut nc) = parse_norm_rng(&clean[op_pos + 1..])?;
    if op == b'a' {
        oc = 0;
        os = os.saturating_add(1);
    } else if op == b'd' {
        nc = 0;
        ns = ns.saturating_add(1);
    }
    Some((os, oc, op, ns, nc, had_cr))
}

fn parse_unified_hunk(
    raw: &RawLines<'_>,
    idx: &mut usize,
    budget: &mut ResourceBudget,
) -> Result<Option<Hunk>, i32> {
    let (hdr_line, _) = raw.lines[*idx];
    let Some((old_start, old_count, new_start, new_count, func_ctx)) =
        parse_unified_header(hdr_line)
    else {
        return Ok(None);
    };
    if budget.record_entry().is_err() {
        return Err(EFBIG);
    }
    *idx += 1;
    let mut lines: Vec<HunkLine> = Vec::new();
    let mut rem_old = old_count;
    let mut rem_new = new_count;
    let mut had_crlf = false;

    while *idx < raw.lines.len() && (rem_old > 0 || rem_new > 0) {
        let (l, has_nl) = raw.lines[*idx];
        if is_no_newline_marker(l) {
            if let Some(prev) = lines.last_mut() {
                prev.text = prev.text.strip_suffix(b"\r").unwrap_or(&prev.text).to_vec();
                prev.has_nl = false;
            }
            *idx += 1;
            continue;
        }
        let (tag, body) = if l.is_empty() {
            (b' ', &b""[..])
        } else {
            (l[0], &l[1..])
        };
        if has_nl && body.ends_with(b"\r") {
            had_crlf = true;
        }
        match tag {
            b' ' if rem_old > 0 && rem_new > 0 => {
                lines.push(HunkLine { op: HunkOp::Context, text: body.to_vec(), has_nl });
                rem_old -= 1;
                rem_new -= 1;
                *idx += 1;
            }
            b'-' if rem_old > 0 => {
                lines.push(HunkLine { op: HunkOp::Delete, text: body.to_vec(), has_nl });
                rem_old -= 1;
                *idx += 1;
            }
            b'+' if rem_new > 0 => {
                lines.push(HunkLine { op: HunkOp::Insert, text: body.to_vec(), has_nl });
                rem_new -= 1;
                *idx += 1;
            }
            _ => return Ok(None),
        }
    }
    if *idx < raw.lines.len() && is_no_newline_marker(raw.lines[*idx].0) {
        if let Some(prev) = lines.last_mut() {
            prev.text = prev.text.strip_suffix(b"\r").unwrap_or(&prev.text).to_vec();
            prev.has_nl = false;
        }
        *idx += 1;
    }
    if rem_old != 0 || rem_new != 0 {
        return Ok(None);
    }
    Ok(Some(Hunk {
        old_start,
        old_count,
        new_start,
        new_count,
        func_ctx,
        lines,
        had_crlf,
    }))
}

fn parse_context_hunk(
    raw: &RawLines<'_>,
    idx: &mut usize,
    budget: &mut ResourceBudget,
) -> Result<Option<Hunk>, i32> {
    let (sep_line, _) = raw.lines[*idx];
    let sep_clean = sep_line.strip_suffix(b"\r").unwrap_or(sep_line);
    if !sep_clean.starts_with(b"***************") {
        return Ok(None);
    }
    let func_tail = &sep_clean[15..];
    let func_ctx = func_tail.strip_prefix(b" ").unwrap_or(func_tail).to_vec();
    if *idx + 1 >= raw.lines.len() {
        return Ok(None);
    }
    let Some((old_start, old_count)) = parse_context_range_hdr(raw.lines[*idx + 1].0, b"*** ")
    else {
        return Ok(None);
    };
    if budget.record_entry().is_err() {
        return Err(EFBIG);
    }
    *idx += 2;

    let mut old_part: Vec<(u8, Vec<u8>, bool)> = Vec::new();
    let mut had_crlf = false;
    while *idx < raw.lines.len() && old_part.len() < old_count {
        let (l, has_nl) = raw.lines[*idx];
        if l.starts_with(b"--- ") && parse_context_range_hdr(l, b"--- ").is_some() {
            break;
        }
        if is_no_newline_marker(l) {
            if let Some(last) = old_part.last_mut() {
                last.1 = last.1.strip_suffix(b"\r").unwrap_or(&last.1).to_vec();
                last.2 = false;
            }
            *idx += 1;
            continue;
        }
        if l.len() >= 2 && matches!(l[0], b' ' | b'-' | b'!') && l[1] == b' ' {
            if has_nl && l[2..].ends_with(b"\r") {
                had_crlf = true;
            }
            old_part.push((l[0], l[2..].to_vec(), has_nl));
            *idx += 1;
        } else if l == b" " || l.is_empty() {
            old_part.push((b' ', Vec::new(), has_nl));
            *idx += 1;
        } else {
            break;
        }
    }
    if *idx < raw.lines.len() && is_no_newline_marker(raw.lines[*idx].0) {
        if let Some(last) = old_part.last_mut() {
            last.1 = last.1.strip_suffix(b"\r").unwrap_or(&last.1).to_vec();
            last.2 = false;
        }
        *idx += 1;
    }

    if *idx >= raw.lines.len() {
        return Ok(None);
    }
    let Some((new_start, new_count)) = parse_context_range_hdr(raw.lines[*idx].0, b"--- ") else {
        return Ok(None);
    };
    *idx += 1;

    let mut new_part: Vec<(u8, Vec<u8>, bool)> = Vec::new();
    while *idx < raw.lines.len() && new_part.len() < new_count {
        let (l, has_nl) = raw.lines[*idx];
        if l.starts_with(b"***************") || l.starts_with(b"*** ") || l.starts_with(b"diff ") || l.starts_with(b"Index: ") {
            break;
        }
        if is_no_newline_marker(l) {
            if let Some(last) = new_part.last_mut() {
                last.1 = last.1.strip_suffix(b"\r").unwrap_or(&last.1).to_vec();
                last.2 = false;
            }
            *idx += 1;
            continue;
        }
        if l.len() >= 2 && matches!(l[0], b' ' | b'+' | b'!') && l[1] == b' ' {
            if has_nl && l[2..].ends_with(b"\r") {
                had_crlf = true;
            }
            new_part.push((l[0], l[2..].to_vec(), has_nl));
            *idx += 1;
        } else if l == b" " || l.is_empty() {
            new_part.push((b' ', Vec::new(), has_nl));
            *idx += 1;
        } else {
            break;
        }
    }
    if *idx < raw.lines.len() && is_no_newline_marker(raw.lines[*idx].0) {
        if let Some(last) = new_part.last_mut() {
            last.1 = last.1.strip_suffix(b"\r").unwrap_or(&last.1).to_vec();
            last.2 = false;
        }
        *idx += 1;
    }

    // Reconstruct omitted half when pure add or pure delete
    if old_part.is_empty() && old_count > 0 {
        for &(tag, ref txt, nl) in &new_part {
            if tag == b' ' {
                old_part.push((b' ', txt.clone(), nl));
            }
        }
    }
    if new_part.is_empty() && new_count > 0 {
        for &(tag, ref txt, nl) in &old_part {
            if tag == b' ' {
                new_part.push((b' ', txt.clone(), nl));
            }
        }
    }

    let mut lines = Vec::new();
    let mut oi = 0usize;
    let mut ni = 0usize;
    while oi < old_part.len() || ni < new_part.len() {
        while ni < new_part.len() && new_part[ni].0 == b'+' {
            lines.push(HunkLine {
                op: HunkOp::Insert,
                text: new_part[ni].1.clone(),
                has_nl: new_part[ni].2,
            });
            ni += 1;
        }
        while oi < old_part.len() && old_part[oi].0 == b'-' {
            lines.push(HunkLine {
                op: HunkOp::Delete,
                text: old_part[oi].1.clone(),
                has_nl: old_part[oi].2,
            });
            oi += 1;
        }
        if (oi < old_part.len() && old_part[oi].0 == b'!')
            || (ni < new_part.len() && new_part[ni].0 == b'!')
        {
            while oi < old_part.len() && old_part[oi].0 == b'!' {
                lines.push(HunkLine {
                    op: HunkOp::Delete,
                    text: old_part[oi].1.clone(),
                    has_nl: old_part[oi].2,
                });
                oi += 1;
            }
            while ni < new_part.len() && new_part[ni].0 == b'!' {
                lines.push(HunkLine {
                    op: HunkOp::Insert,
                    text: new_part[ni].1.clone(),
                    has_nl: new_part[ni].2,
                });
                ni += 1;
            }
            continue;
        }
        if oi < old_part.len() && ni < new_part.len() && old_part[oi].0 == b' ' && new_part[ni].0 == b' ' {
            lines.push(HunkLine {
                op: HunkOp::Context,
                text: old_part[oi].1.clone(),
                has_nl: old_part[oi].2,
            });
            oi += 1;
            ni += 1;
        } else if oi < old_part.len() {
            lines.push(HunkLine {
                op: if old_part[oi].0 == b' ' { HunkOp::Context } else { HunkOp::Delete },
                text: old_part[oi].1.clone(),
                has_nl: old_part[oi].2,
            });
            oi += 1;
        } else if ni < new_part.len() {
            lines.push(HunkLine {
                op: if new_part[ni].0 == b' ' { HunkOp::Context } else { HunkOp::Insert },
                text: new_part[ni].1.clone(),
                has_nl: new_part[ni].2,
            });
            ni += 1;
        }
    }

    Ok(Some(Hunk {
        old_start,
        old_count,
        new_start,
        new_count,
        func_ctx,
        lines,
        had_crlf,
    }))
}

fn parse_normal_hunk(
    raw: &RawLines<'_>,
    idx: &mut usize,
    budget: &mut ResourceBudget,
) -> Result<Option<Hunk>, i32> {
    let Some((old_start, old_count, op, new_start, new_count, hdr_cr)) =
        parse_normal_cmd(raw.lines[*idx].0)
    else {
        return Ok(None);
    };
    let mut probe = *idx + 1;
    let mut lines = Vec::new();
    let mut had_crlf = hdr_cr;

    for _ in 0..old_count {
        if probe >= raw.lines.len() {
            return Ok(None);
        }
        let (l, has_nl) = raw.lines[probe];
        let Some(body) = l.strip_prefix(b"< ").or_else(|| if l == b"<" { Some(&b""[..]) } else { None }) else {
            return Ok(None);
        };
        if has_nl && body.ends_with(b"\r") {
            had_crlf = true;
        }
        lines.push(HunkLine { op: HunkOp::Delete, text: body.to_vec(), has_nl });
        probe += 1;
        if probe < raw.lines.len() && is_no_newline_marker(raw.lines[probe].0) {
            if let Some(prev) = lines.last_mut() {
                prev.text = prev.text.strip_suffix(b"\r").unwrap_or(&prev.text).to_vec();
                prev.has_nl = false;
            }
            probe += 1;
        }
    }
    if op == b'c' {
        if probe >= raw.lines.len() {
            *idx = probe;
            return Ok(None);
        }
        let sep = raw.lines[probe].0.strip_suffix(b"\r").unwrap_or(raw.lines[probe].0);
        if sep != b"---" {
            *idx = probe.saturating_sub(1);
            return Ok(None);
        }
        probe += 1;
    }
    for _ in 0..new_count {
        if probe >= raw.lines.len() {
            *idx = probe.saturating_sub(1);
            return Ok(None);
        }
        let (l, has_nl) = raw.lines[probe];
        let Some(body) = l.strip_prefix(b"> ").or_else(|| if l == b">" { Some(&b""[..]) } else { None }) else {
            *idx = probe.saturating_sub(1);
            return Ok(None);
        };
        if has_nl && body.ends_with(b"\r") {
            had_crlf = true;
        }
        lines.push(HunkLine { op: HunkOp::Insert, text: body.to_vec(), has_nl });
        probe += 1;
        if probe < raw.lines.len() && is_no_newline_marker(raw.lines[probe].0) {
            if let Some(prev) = lines.last_mut() {
                prev.text = prev.text.strip_suffix(b"\r").unwrap_or(&prev.text).to_vec();
                prev.has_nl = false;
            }
            probe += 1;
        }
    }

    if budget.record_entry().is_err() {
        return Err(EFBIG);
    }
    *idx = probe;
    Ok(Some(Hunk {
        old_start,
        old_count,
        new_start,
        new_count,
        func_ctx: Vec::new(),
        lines,
        had_crlf,
    }))
}

fn parse_patch_stream(
    patch_bytes: &[u8],
    forced: ForcedFormat,
    budget: &mut ResourceBudget,
) -> Result<Vec<FilePatch>, i32> {
    let raw = RawLines::from_bytes(patch_bytes);
    let mut patches: Vec<FilePatch> = Vec::new();
    let mut cur = FilePatch::default();
    let mut has_meta_or_hunks = false;

    let flush_cur = |patches: &mut Vec<FilePatch>, cur: &mut FilePatch, has: &mut bool, budget: &mut ResourceBudget| -> Result<(), i32> {
        if *has
            && (!cur.hunks.is_empty()
                || cur.rename_to.is_some()
                || cur.copy_to.is_some()
                || cur.is_new_file
                || cur.is_deleted_file
                || cur.new_mode.is_some())
        {
            if budget.record_entry().is_err() {
                return Err(EFBIG);
            }
            patches.push(core::mem::take(cur));
        } else {
            *cur = FilePatch::default();
        }
        *has = false;
        Ok(())
    };

    let mut i = 0usize;
    while i < raw.lines.len() {
        let line = raw.lines[i].0;
        let clean = line.strip_suffix(b"\r").unwrap_or(line);

        if let Some(rest) = clean.strip_prefix(b"diff --git ") {
            flush_cur(&mut patches, &mut cur, &mut has_meta_or_hunks, budget)?;
            let (ga, gb) = parse_git_diff_names(rest);
            cur.git_old = ga;
            cur.git_new = gb;
            has_meta_or_hunks = true;
            i += 1;
            while i < raw.lines.len() {
                let gl = raw.lines[i].0.strip_suffix(b"\r").unwrap_or(raw.lines[i].0);
                if let Some(rf) = gl.strip_prefix(b"rename from ") {
                    cur.rename_from = Some(unquote_header_path(rf));
                    i += 1;
                } else if let Some(rt) = gl.strip_prefix(b"rename to ") {
                    cur.rename_to = Some(unquote_header_path(rt));
                    i += 1;
                } else if let Some(cf) = gl.strip_prefix(b"copy from ") {
                    cur.copy_from = Some(unquote_header_path(cf));
                    i += 1;
                } else if let Some(ct) = gl.strip_prefix(b"copy to ") {
                    cur.copy_to = Some(unquote_header_path(ct));
                    i += 1;
                } else if let Some(m) = gl.strip_prefix(b"new file mode ") {
                    cur.is_new_file = true;
                    cur.new_mode = parse_octal_mode(m);
                    i += 1;
                } else if gl.starts_with(b"deleted file mode ") {
                    cur.is_deleted_file = true;
                    i += 1;
                } else if let Some(m) = gl.strip_prefix(b"new mode ") {
                    cur.new_mode = parse_octal_mode(m);
                    i += 1;
                } else if gl.starts_with(b"old mode ")
                    || gl.starts_with(b"index ")
                    || gl.starts_with(b"similarity index ")
                    || gl.starts_with(b"dissimilarity index ")
                {
                    i += 1;
                } else {
                    break;
                }
            }
            continue;
        }

        if let Some(idx_rest) = clean.strip_prefix(b"Index: ") {
            if !cur.hunks.is_empty() {
                flush_cur(&mut patches, &mut cur, &mut has_meta_or_hunks, budget)?;
            }
            cur.index_name = Some(unquote_header_path(idx_rest));
            has_meta_or_hunks = true;
            i += 1;
            continue;
        }

        // Unified file header: `--- old` followed by `+++ new`
        if matches!(forced, ForcedFormat::Auto | ForcedFormat::Unified)
            && clean.starts_with(b"--- ")
            && i + 1 < raw.lines.len()
            && raw.lines[i + 1].0.starts_with(b"+++ ")
        {
            if !cur.hunks.is_empty() {
                flush_cur(&mut patches, &mut cur, &mut has_meta_or_hunks, budget)?;
            }
            let old_p = unquote_header_path(&clean[4..]);
            let new_l = raw.lines[i + 1].0.strip_suffix(b"\r").unwrap_or(raw.lines[i + 1].0);
            let new_p = unquote_header_path(&new_l[4..]);
            if old_p == b"/dev/null" {
                cur.is_new_file = true;
            }
            if new_p == b"/dev/null" {
                cur.is_deleted_file = true;
            }
            cur.old_name = Some(old_p);
            cur.new_name = Some(new_p);
            has_meta_or_hunks = true;
            i += 2;
            while i < raw.lines.len() && raw.lines[i].0.starts_with(b"@@ -") {
                if let Some(h) = parse_unified_hunk(&raw, &mut i, budget)? {
                    cur.hunks.push(h);
                } else {
                    break;
                }
            }
            continue;
        }

        // Context file header: `*** old` followed by `--- new`
        if matches!(forced, ForcedFormat::Auto | ForcedFormat::Context)
            && clean.starts_with(b"*** ")
            && !clean.ends_with(b" ****")
            && i + 1 < raw.lines.len()
            && raw.lines[i + 1].0.starts_with(b"--- ")
            && !raw.lines[i + 1].0.strip_suffix(b"\r").unwrap_or(raw.lines[i + 1].0).ends_with(b" ----")
        {
            if !cur.hunks.is_empty() {
                flush_cur(&mut patches, &mut cur, &mut has_meta_or_hunks, budget)?;
            }
            let old_p = unquote_header_path(&clean[4..]);
            let new_l = raw.lines[i + 1].0.strip_suffix(b"\r").unwrap_or(raw.lines[i + 1].0);
            let new_p = unquote_header_path(&new_l[4..]);
            if old_p == b"/dev/null" {
                cur.is_new_file = true;
            }
            if new_p == b"/dev/null" {
                cur.is_deleted_file = true;
            }
            cur.old_name = Some(old_p);
            cur.new_name = Some(new_p);
            has_meta_or_hunks = true;
            i += 2;
            while i < raw.lines.len() && raw.lines[i].0.starts_with(b"***************") {
                if let Some(h) = parse_context_hunk(&raw, &mut i, budget)? {
                    cur.hunks.push(h);
                } else {
                    break;
                }
            }
            continue;
        }

        // Headerless unified hunk
        if matches!(forced, ForcedFormat::Auto | ForcedFormat::Unified) && clean.starts_with(b"@@ -") {
            if let Some(h) = parse_unified_hunk(&raw, &mut i, budget)? {
                cur.hunks.push(h);
                has_meta_or_hunks = true;
                continue;
            }
        }

        // Headerless context hunk
        if matches!(forced, ForcedFormat::Auto | ForcedFormat::Context)
            && clean.starts_with(b"***************")
        {
            if let Some(h) = parse_context_hunk(&raw, &mut i, budget)? {
                cur.hunks.push(h);
                has_meta_or_hunks = true;
                continue;
            }
        }

        // Normal hunk
        if matches!(forced, ForcedFormat::Auto | ForcedFormat::Normal) {
            if let Some(h) = parse_normal_hunk(&raw, &mut i, budget)? {
                cur.hunks.push(h);
                has_meta_or_hunks = true;
                continue;
            }
        }

        i += 1;
    }

    flush_cur(&mut patches, &mut cur, &mut has_meta_or_hunks, budget)?;
    Ok(patches)
}

fn lines_equal(a: &PatchLine, b_text: &[u8], b_nl: bool, ignore_ws: bool) -> bool {
    if !ignore_ws {
        return a.text.as_slice() == b_text && a.has_nl == b_nl;
    }
    let norm = |s: &[u8]| -> Vec<u8> {
        let mut out = Vec::new();
        let mut in_ws = true;
        for &ch in s {
            if matches!(ch, b' ' | b'\t' | b'\r') {
                if !in_ws {
                    out.push(b' ');
                    in_ws = true;
                }
            } else {
                out.push(ch);
                in_ws = false;
            }
        }
        if out.last() == Some(&b' ') {
            out.pop();
        }
        out
    };
    norm(&a.text) == norm(b_text)
}

fn hunk_old_pattern(h: &Hunk) -> Vec<(usize, &HunkLine)> {
    h.lines
        .iter()
        .enumerate()
        .filter(|(_, l)| matches!(l.op, HunkOp::Context | HunkOp::Delete))
        .collect()
}

struct MatchPos {
    pos: usize,
    fuzz: usize,
    trim_lead: usize,
    trim_trail: usize,
}

fn find_hunk_match(
    file_lines: &[PatchLine],
    h: &Hunk,
    min_pos: usize,
    offset: isize,
    max_fuzz: usize,
    ignore_ws: bool,
) -> Option<MatchPos> {
    let old_pat = hunk_old_pattern(h);
    let mut lead_ctx = 0usize;
    while lead_ctx < h.lines.len() && h.lines[lead_ctx].op == HunkOp::Context {
        lead_ctx += 1;
    }
    let mut trail_ctx = 0usize;
    while trail_ctx < h.lines.len().saturating_sub(lead_ctx)
        && h.lines[h.lines.len() - 1 - trail_ctx].op == HunkOp::Context
    {
        trail_ctx += 1;
    }

    let base_idx = if h.old_start == 0 {
        0isize
    } else {
        (h.old_start as isize - 1).saturating_add(offset)
    };
    let expected = base_idx.clamp(min_pos as isize, file_lines.len() as isize) as usize;

    let max_f = max_fuzz.min(lead_ctx.max(trail_ctx));
    for fuzz in 0..=max_f {
        let tl = fuzz.min(lead_ctx);
        let tt = fuzz.min(trail_ctx);
        if tl + tt > old_pat.len() {
            continue;
        }
        // Keep at least one anchor line if the hunk originally had any old lines
        if !old_pat.is_empty() && tl + tt == old_pat.len() {
            continue;
        }
        let sub = &old_pat[tl..old_pat.len() - tt];
        let pat_len = sub.len();
        if pat_len > file_lines.len().saturating_sub(min_pos) {
            continue;
        }
        let adj_expected = expected.saturating_add(tl).min(file_lines.len().saturating_sub(pat_len)).max(min_pos);
        let max_start = file_lines.len() - pat_len;
        let max_delta = adj_expected.saturating_sub(min_pos).max(max_start.saturating_sub(adj_expected));

        for delta in 0..=max_delta {
            let candidates: [Option<usize>; 2] = if delta == 0 {
                [Some(adj_expected), None]
            } else {
                [
                    adj_expected.checked_sub(delta).filter(|&p| p >= min_pos),
                    adj_expected.checked_add(delta).filter(|&p| p <= max_start),
                ]
            };
            for cand in candidates.into_iter().flatten() {
                if pat_len == 0 {
                    return Some(MatchPos {
                        pos: cand,
                        fuzz,
                        trim_lead: tl,
                        trim_trail: tt,
                    });
                }
                let ok = sub
                    .iter()
                    .enumerate()
                    .all(|(k, (_, hl))| lines_equal(&file_lines[cand + k], &hl.text, hl.has_nl, ignore_ws));
                if ok {
                    return Some(MatchPos {
                        pos: cand,
                        fuzz,
                        trim_lead: tl,
                        trim_trail: tt,
                    });
                }
            }
        }
    }
    None
}

fn apply_matched_hunk(file_lines: &mut Vec<PatchLine>, h: &Hunk, m: &MatchPos) -> usize {
    // Identify slice of `h.lines` excluding `trim_lead` leading context and `trim_trail` trailing context
    let mut start_hi = 0usize;
    let mut lead_rem = m.trim_lead;
    while lead_rem > 0 && start_hi < h.lines.len() {
        if h.lines[start_hi].op == HunkOp::Context {
            lead_rem -= 1;
        }
        start_hi += 1;
    }
    let mut end_hi = h.lines.len();
    let mut trail_rem = m.trim_trail;
    while trail_rem > 0 && end_hi > start_hi {
        end_hi -= 1;
        if h.lines[end_hi].op == HunkOp::Context {
            trail_rem -= 1;
        }
    }

    let mut old_span = 0usize;
    let mut replacement: Vec<PatchLine> = Vec::new();
    let mut fi = m.pos;
    for hl in &h.lines[start_hi..end_hi] {
        match hl.op {
            HunkOp::Context => {
                // Preserve existing file line text on whitespace-insensitive context match
                if fi < file_lines.len() {
                    replacement.push(file_lines[fi].clone());
                } else {
                    replacement.push(PatchLine { text: hl.text.clone(), has_nl: hl.has_nl });
                }
                fi += 1;
                old_span += 1;
            }
            HunkOp::Delete => {
                fi += 1;
                old_span += 1;
            }
            HunkOp::Insert => {
                replacement.push(PatchLine { text: hl.text.clone(), has_nl: hl.has_nl });
            }
        }
    }
    let new_span = replacement.len();
    file_lines.splice(m.pos..m.pos + old_span, replacement);
    m.pos + new_span
}

fn apply_merge_conflict(
    file_lines: &mut Vec<PatchLine>,
    h: &Hunk,
    min_pos: usize,
    offset: isize,
    style: MergeStyle,
    ignore_ws: bool,
) -> (usize, bool) {
    // Check if hunk is already applied cleanly in reverse!
    let rev = h.reversed();
    if let Some(rm) = find_hunk_match(file_lines, &rev, min_pos, offset, 0, ignore_ws) {
        return (rm.pos + rev.old_count, true);
    }

    let old_lines: Vec<&HunkLine> = h
        .lines
        .iter()
        .filter(|l| matches!(l.op, HunkOp::Context | HunkOp::Delete))
        .collect();
    let new_lines: Vec<&HunkLine> = h
        .lines
        .iter()
        .filter(|l| matches!(l.op, HunkOp::Context | HunkOp::Insert))
        .collect();

    let win_start = if h.old_start == 0 {
        min_pos
    } else {
        ((h.old_start as isize - 1 + offset).max(min_pos as isize) as usize).min(file_lines.len())
    };
    let win_end = (win_start + old_lines.len().saturating_add(4)).min(file_lines.len());
    let local_win = &file_lines[win_start..win_end];

    // Align `old_lines` against `local_win` via `diff_by` to isolate minimal conflicting region
    let old_patch_lines: Vec<PatchLine> = old_lines
        .iter()
        .map(|ol| PatchLine {
            text: ol.text.clone(),
            has_nl: ol.has_nl,
        })
        .collect();
    let ops = diff_by(&old_patch_lines, local_win, |ol, fl| {
        lines_equal(fl, &ol.text, ol.has_nl, ignore_ws)
    });
    let mut prefix_eq = 0usize;
    for op in &ops {
        if matches!(op, DiffOp::Equal(_, _)) {
            prefix_eq += 1;
        } else {
            break;
        }
    }
    // Count leading context in `h.lines` so we never eat past actual patch edits
    let mut hunk_lead_ctx = 0usize;
    while hunk_lead_ctx < h.lines.len() && h.lines[hunk_lead_ctx].op == HunkOp::Context {
        hunk_lead_ctx += 1;
    }
    let mut hunk_trail_ctx = 0usize;
    while hunk_trail_ctx < h.lines.len().saturating_sub(hunk_lead_ctx)
        && h.lines[h.lines.len() - 1 - hunk_trail_ctx].op == HunkOp::Context
    {
        hunk_trail_ctx += 1;
    }
    let common_pre = prefix_eq.min(hunk_lead_ctx);

    let mut suffix_eq = 0usize;
    for op in ops.iter().rev() {
        if matches!(op, DiffOp::Equal(_, _)) {
            suffix_eq += 1;
        } else {
            break;
        }
    }
    let max_suf = hunk_trail_ctx
        .min(old_lines.len().saturating_sub(common_pre))
        .min(local_win.len().saturating_sub(common_pre));
    let common_suf = suffix_eq.min(max_suf);

    // Determine how many local lines belong to `local_win` before trailing anchor
    // Find where the first trailing anchor line matches in `local_win`
    let local_end_in_win = if common_suf > 0 {
        let trail_pat = &old_lines[old_lines.len() - common_suf..];
        let mut found = local_win.len();
        for pos in common_pre..=local_win.len().saturating_sub(common_suf) {
            if (0..common_suf).all(|k| lines_equal(&local_win[pos + k], &trail_pat[k].text, trail_pat[k].has_nl, ignore_ws)) {
                found = pos;
                break;
            }
        }
        found
    } else {
        local_win.len().min(old_lines.len())
    };

    let c_local_start = win_start + common_pre;
    let c_local_end = win_start + local_end_in_win;
    let c_orig = &old_lines[common_pre..old_lines.len().saturating_sub(common_suf)];
    let c_patch = &new_lines[common_pre..new_lines.len().saturating_sub(common_suf)];

    let mut merged: Vec<PatchLine> = Vec::new();
    merged.push(PatchLine { text: b"<<<<<<<".to_vec(), has_nl: true });
    for fl in &file_lines[c_local_start..c_local_end] {
        merged.push(fl.clone());
    }
    if style == MergeStyle::Diff3 {
        merged.push(PatchLine { text: b"|||||||".to_vec(), has_nl: true });
        for ol in c_orig {
            merged.push(PatchLine { text: ol.text.clone(), has_nl: ol.has_nl });
        }
    }
    merged.push(PatchLine { text: b"=======".to_vec(), has_nl: true });
    for nl in c_patch {
        merged.push(PatchLine { text: nl.text.clone(), has_nl: nl.has_nl });
    }
    merged.push(PatchLine { text: b">>>>>>>".to_vec(), has_nl: true });

    let next_pos = c_local_start + merged.len() + common_suf;
    file_lines.splice(c_local_start..c_local_end, merged);
    (next_pos.min(file_lines.len()), false)
}

fn format_unified_reject_hunk(out: &mut Vec<u8>, h: &Hunk) {
    let fmt_rng = |s: usize, c: usize| -> Vec<u8> {
        if c == 1 {
            format!("{s}").into_bytes()
        } else {
            format!("{s},{c}").into_bytes()
        }
    };
    push_bytes!(
        out,
        b"@@ -",
        &fmt_rng(h.old_start, h.old_count),
        b" +",
        &fmt_rng(h.new_start, h.new_count),
        b" @@"
    );
    if !h.func_ctx.is_empty() {
        push_bytes!(out, b' ', &h.func_ctx);
    }
    out.push(b'\n');
    for hl in &h.lines {
        let pfx = match hl.op {
            HunkOp::Context => b' ',
            HunkOp::Delete => b'-',
            HunkOp::Insert => b'+',
        };
        push_bytes!(out, pfx, &hl.text, b'\n');
        if !hl.has_nl {
            out.extend_from_slice(b"\\ No newline at end of file\n");
        }
    }
}

fn split_patch_lines(data: &[u8]) -> Vec<PatchLine> {
    if data.is_empty() {
        return Vec::new();
    }
    let (slices, has_trailing_nl) = split_lines_no_eol(data);
    slices
        .iter()
        .enumerate()
        .map(|(i, s)| PatchLine {
            text: s.to_vec(),
            has_nl: i + 1 < slices.len() || has_trailing_nl,
        })
        .collect()
}

fn serialize_patch_lines(lines: &[PatchLine], budget: &ResourceBudget) -> Result<Vec<u8>, i32> {
    let mut total = 0usize;
    for l in lines {
        total = total.saturating_add(l.text.len()).saturating_add(usize::from(l.has_nl));
        if (total as u64) > budget.max_item_bytes {
            return Err(EFBIG);
        }
    }
    let mut out = Vec::with_capacity(total);
    for l in lines {
        out.extend_from_slice(&l.text);
        if l.has_nl {
            out.push(b'\n');
        }
    }
    Ok(out)
}

fn read_confined_file(
    sys: &mut dyn Sys,
    path: &[u8],
    header_derived: bool,
    budget: &ResourceBudget,
) -> Result<(Option<Vec<u8>>, u32), i32> {
    if header_derived {
        validate_relative_beneath_path(path)?;
    }
    let fd = if header_derived {
        match open_beneath_nofollow(sys, AT_FDCWD, path, false, false, STRICT_BENEATH_FLAGS) {
            Ok(fd) => fd,
            Err(2) => return Ok((None, 0o644)),
            Err(e) => return Err(e),
        }
    } else {
        match sys.openat_flags(
            AT_FDCWD,
            path,
            0,
            rustbox_sys::DD_O_NOFOLLOW | rustbox_sys::DD_O_NONBLOCK,
            0,
            true,
            false,
        ) {
            Ok(fd) => fd,
            Err(2) => return Ok((None, 0o644)),
            Err(e) => return Err(e),
        }
    };
    let st = match sys.fstat_fd(fd) {
        Ok(s) => s,
        Err(e) => {
            let _ = sys.close_fd(fd);
            return Err(e);
        }
    };
    let fkind = st.mode & 0o170000;
    if fkind == 0o040000 {
        let _ = sys.close_fd(fd);
        return Err(EISDIR);
    }
    if fkind != 0o100000 && fkind != 0 {
        let _ = sys.close_fd(fd);
        return Err(22);
    }
    let mode = if (st.mode & 0o7777) != 0 { st.mode & 0o7777 } else { 0o644 };
    let mut buf = Vec::new();
    let mut chunk = [0u8; 16384];
    loop {
        match sys.read_fd(fd, &mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if (buf.len().saturating_add(n) as u64) > budget.max_item_bytes {
                    let _ = sys.close_fd(fd);
                    return Err(EFBIG);
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(4) => continue,
            Err(e) => {
                let _ = sys.close_fd(fd);
                return Err(e);
            }
        }
    }
    let _ = sys.close_fd(fd);
    Ok((Some(buf), mode))
}

fn open_parent_dir_for_write(
    sys: &mut dyn Sys,
    path: &[u8],
    header_derived: bool,
) -> Result<(i32, Vec<u8>), i32> {
    if header_derived {
        validate_relative_beneath_path(path)?;
    }
    let (parent, leaf) = split_parent_and_leaf(path)?;
    if leaf.is_empty() || leaf == b"." || leaf == b".." {
        return Err(EISDIR);
    }
    let dirfd = if header_derived {
        if parent == b"." {
            walk_open_beneath_dir(sys, AT_FDCWD, b".", None, false)?
        } else {
            walk_open_beneath_dir(sys, AT_FDCWD, parent, Some(0o755), false)?
        }
    } else {
        crate::net_fetch::open_explicit_parent_dir(sys, parent, true)?
    };

    // Fail closed if existing target leaf is a directory (F31), symlink, block device, or socket
    if let Ok(st) = sys.fstat_at(dirfd, leaf, false) {
        let kind = st.mode & 0o170000;
        if kind == 0o040000 {
            let _ = sys.close_fd(dirfd);
            return Err(EISDIR);
        }
        if kind == 0o120000 {
            let _ = sys.close_fd(dirfd);
            return Err(ELOOP);
        }
        if kind == 0o060000 || kind == 0o140000 {
            let _ = sys.close_fd(dirfd);
            return Err(22);
        }
    }
    Ok((dirfd, leaf.to_vec()))
}

fn write_confined_atomic(
    sys: &mut dyn Sys,
    path: &[u8],
    data: &[u8],
    mode: u32,
    header_derived: bool,
) -> Result<(), i32> {
    let (dirfd, leaf) = open_parent_dir_for_write(sys, path, header_derived)?;
    let existing_kind = sys.fstat_at(dirfd, &leaf, false).ok().map(|s| s.mode & 0o170000);
    if matches!(existing_kind, Some(0o020000 | 0o010000)) {
        if header_derived {
            let _ = sys.close_fd(dirfd);
            return Err(22);
        }
        let fd_res = sys.openat_flags(dirfd, &leaf, 1, rustbox_sys::DD_O_NOFOLLOW, 0, true, false);
        let _ = sys.close_fd(dirfd);
        let fd = fd_res?;
        let ok_kind = sys
            .fstat_fd(fd)
            .map(|s| matches!(s.mode & 0o170000, 0o020000 | 0o010000))
            .unwrap_or(false);
        if !ok_kind {
            let _ = sys.close_fd(fd);
            return Err(22);
        }
        let wres = if data.is_empty() { Ok(()) } else { sys.write_fd(fd, data) };
        let cres = sys.close_fd(fd);
        return wres.and(cres);
    }

    let (tfd, tname) = match create_temp_excl_in_dir(sys, dirfd, b".patch.tmp", mode) {
        Ok(pair) => pair,
        Err(e) => {
            let _ = sys.close_fd(dirfd);
            return Err(e);
        }
    };
    if let Err(e) = sys.write_fd(tfd, data) {
        let _ = sys.close_fd(tfd);
        let _ = sys.unlink_at(dirfd, &tname, false);
        let _ = sys.close_fd(dirfd);
        return Err(e);
    }
    let _ = sys.fchmod_fd(tfd, mode & 0o7777);
    let res = atomic_replace_in_dir(sys, dirfd, tfd, &tname, &leaf);
    let _ = sys.close_fd(dirfd);
    res
}

fn unlink_confined_file(sys: &mut dyn Sys, path: &[u8], header_derived: bool) -> Result<(), i32> {
    let (dirfd, leaf) = open_parent_dir_for_write(sys, path, header_derived)?;
    let res = match sys.unlink_at(dirfd, &leaf, false) {
        Ok(()) | Err(2) => Ok(()),
        Err(e) => Err(e),
    };
    let _ = sys.close_fd(dirfd);
    res
}

fn make_backup_path(
    target: &[u8],
    prefix: Option<&[u8]>,
    basename_prefix: Option<&[u8]>,
    suffix: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(pfx) = prefix {
        out.extend_from_slice(pfx);
    }
    if let Some(bpfx) = basename_prefix {
        match target.iter().rposition(|&b| b == b'/') {
            Some(pos) => {
                push_bytes!(out, &target[..=pos], bpfx, &target[pos + 1..]);
            }
            None => {
                push_bytes!(out, bpfx, target);
            }
        }
    } else {
        out.extend_from_slice(target);
    }
    out.extend_from_slice(suffix);
    out
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let loc = current_locale(sys);
    let mut posix = is_posixly_correct(sys);
    let mut strip: Option<usize> = None;
    let mut max_fuzz: usize = 2;
    let mut explicit_fuzz = false;
    let mut ignore_ws = false;
    let mut forced_fmt = ForcedFormat::Auto;
    let mut forward_only = false;
    let mut reverse = false;
    let mut patch_file: Option<Vec<u8>> = None;
    let mut output_file: Option<Vec<u8>> = None;
    let mut reject_file: Option<Vec<u8>> = None;
    let mut merge_style: Option<MergeStyle> = None;
    let mut remove_empty = false;
    let mut remove_empty_explicit = false;
    let mut backup = false;
    let mut backup_if_mismatch: Option<bool> = None;
    let mut backup_prefix: Option<Vec<u8>> = None;
    let mut basename_prefix: Option<Vec<u8>> = None;
    let mut backup_suffix: Vec<u8> = sys
        .env_var(b"SIMPLE_BACKUP_SUFFIX")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| b".orig".to_vec());
    let mut batch = false;
    let mut force = false;
    let mut quiet = false;
    let mut verbose = false;
    let mut dry_run = false;
    let mut binary = false;
    let mut chdir_to: Option<Vec<u8>> = None;

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &PATCH_SPECS,
        GetoptMode::Permute,
        posix,
        loc,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 2;
        }
    };

    for ev in parsed.events {
        match ev {
            OptEvent::Option { val, arg: Some(a) } if val == b'p' as i32 => {
                let Some(n) = parse_usize_bytes(a) else {
                    let mut body = b"strip count ".to_vec();
                    push_bytes!(body, a, b" is not a number");
                    return emit_fatal(sys, program_name, &body);
                };
                strip = Some(n);
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'F' as i32 => {
                let Some(n) = parse_usize_bytes(a) else {
                    let mut body = b"fuzz factor ".to_vec();
                    push_bytes!(body, a, b" is not a number");
                    return emit_fatal(sys, program_name, &body);
                };
                max_fuzz = n.min(64);
                explicit_fuzz = true;
            }
            OptEvent::Option { val, .. } if val == b'l' as i32 => ignore_ws = true,
            OptEvent::Option { val, .. } if val == b'c' as i32 => forced_fmt = ForcedFormat::Context,
            OptEvent::Option { val, .. } if val == b'n' as i32 => forced_fmt = ForcedFormat::Normal,
            OptEvent::Option { val, .. } if val == b'u' as i32 => forced_fmt = ForcedFormat::Unified,
            OptEvent::Option { val, .. } if val == b'N' as i32 => forward_only = true,
            OptEvent::Option { val, .. } if val == b'R' as i32 => reverse = true,
            OptEvent::Option { val, arg: Some(a) } if val == b'i' as i32 => patch_file = Some(a.to_vec()),
            OptEvent::Option { val, arg: Some(a) } if val == b'o' as i32 => output_file = Some(a.to_vec()),
            OptEvent::Option { val, arg: Some(a) } if val == b'r' as i32 => reject_file = Some(a.to_vec()),
            OptEvent::Option { val: OPT_MERGE, arg } => {
                merge_style = match arg {
                    None | Some(b"merge") | Some(b"2") => Some(MergeStyle::TwoWay),
                    Some(b"diff3") | Some(b"3") => Some(MergeStyle::Diff3),
                    Some(other) => {
                        let mut body = b"unknown merge style ".to_vec();
                        body.extend_from_slice(other);
                        return emit_fatal(sys, program_name, &body);
                    }
                };
            }
            OptEvent::Option { val, .. } if val == b'E' as i32 => {
                remove_empty = true;
                remove_empty_explicit = true;
            }
            OptEvent::Option { val, .. } if val == b'b' as i32 => backup = true,
            OptEvent::Option { val: OPT_BACKUP_IF_MISMATCH, .. } => backup_if_mismatch = Some(true),
            OptEvent::Option { val: OPT_NO_BACKUP_IF_MISMATCH, .. } => backup_if_mismatch = Some(false),
            OptEvent::Option { val, arg: Some(a) } if val == b'B' as i32 => backup_prefix = Some(a.to_vec()),
            OptEvent::Option { val, arg: Some(a) } if val == b'Y' as i32 => basename_prefix = Some(a.to_vec()),
            OptEvent::Option { val, arg: Some(a) } if val == b'z' as i32 => backup_suffix = a.to_vec(),
            OptEvent::Option { val, .. } if val == b't' as i32 => batch = true,
            OptEvent::Option { val, .. } if val == b'f' as i32 => force = true,
            OptEvent::Option { val, .. } if val == b's' as i32 => quiet = true,
            OptEvent::Option { val: OPT_VERBOSE, .. } => {
                verbose = true;
                quiet = false;
            }
            OptEvent::Option { val: OPT_DRY_RUN, .. } => dry_run = true,
            OptEvent::Option { val: OPT_POSIX, .. } => posix = true,
            OptEvent::Option { val: OPT_BINARY, .. } => binary = true,
            OptEvent::Option { val, arg: Some(a) } if val == b'd' as i32 => chdir_to = Some(a.to_vec()),
            OptEvent::Option { val, .. } if val == b'v' as i32 => {
                return match write_stdout_checked(sys, program_name, PATCH_VERSION, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Version => {
                return match write_stdout_checked(sys, program_name, PATCH_VERSION, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Help => {
                let mut msg = Vec::new();
                push_bytes!(msg, b"Usage: ", program_name, PATCH_HELP);
                return match write_stdout_checked(sys, program_name, &msg, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            _ => {}
        }
    }

    if parsed.operands.len() > 2 {
        return emit_fatal(sys, program_name, b"extra operand");
    }
    let orig_operand = parsed.operands.first().copied();
    if let Some(pf) = parsed.operands.get(1).copied() {
        patch_file = Some(pf.to_vec());
    }

    if merge_style.is_some() && !explicit_fuzz {
        max_fuzz = 0;
    }
    if !posix && !remove_empty_explicit {
        remove_empty = true;
    }
    let do_backup_mismatch = backup_if_mismatch.unwrap_or(!posix);

    if let Some(ref dir) = chdir_to {
        if let Err(e) = sys.chdir(dir) {
            return emit_fatal_errno(sys, program_name, b"Can't change to directory", dir, e, loc);
        }
    }

    let out_to_stdout = output_file.as_deref() == Some(b"-");
    if let Some(ref out_p) = output_file {
        if out_p.as_slice() != b"-" {
            if let Ok(st) = sys.stat(out_p, false) {
                if (st.mode & 0o170000) == 0o040000 {
                    return emit_fatal_errno(sys, program_name, b"Can't create file", out_p, EISDIR, loc);
                }
                if (st.mode & 0o170000) == 0o120000 {
                    return emit_fatal_errno(sys, program_name, b"Can't create file", out_p, ELOOP, loc);
                }
            }
        }
    }

    let mut budget = crate::security_gate::resource_budget_for_env(b"patch", sys);
    let patch_bytes = match patch_file.as_deref() {
        None | Some(b"-") => {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 16384];
            loop {
                match sys.read_stdin(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        if (buf.len().saturating_add(n) as u64) > budget.max_item_bytes {
                            return emit_fatal(sys, program_name, b"patch input exceeds resource budget");
                        }
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    Err(4) => continue,
                    Err(e) => return emit_fatal_errno(sys, program_name, b"read error on", b"stdin", e, loc),
                }
            }
            buf
        }
        Some(pf) => match read_confined_file(sys, pf, false, &budget) {
            Ok((Some(d), _)) => d,
            Ok((None, _)) => return emit_fatal_errno(sys, program_name, b"Can't open patch file", pf, 2, loc),
            Err(EFBIG) => return emit_fatal(sys, program_name, b"patch input exceeds resource budget"),
            Err(e) => return emit_fatal_errno(sys, program_name, b"Can't open patch file", pf, e, loc),
        },
    };

    let file_patches = match parse_patch_stream(&patch_bytes, forced_fmt, &mut budget) {
        Ok(fp) => fp,
        Err(EFBIG) => return emit_fatal(sys, program_name, b"patch entry count exceeds resource budget"),
        Err(_) => return emit_fatal(sys, program_name, b"malformed patch"),
    };

    if file_patches.is_empty() {
        return 0;
    }

    let mut info_out = Vec::new();
    let mut any_failed = false;

    for fp in &file_patches {
        let header_derived = orig_operand.is_none();

        let (src_path, dst_path, copied_from, renamed_from) = if let Some(orig) = orig_operand {
            (orig.to_vec(), orig.to_vec(), None, None)
        } else {
            // Git copy/rename paths in extended headers omit the leading `a/` and `b/` prefix
            let git_rel_strip = Some(strip.unwrap_or(1).saturating_sub(1));
            let rf = fp.rename_from.as_deref().and_then(|p| strip_path_components(p, git_rel_strip));
            let rt = fp.rename_to.as_deref().and_then(|p| strip_path_components(p, git_rel_strip));
            let cf = fp.copy_from.as_deref().and_then(|p| strip_path_components(p, git_rel_strip));
            let ct = fp.copy_to.as_deref().and_then(|p| strip_path_components(p, git_rel_strip));

            if let (Some(s), Some(d)) = (cf, ct) {
                (s.clone(), d, Some(s), None)
            } else if let (Some(s), Some(d)) = (rf, rt) {
                (s.clone(), d, None, Some(s))
            } else {
                let cands: [Option<Vec<u8>>; 5] = [
                    fp.old_name.as_deref().and_then(|p| strip_path_components(p, strip)),
                    fp.new_name.as_deref().and_then(|p| strip_path_components(p, strip)),
                    fp.index_name.as_deref().and_then(|p| strip_path_components(p, strip)),
                    fp.git_old.as_deref().and_then(|p| strip_path_components(p, Some(strip.unwrap_or(1)))),
                    fp.git_new.as_deref().and_then(|p| strip_path_components(p, Some(strip.unwrap_or(1)))),
                ];
                let mut chosen: Option<Vec<u8>> = None;
                if !fp.is_new_file {
                    for c in cands.iter().flatten() {
                        if validate_relative_beneath_path(c).is_ok()
                            && open_beneath_nofollow(sys, AT_FDCWD, c, false, false, STRICT_BENEATH_FLAGS)
                                .map(|fd| {
                                    let _ = sys.close_fd(fd);
                                })
                                .is_ok()
                        {
                            chosen = Some(c.clone());
                            break;
                        }
                    }
                }
                if chosen.is_none() {
                    chosen = if fp.is_new_file {
                        cands[1].clone().or_else(|| cands[4].clone()).or_else(|| cands[0].clone())
                    } else {
                        cands.into_iter().flatten().next()
                    };
                }
                let Some(p) = chosen else {
                    return emit_fatal(sys, program_name, b"can't find file to patch");
                };
                (p.clone(), p, None, None)
            }
        };

        if header_derived {
            if validate_relative_beneath_path(&src_path).is_err()
                || validate_relative_beneath_path(&dst_path).is_err()
            {
                return emit_fatal(sys, program_name, b"rejecting out-of-tree target path in patch header");
            }
        }

        let (orig_opt, orig_mode) = match read_confined_file(sys, &src_path, header_derived, &budget) {
            Ok(pair) => pair,
            Err(EFBIG) => return emit_fatal(sys, program_name, b"target file exceeds resource budget"),
            Err(e) => return emit_fatal_errno(sys, program_name, b"Can't open file", &src_path, e, loc),
        };
        let orig_bytes = orig_opt.clone().unwrap_or_default();
        let target_has_crlf = orig_bytes.windows(2).any(|w| w == b"\r\n");

        if !quiet && !out_to_stdout {
            push_bytes!(info_out, b"patching file ", &dst_path);
            if let Some(ref cf) = copied_from {
                push_bytes!(info_out, b" (copied from ", cf, b')');
            } else if let Some(ref rf) = renamed_from {
                push_bytes!(info_out, b" (renamed from ", rf, b')');
            }
            info_out.push(b'\n');
        }

        let mut lines = split_patch_lines(&orig_bytes);
        let mut min_pos = 0usize;
        let mut offset: isize = 0;
        let mut file_mismatch = false;
        let mut failed_hunks: Vec<Hunk> = Vec::new();

        for (hi, raw_hunk) in fp.hunks.iter().enumerate() {
            let h_num = hi + 1;
            let base_hunk = if reverse { raw_hunk.reversed() } else { raw_hunk.clone() };
            let eff_hunk = if !binary && base_hunk.had_crlf && !target_has_crlf {
                base_hunk.without_cr()
            } else {
                base_hunk.clone()
            };

            let exp_0 = (if eff_hunk.old_start == 0 {
                0isize
            } else {
                (eff_hunk.old_start as isize - 1).saturating_add(offset)
            })
            .clamp(min_pos as isize, lines.len() as isize) as usize;

            let rev_exact = if merge_style.is_some() || ((forward_only || batch) && !force) {
                let rev = eff_hunk.reversed();
                if rev.old_count > eff_hunk.old_count
                    || find_hunk_match(&lines, &eff_hunk, min_pos, offset, 0, ignore_ws)
                        .is_none_or(|m| m.pos != exp_0)
                {
                    find_hunk_match(&lines, &rev, min_pos, offset, 0, ignore_ws)
                        .filter(|rm| rm.pos == exp_0)
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(rm) = rev_exact {
                if merge_style.is_some() {
                    let mut lead_ctx = 0usize;
                    while lead_ctx < eff_hunk.lines.len()
                        && eff_hunk.lines[lead_ctx].op == HunkOp::Context
                    {
                        lead_ctx += 1;
                    }
                    let changed_new = eff_hunk
                        .new_count
                        .saturating_sub(lead_ctx)
                        .max(1);
                    let mut trail_ctx = 0usize;
                    while trail_ctx < eff_hunk.lines.len().saturating_sub(lead_ctx)
                        && eff_hunk.lines[eff_hunk.lines.len() - 1 - trail_ctx].op
                            == HunkOp::Context
                    {
                        trail_ctx += 1;
                    }
                    let span = changed_new.saturating_sub(trail_ctx).max(1);
                    let s1 = rm.pos + lead_ctx + 1;
                    let e1 = s1 + span - 1;
                    if !quiet && !out_to_stdout {
                        if s1 == e1 {
                            info_out.extend_from_slice(
                                format!("Hunk #{h_num} already applied at {s1}.\n").as_bytes(),
                            );
                        } else {
                            info_out.extend_from_slice(
                                format!("Hunk #{h_num} already applied at {s1}-{e1}.\n").as_bytes(),
                            );
                        }
                    }
                    min_pos = rm.pos + eff_hunk.new_count;
                    continue;
                }
                if !quiet && !out_to_stdout {
                    info_out.extend_from_slice(
                        b"Reversed (or previously applied) patch detected!  Skipping patch.\n",
                    );
                }
                any_failed = true;
                break;
            }

            if let Some(m) = find_hunk_match(&lines, &eff_hunk, min_pos, offset, max_fuzz, ignore_ws) {
                let matched_1 = m.pos + 1;
                let exp_1 = eff_hunk.old_start.max(1) as isize + offset;
                let hunk_delta = matched_1 as isize - exp_1;
                offset += hunk_delta;
                if m.fuzz > 0 || hunk_delta != 0 {
                    file_mismatch = true;
                }
                min_pos = apply_matched_hunk(&mut lines, &eff_hunk, &m);
                if !quiet && !out_to_stdout && (verbose || m.fuzz > 0 || hunk_delta != 0) {
                    info_out.extend_from_slice(format!("Hunk #{h_num} succeeded at {matched_1}").as_bytes());
                    if m.fuzz > 0 {
                        info_out.extend_from_slice(format!(" with fuzz {}", m.fuzz).as_bytes());
                    }
                    if hunk_delta != 0 {
                        let plural = if hunk_delta.abs() == 1 { "line" } else { "lines" };
                        info_out.extend_from_slice(format!(" (offset {hunk_delta} {plural})").as_bytes());
                    }
                    info_out.extend_from_slice(b".\n");
                }
                continue;
            }

            // Forward match failed: check if reversed / already applied
            let rev_hunk = eff_hunk.reversed();
            if (forward_only || batch) && !force {
                if find_hunk_match(&lines, &rev_hunk, min_pos, offset, max_fuzz, ignore_ws).is_some() {
                    if !quiet && !out_to_stdout {
                        info_out.extend_from_slice(
                            format!("Reversed (or previously applied) patch detected!  Skipping patch.\n").as_bytes(),
                        );
                    }
                    any_failed = true;
                    break;
                }
            }

            if let Some(style) = merge_style {
                let (next_min, already) =
                    apply_merge_conflict(&mut lines, &eff_hunk, min_pos, offset, style, ignore_ws);
                if already {
                    let s1 = next_min.saturating_sub(eff_hunk.new_count) + 1;
                    let e1 = next_min;
                    if !quiet && !out_to_stdout {
                        if s1 == e1 {
                            info_out.extend_from_slice(
                                format!("Hunk #{h_num} already applied at {s1}.\n").as_bytes(),
                            );
                        } else {
                            info_out.extend_from_slice(
                                format!("Hunk #{h_num} already applied at {s1}-{e1}.\n").as_bytes(),
                            );
                        }
                    }
                    min_pos = next_min;
                    continue;
                }
                min_pos = next_min;
                any_failed = true;
                file_mismatch = true;
                if !quiet && !out_to_stdout {
                    info_out.extend_from_slice(
                        format!("Hunk #{h_num} NOT MERGED at {}.\n", eff_hunk.old_start.max(1)).as_bytes(),
                    );
                }
                continue;
            }

            // Check if CRLF mismatch caused binary failure
            let crlf_note = binary
                && eff_hunk.had_crlf
                && find_hunk_match(&lines, &eff_hunk.without_cr(), min_pos, offset, max_fuzz, ignore_ws)
                    .is_some();

            any_failed = true;
            file_mismatch = true;
            if !quiet && !out_to_stdout {
                let at_line = eff_hunk.old_start.max(1);
                if crlf_note {
                    info_out.extend_from_slice(
                        format!("Hunk #{h_num} FAILED at {at_line} (different line endings).\n").as_bytes(),
                    );
                } else {
                    info_out.extend_from_slice(format!("Hunk #{h_num} FAILED at {at_line}.\n").as_bytes());
                }
            }
            failed_hunks.push(base_hunk);
        }

        let new_bytes = match serialize_patch_lines(&lines, &budget) {
            Ok(b) => b,
            Err(EFBIG) => return emit_fatal(sys, program_name, b"patched output exceeds resource budget"),
            Err(_) => return emit_fatal(sys, program_name, b"output serialization failed"),
        };

        if !failed_hunks.is_empty() && merge_style.is_none() {
            let rej_target = match reject_file.as_deref() {
                Some(b"-") => None,
                Some(rf) => Some((rf.to_vec(), false)),
                None => {
                    let base = output_file.as_deref().unwrap_or(&dst_path);
                    let mut r = base.to_vec();
                    r.extend_from_slice(b".rej");
                    Some((r, output_file.is_none() && header_derived))
                }
            };
            if !quiet && !out_to_stdout {
                if let Some((ref rp, _)) = rej_target {
                    info_out.extend_from_slice(
                        format!(
                            "{} out of {} hunk{} ignored -- saving rejects to file ",
                            failed_hunks.len(),
                            fp.hunks.len(),
                            if failed_hunks.len() == 1 { "" } else { "s" }
                        )
                        .as_bytes(),
                    );
                    push_bytes!(info_out, rp, b'\n');
                }
            }
            if !dry_run {
                if let Some((rp, rej_confined)) = rej_target {
                    let mut rej_bytes = Vec::new();
                    let old_lbl = fp.old_name.as_deref().unwrap_or(&src_path);
                    let new_lbl = fp.new_name.as_deref().unwrap_or(&dst_path);
                    push_bytes!(rej_bytes, b"--- ", old_lbl, b"\n+++ ", new_lbl, b"\n");
                    for fh in &failed_hunks {
                        format_unified_reject_hunk(&mut rej_bytes, fh);
                    }
                    if let Err(e) = write_confined_atomic(sys, &rp, &rej_bytes, 0o644, rej_confined) {
                        return emit_fatal_errno(sys, program_name, b"Can't write reject file", &rp, e, loc);
                    }
                }
            }
        }

        if dry_run {
            continue;
        }

        if out_to_stdout {
            if let Err(c) = write_stdout_checked(sys, program_name, &new_bytes, 2) {
                return c;
            }
            continue;
        }

        let (final_dst, dst_confined) = match output_file.as_ref() {
            Some(of) => (of.clone(), false),
            None => (dst_path.clone(), header_derived),
        };

        let want_backup = backup || (do_backup_mismatch && file_mismatch);
        if want_backup && output_file.is_none() {
            let bak_path = make_backup_path(
                &final_dst,
                backup_prefix.as_deref(),
                basename_prefix.as_deref(),
                &backup_suffix,
            );
            let bak_confined = dst_confined && backup_prefix.as_deref().is_none_or(|p| !p.starts_with(b"/"));
            if bak_confined && validate_relative_beneath_path(&bak_path).is_err() {
                return emit_fatal(sys, program_name, b"rejecting out-of-tree backup path");
            }
            let bak_data = orig_opt.as_deref().unwrap_or(&[]);
            if let Err(e) = write_confined_atomic(sys, &bak_path, bak_data, orig_mode, bak_confined) {
                return emit_fatal_errno(sys, program_name, b"Can't create backup file", &bak_path, e, loc);
            }
        }

        let should_delete = new_bytes.is_empty()
            && failed_hunks.is_empty()
            && ((fp.is_deleted_file && !reverse) || (fp.is_new_file && reverse) || remove_empty);

        let final_mode = fp.new_mode.unwrap_or(orig_mode);
        if should_delete && output_file.is_none() {
            if let Err(e) = unlink_confined_file(sys, &final_dst, dst_confined) {
                return emit_fatal_errno(sys, program_name, b"Can't remove file", &final_dst, e, loc);
            }
        } else if let Err(e) = write_confined_atomic(sys, &final_dst, &new_bytes, final_mode, dst_confined) {
            return emit_fatal_errno(sys, program_name, b"Can't create file", &final_dst, e, loc);
        }

        if renamed_from.is_some() && output_file.is_none() && src_path != final_dst {
            let _ = unlink_confined_file(sys, &src_path, header_derived);
        }
    }

    if !info_out.is_empty() {
        if let Err(c) = write_stdout_checked(sys, program_name, &info_out, 2) {
            return c;
        }
    }
    if out_to_stdout {
        if any_failed { 1 } else { 0 }
    } else {
        finish_stdout(sys, program_name, if any_failed { 1 } else { 0 }, 2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    fn run_patch_mock(sys: &mut MockSys, args: &[&[u8]], stdin_data: &[u8]) -> i32 {
        sys.stdin = stdin_data.to_vec();
        sys.stdin_pos = 0;
        run(b"patch", args, sys)
    }

    #[test]
    fn test_bad_usage_fatal_format() {
        let mut sys = MockSys::default();
        let rc = run_patch_mock(&mut sys, &[b"-px"], b"");
        assert_eq!(rc, 2);
        assert_eq!(sys.stderr, b"patch: **** strip count x is not a number\n");
    }

    #[test]
    fn test_fuzz_and_offset_matching() {
        let mut sys = MockSys::default();
        sys.files.insert(b"a".to_vec(), b"0\n1\n2\n3\n4_modified\n5\n".to_vec());
        let diff = b"--- a\n+++ a\n@@ -1,3 +1,4 @@\n 2\n 3\n+3a\n 4\n";
        let rc = run_patch_mock(&mut sys, &[], diff);
        assert_eq!(rc, 0);
        let out = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out.contains("with fuzz 1"), "out={out}");
        assert_eq!(sys.files.get(b"a".as_slice()).unwrap(), b"0\n1\n2\n3\n3a\n4_modified\n5\n");
    }

    #[test]
    fn test_backup_prefix_suffix() {
        let mut sys = MockSys::default();
        sys.files.insert(b"d/f".to_vec(), b"one\n".to_vec());
        let diff = b"--- a/d/f\n+++ b/d/f\n@@ -1 +1 @@\n-one\n+two\n";
        let rc = run_patch_mock(&mut sys, &[b"-b", b"-B", b"orig/", b"-z", b".orig", b"-p1"], diff);
        assert_eq!(rc, 0);
        assert_eq!(sys.files.get(b"orig/d/f.orig".as_slice()).unwrap(), b"one\n");
        assert_eq!(sys.files.get(b"d/f".as_slice()).unwrap(), b"two\n");
    }

    #[test]
    fn test_context_diff_and_unified_reject() {
        let mut sys = MockSys::default();
        sys.files.insert(b"f".to_vec(), b"a() {\n2\n3\n\n5a\n6\n}\n".to_vec());
        let diff = b"*** f.orig\n--- f\n*************** a() {\n*** 2,7 ****\n  2\n  3\n  \n! 5\n  6\n  }\n--- 2,7 ----\n  2\n  3\n  \n! 5a\n  6\n  }\n";
        let rc = run_patch_mock(
            &mut sys,
            &[b"-f", b"-F0", b"--no-backup-if-mismatch", b"--reject-format=unified", b"f"],
            diff,
        );
        assert_eq!(rc, 1);
        let rej = core::str::from_utf8(sys.files.get(b"f.rej".as_slice()).unwrap()).unwrap();
        assert_eq!(rej, "--- f.orig\n+++ f\n@@ -2,6 +2,6 @@ a() {\n 2\n 3\n \n-5\n+5a\n 6\n }\n");
    }

    #[test]
    fn test_crlf_handling_binary_and_strip() {
        let mut sys = MockSys::default();
        sys.files.insert(b"c".to_vec(), b"1\n".to_vec());
        let diff = b"--- a\r\n+++ b\r\n@@ -1 +1 @@\r\n-1\r\n+1b\r\n";
        let rc_bin = run_patch_mock(&mut sys, &[b"--binary", b"c"], diff);
        assert_eq!(rc_bin, 1);
        assert!(core::str::from_utf8(&sys.stdout).unwrap().contains("(different line endings)"));

        sys.stdout.clear();
        let rc_strip = run_patch_mock(&mut sys, &[b"c"], diff);
        assert_eq!(rc_strip, 0);
        assert_eq!(sys.files.get(b"c".as_slice()).unwrap(), b"1b\n");

        let mut sys_n = MockSys::default();
        sys_n.files.insert(b"c".to_vec(), b"1\n".to_vec());
        let ndiff = b"1c1\r\n< 1\r\n---\r\n> 1b\r\n";
        let rc_n_bin = run_patch_mock(&mut sys_n, &[b"--binary", b"c"], ndiff);
        assert_eq!(rc_n_bin, 1);
        assert!(core::str::from_utf8(&sys_n.stdout).unwrap().contains("(different line endings)"));

        sys_n.stdout.clear();
        sys_n.files.insert(b"c".to_vec(), b"1\r\n".to_vec());
        assert_eq!(run_patch_mock(&mut sys_n, &[b"--binary", b"c"], ndiff), 0);
        assert_eq!(sys_n.files.get(b"c".as_slice()).unwrap(), b"1b\r\n");
    }

    #[test]
    fn test_git_copy_and_rename() {
        let mut sys = MockSys::default();
        sys.files.insert(b"f".to_vec(), b"old\n".to_vec());
        let diff = b"diff --git a/f b/g\ncopy from f\ncopy to g\n--- a/f\n+++ b/g\n@@ -1 +1 @@\n-old\n+new\n";
        assert_eq!(run_patch_mock(&mut sys, &[b"-p1"], diff), 0);
        assert_eq!(sys.files.get(b"f".as_slice()).unwrap(), b"old\n");
        assert_eq!(sys.files.get(b"g".as_slice()).unwrap(), b"new\n");
        assert!(core::str::from_utf8(&sys.stdout).unwrap().contains("patching file g (copied from f)\n"));
    }

    #[test]
    fn test_merge_conflict_and_already_applied() {
        let mut sys = MockSys::default();
        sys.files.insert(b"c".to_vec(), b"1\nlocal\n2\n".to_vec());
        let diff = b"--- a\n+++ b\n@@ -1,2 +1,3 @@\n 1\n+patch\n 2\n";
        assert_eq!(run_patch_mock(&mut sys, &[b"--merge", b"-f", b"c"], diff), 1);
        let merged = core::str::from_utf8(sys.files.get(b"c".as_slice()).unwrap()).unwrap();
        assert!(merged.contains("<<<<<<<") && merged.contains("local") && merged.contains("patch"));

        let mut sys2 = MockSys::default();
        sys2.files.insert(b"c".to_vec(), b"a\nb\n1\n2\n".to_vec());
        let diff_applied = b"--- a\n+++ b\n@@ -1,2 +1,4 @@\n+a\n+b\n 1\n 2\n";
        assert_eq!(run_patch_mock(&mut sys2, &[b"--merge", b"-f", b"c"], diff_applied), 0);
        assert_eq!(sys2.files.get(b"c".as_slice()).unwrap(), b"a\nb\n1\n2\n");
        assert!(core::str::from_utf8(&sys2.stdout).unwrap().contains("Hunk #1 already applied at 1-2.\n"));

        let mut sys3 = MockSys::default();
        sys3.files.insert(b"c".to_vec(), b"1\n2\na\nb\n".to_vec());
        let diff_eof = b"--- a\n+++ b\n@@ -1,2 +1,4 @@\n 1\n 2\n+a\n+b\n";
        assert_eq!(run_patch_mock(&mut sys3, &[b"--merge", b"-f", b"c"], diff_eof), 0);
        assert_eq!(sys3.files.get(b"c".as_slice()).unwrap(), b"1\n2\na\nb\n");
        assert!(core::str::from_utf8(&sys3.stdout).unwrap().contains("Hunk #1 already applied at 3-4.\n"));
    }

    #[test]
    fn test_patch_stdout_dir_target_and_traversal_confinement() {
        // F40: -o - emits patched text to stdout without creating `./-`
        let mut sys = MockSys::default();
        sys.files.insert(b"orig".to_vec(), b"old\n".to_vec());
        let diff = b"--- orig\n+++ orig\n@@ -1 +1 @@\n-old\n+new\n";
        assert_eq!(run_patch_mock(&mut sys, &[b"-s", b"-o", b"-"], diff), 0);
        assert_eq!(sys.stdout, b"new\n");
        assert!(!sys.files.contains_key(b"-".as_slice()));

        // F31: explicit directory output fails with exit 2 (EISDIR)
        let mut sys2 = MockSys::default();
        sys2.files.insert(b"orig".to_vec(), b"old\n".to_vec());
        sys2.dirs.push(b"outdir".to_vec());
        assert_eq!(run_patch_mock(&mut sys2, &[b"-s", b"-o", b"outdir"], diff), 2);

        // Negative attacker test: header path traversal `../../etc/passwd` and `/abs/pwn` rejected!
        let mut sys3 = MockSys::default();
        sys3.files.insert(b"/abs/pwn".to_vec(), b"root\n".to_vec());
        let trav = b"--- ../../etc/passwd\n+++ ../../etc/passwd\n@@ -1 +1 @@\n-root\n+pwn\n";
        assert_eq!(run_patch_mock(&mut sys3, &[b"-p0"], trav), 2);
        let abs_diff = b"--- /abs/pwn\n+++ /abs/pwn\n@@ -1 +1 @@\n-root\n+pwn\n";
        assert_eq!(run_patch_mock(&mut sys3, &[b"-p0"], abs_diff), 2);
        assert_eq!(sys3.files.get(b"/abs/pwn".as_slice()).unwrap(), b"root\n");

        // Negative attacker test: symlink target rejected via O_NOFOLLOW!
        let mut sys4 = MockSys::default();
        sys4.files.insert(b"/etc/secret".to_vec(), b"old\n".to_vec());
        sys4.symlinks.insert(b"orig".to_vec(), b"/etc/secret".to_vec());
        assert_eq!(run_patch_mock(&mut sys4, &[b"-p0"], diff), 2);
        assert_eq!(sys4.files.get(b"/etc/secret".as_slice()).unwrap(), b"old\n");
    }
}
