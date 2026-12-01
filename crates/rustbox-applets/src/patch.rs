// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::append_strerror;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::text_diff::split_lines_no_eol;
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, finish_stdout, is_posixly_correct, write_stdout_checked};

const PATCH_VERSION: &[u8] = b"\
GNU patch 2.8
Copyright 1989-2025 Free Software Foundation, Inc.
Copyright 1984-1988 Larry Wall

License GPLv3+: GNU GPL version 3 or later <http://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Larry Wall and Paul Eggert
";

const PATCH_HELP: &[u8] = b"\
 [OPTION]... [ORIGFILE [PATCHFILE]]

Input options:

  -p NUM  --strip=NUM  Strip NUM leading components from file names.
  -F LINES  --fuzz LINES  Set the fuzz factor to LINES for inexact matching.
  -l  --ignore-whitespace  Ignore white space changes between patch and input.

  -c  --context  Interpret the patch as a context difference.
  -e  --ed  Interpret the patch as an ed script.
  -n  --normal  Interpret the patch as a normal difference.
  -u  --unified  Interpret the patch as a unified difference.

  -N  --forward  Ignore patches that appear to be reversed or already applied.
  -R  --reverse  Assume patches were created with old and new files swapped.

  -i PATCHFILE  --input=PATCHFILE  Read patch from PATCHFILE instead of stdin.

Output options:

  -o FILE  --output=FILE  Output patched files to FILE.
  -r FILE  --reject-file=FILE  Output rejects to FILE.

  -D NAME  --ifdef=NAME  Make merged if-then-else output using NAME.
  --merge  Merge using conflict markers instead of creating reject files.
  -E  --remove-empty-files  Remove output files that are empty after patching.

  -Z  --set-utc  Set times of patched files, assuming diff uses UTC (GMT).
  -T  --set-time  Likewise, assuming local time.

  --quoting-style=WORD   output file names using quoting style WORD.
    Valid WORDs are: literal, shell, shell-always, c, escape.
    Default is taken from QUOTING_STYLE env variable, or 'shell' if unset.

Backup and version control options:

  -b  --backup  Back up the original contents of each file.
  --backup-if-mismatch  Back up if the patch does not match exactly.
  --no-backup-if-mismatch  Back up mismatches only if otherwise requested.

  -V STYLE  --version-control=STYLE  Use STYLE version control.
\tSTYLE is either 'simple', 'numbered', or 'existing'.
  -B PREFIX  --prefix=PREFIX  Prepend PREFIX to backup file names.
  -Y PREFIX  --basename-prefix=PREFIX  Prepend PREFIX to backup file basenames.
  -z SUFFIX  --suffix=SUFFIX  Append SUFFIX to backup file names.

  -g NUM  --get=NUM  Get files from RCS etc. if positive; ask if negative.

Miscellaneous options:

  -t  --batch  Ask no questions; skip bad-Prereq patches; assume reversed.
  -f  --force  Like -t, but ignore bad-Prereq patches, and assume unreversed.
  -s  --quiet  --silent  Work silently unless an error occurs.
  --verbose  Output extra information about the work being done.
  --dry-run  Do not actually change any files; just print what would happen.
  --posix  Conform to the POSIX standard.

  -d DIR  --directory=DIR  Change the working directory to DIR first.
  --reject-format=FORMAT  Create 'context' or 'unified' rejects.
  --binary  Read and write data in binary mode.
  --read-only=BEHAVIOR  How to handle read-only input files: 'ignore' that they
                        are read-only, 'warn' (default), or 'fail'.

  -v  --version  Output version info.
  --help  Output this help.

Report bugs to <bug-patch@gnu.org>.
";

const PATCH_SPECS: [OptSpec<'static>; 28] = [
    OptSpec { long: "strip", short: Some(b'p'), arg_kind: OptArgKind::Required, val: b'p' as i32 },
    OptSpec { long: "fuzz", short: Some(b'F'), arg_kind: OptArgKind::Required, val: b'F' as i32 },
    OptSpec { long: "ignore-whitespace", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "context", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "ed", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
    OptSpec { long: "normal", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "unified", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
    OptSpec { long: "forward", short: Some(b'N'), arg_kind: OptArgKind::None, val: b'N' as i32 },
    OptSpec { long: "reverse", short: Some(b'R'), arg_kind: OptArgKind::None, val: b'R' as i32 },
    OptSpec { long: "input", short: Some(b'i'), arg_kind: OptArgKind::Required, val: b'i' as i32 },
    OptSpec { long: "output", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "reject-file", short: Some(b'r'), arg_kind: OptArgKind::Required, val: b'r' as i32 },
    OptSpec { long: "ifdef", short: Some(b'D'), arg_kind: OptArgKind::Required, val: b'D' as i32 },
    OptSpec { long: "merge", short: None, arg_kind: OptArgKind::Optional, val: 256 },
    OptSpec { long: "remove-empty-files", short: Some(b'E'), arg_kind: OptArgKind::None, val: b'E' as i32 },
    OptSpec { long: "set-utc", short: Some(b'Z'), arg_kind: OptArgKind::None, val: b'Z' as i32 },
    OptSpec { long: "set-time", short: Some(b'T'), arg_kind: OptArgKind::None, val: b'T' as i32 },
    OptSpec { long: "backup", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "suffix", short: Some(b'z'), arg_kind: OptArgKind::Required, val: b'z' as i32 },
    OptSpec { long: "prefix", short: Some(b'B'), arg_kind: OptArgKind::Required, val: b'B' as i32 },
    OptSpec { long: "basename-prefix", short: Some(b'Y'), arg_kind: OptArgKind::Required, val: b'Y' as i32 },
    OptSpec { long: "batch", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
    OptSpec { long: "force", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "quiet", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "silent", short: None, arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "dry-run", short: None, arg_kind: OptArgKind::None, val: 257 },
    OptSpec { long: "directory", short: Some(b'd'), arg_kind: OptArgKind::Required, val: b'd' as i32 },
    OptSpec { long: "version", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum DiffKind {
    Unified,
    Context,
    Normal,
}

#[derive(Clone)]
struct Hunk {
    old_start: usize, // 1-based; 0 when creating
    old_len: usize,
    new_start: usize,
    new_len: usize,
    old_lines: Vec<Vec<u8>>,
    new_lines: Vec<Vec<u8>>,
    ctx_before: usize,
    ctx_after: usize,
    old_trailing_nl: bool,
    new_trailing_nl: bool,
    raw_lines: Vec<Vec<u8>>,
}

struct FilePatch {
    kind: DiffKind,
    old_name: Option<Vec<u8>>,
    new_name: Option<Vec<u8>>,
    header_lines: Vec<Vec<u8>>,
    header_start_line: usize,
    hunks: Vec<Hunk>,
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

fn parse_header_name(rest: &[u8]) -> Vec<u8> {
    let mut start = 0usize;
    while start < rest.len() && rest[start] == b' ' {
        start += 1;
    }
    let slice = &rest[start..];
    if let Some(tab) = slice.iter().position(|&b| b == b'\t') {
        return slice[..tab].to_vec();
    }
    if let Some(sp) = slice.iter().position(|&b| matches!(b, b' ' | b'\r')) {
        return slice[..sp].to_vec();
    }
    slice.to_vec()
}

fn parse_usize_prefix(s: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i < s.len() && s[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 {
        return None;
    }
    let val = core::str::from_utf8(&s[..i]).ok()?.parse::<usize>().ok()?;
    Some((val, i))
}

fn parse_range_u(s: &[u8]) -> Option<(usize, usize, usize)> {
    let (start, mut pos) = parse_usize_prefix(s)?;
    let len = if pos < s.len() && s[pos] == b',' {
        pos += 1;
        let (l, l_len) = parse_usize_prefix(&s[pos..])?;
        pos += l_len;
        l
    } else {
        1
    };
    Some((start, len, pos))
}

fn parse_patches(patch_bytes: &[u8]) -> Vec<FilePatch> {
    let (lines, _) = split_lines_no_eol(patch_bytes);
    let mut patches = Vec::new();
    let mut i = 0usize;

    while i < lines.len() {
        // Unified header: "--- " followed by "+++ " and "@@ "
        if lines[i].starts_with(b"--- ")
            && i + 1 < lines.len()
            && lines[i + 1].starts_with(b"+++ ")
        {
            let old_name = parse_header_name(&lines[i][4..]);
            let new_name = parse_header_name(&lines[i + 1][4..]);
            let header_lines = alloc::vec![lines[i].to_vec(), lines[i + 1].to_vec()];
            let header_start_line = i + 3;
            i += 2;
            let mut hunks = Vec::new();
            while i < lines.len() && lines[i].starts_with(b"@@ -") {
                let raw_hdr = lines[i];
                let mut p = 4usize;
                let Some((os, ol, u1)) = parse_range_u(&raw_hdr[p..]) else {
                    break;
                };
                p += u1;
                if !raw_hdr[p..].starts_with(b" +") {
                    break;
                }
                p += 2;
                let Some((ns, nl, _)) = parse_range_u(&raw_hdr[p..]) else {
                    break;
                };
                let mut raw_lines = alloc::vec![raw_hdr.to_vec()];
                i += 1;

                let mut old_lines = Vec::new();
                let mut new_lines = Vec::new();
                let mut old_rem = ol;
                let mut new_rem = nl;
                let mut ctx_before = 0usize;
                let mut ctx_after = 0usize;
                let mut seen_change = false;
                let mut old_trailing_nl = true;
                let mut new_trailing_nl = true;
                let mut last_tag = b' ';

                while i < lines.len() && (old_rem > 0 || new_rem > 0) {
                    let ln = lines[i];
                    if ln.starts_with(b"\\ ") {
                        raw_lines.push(ln.to_vec());
                        match last_tag {
                            b'-' => old_trailing_nl = false,
                            b'+' => new_trailing_nl = false,
                            b' ' => {
                                old_trailing_nl = false;
                                new_trailing_nl = false;
                            }
                            _ => {}
                        }
                        i += 1;
                        continue;
                    }
                    let (tag, content) = if ln.is_empty() {
                        (b' ', &b""[..])
                    } else {
                        (ln[0], &ln[1..])
                    };
                    match tag {
                        b' ' => {
                            if old_rem == 0 || new_rem == 0 {
                                break;
                            }
                            old_rem -= 1;
                            new_rem -= 1;
                            old_lines.push(content.to_vec());
                            new_lines.push(content.to_vec());
                            if !seen_change {
                                ctx_before += 1;
                            } else {
                                ctx_after += 1;
                            }
                            last_tag = b' ';
                        }
                        b'-' => {
                            if old_rem == 0 {
                                break;
                            }
                            old_rem -= 1;
                            old_lines.push(content.to_vec());
                            seen_change = true;
                            ctx_after = 0;
                            last_tag = b'-';
                        }
                        b'+' => {
                            if new_rem == 0 {
                                break;
                            }
                            new_rem -= 1;
                            new_lines.push(content.to_vec());
                            seen_change = true;
                            ctx_after = 0;
                            last_tag = b'+';
                        }
                        _ => break,
                    }
                    raw_lines.push(ln.to_vec());
                    i += 1;
                }
                while i < lines.len() && lines[i].starts_with(b"\\ ") {
                    raw_lines.push(lines[i].to_vec());
                    match last_tag {
                        b'-' => old_trailing_nl = false,
                        b'+' => new_trailing_nl = false,
                        b' ' => {
                            old_trailing_nl = false;
                            new_trailing_nl = false;
                        }
                        _ => {}
                    }
                    i += 1;
                }
                hunks.push(Hunk {
                    old_start: os,
                    old_len: ol,
                    new_start: ns,
                    new_len: nl,
                    old_lines,
                    new_lines,
                    ctx_before,
                    ctx_after,
                    old_trailing_nl,
                    new_trailing_nl,
                    raw_lines,
                });
            }
            if !hunks.is_empty() {
                patches.push(FilePatch {
                    kind: DiffKind::Unified,
                    old_name: Some(old_name),
                    new_name: Some(new_name),
                    header_lines,
                    header_start_line,
                    hunks,
                });
                continue;
            }
        }

        // Context diff header: "*** " followed by "--- " and "***************"
        if lines[i].starts_with(b"*** ")
            && i + 1 < lines.len()
            && lines[i + 1].starts_with(b"--- ")
            && i + 2 < lines.len()
            && lines[i + 2].starts_with(b"***************")
        {
            let old_name = parse_header_name(&lines[i][4..]);
            let new_name = parse_header_name(&lines[i + 1][4..]);
            let header_lines = alloc::vec![lines[i].to_vec(), lines[i + 1].to_vec()];
            let header_start_line = i + 3;
            i += 2;
            let mut hunks = Vec::new();
            while i < lines.len() && lines[i].starts_with(b"***************") {
                let mut raw_lines = alloc::vec![lines[i].to_vec()];
                i += 1;
                if i >= lines.len() || !lines[i].starts_with(b"*** ") {
                    break;
                }
                let mut os = 1usize;
                let mut oe = 0usize;
                if let Some((a, _)) = parse_usize_prefix(&lines[i][4..]) {
                    os = a;
                    let after = &lines[i][4..];
                    if let Some(cpos) = after.iter().position(|&b| b == b',') {
                        oe = parse_usize_prefix(&after[cpos + 1..]).map_or(a, |(v, _)| v);
                    } else {
                        oe = a;
                    }
                }
                raw_lines.push(lines[i].to_vec());
                i += 1;
                let mut old_lines = Vec::new();
                while i < lines.len() && !lines[i].starts_with(b"--- ") {
                    let ln = lines[i];
                    raw_lines.push(ln.to_vec());
                    if ln.len() >= 2 && matches!(&ln[..2], b"  " | b"- " | b"! ") {
                        old_lines.push(ln[2..].to_vec());
                    }
                    i += 1;
                }
                if i >= lines.len() || !lines[i].starts_with(b"--- ") {
                    break;
                }
                let mut ns = 1usize;
                let mut ne = 0usize;
                if let Some((a, _)) = parse_usize_prefix(&lines[i][4..]) {
                    ns = a;
                    let after = &lines[i][4..];
                    if let Some(cpos) = after.iter().position(|&b| b == b',') {
                        ne = parse_usize_prefix(&after[cpos + 1..]).map_or(a, |(v, _)| v);
                    } else {
                        ne = a;
                    }
                }
                raw_lines.push(lines[i].to_vec());
                i += 1;
                let mut new_lines = Vec::new();
                while i < lines.len()
                    && !lines[i].starts_with(b"***************")
                    && !lines[i].starts_with(b"*** ")
                {
                    let ln = lines[i];
                    raw_lines.push(ln.to_vec());
                    if ln.len() >= 2 && matches!(&ln[..2], b"  " | b"+ " | b"! ") {
                        new_lines.push(ln[2..].to_vec());
                    }
                    i += 1;
                }
                let old_len = oe.saturating_sub(os) + usize::from(oe >= os);
                let new_len = ne.saturating_sub(ns) + usize::from(ne >= ns);
                if old_lines.is_empty() && !new_lines.is_empty() {
                    for nl_line in &new_lines {
                        if let Some(pos_raw) = raw_lines.iter().position(|r| r.starts_with(b"  ") && &r[2..] == nl_line.as_slice()) {
                            let _ = pos_raw;
                        }
                    }
                    // When old section only gave context via new section: copy common lines
                    for r in &raw_lines {
                        if r.starts_with(b"--- ") {
                            break;
                        }
                    }
                }
                // Handle abbreviated context hunk where old side omitted unchanged lines when new side is insertion-only:
                if old_lines.len() < old_len {
                    old_lines.clear();
                    for r in &raw_lines {
                        if r.starts_with(b"  ") || r.starts_with(b"- ") || r.starts_with(b"! ") {
                            let content = r[2..].to_vec();
                            if new_lines.iter().all(|x| x != &content) || r.starts_with(b"  ") {
                                old_lines.push(content);
                            }
                        }
                    }
                }
                hunks.push(Hunk {
                    old_start: os,
                    old_len,
                    new_start: ns,
                    new_len,
                    old_lines,
                    new_lines,
                    ctx_before: 0,
                    ctx_after: 0,
                    old_trailing_nl: true,
                    new_trailing_nl: true,
                    raw_lines,
                });
            }
            if !hunks.is_empty() {
                patches.push(FilePatch {
                    kind: DiffKind::Context,
                    old_name: Some(old_name),
                    new_name: Some(new_name),
                    header_lines,
                    header_start_line,
                    hunks,
                });
                continue;
            }
        }

        // Normal diff hunk(s): `<n1>[,<n2>](a|c|d)<n3>[,<n4>]`
        if let Some((os, ol, cmd, ns, nl)) = parse_normal_header(lines[i]) {
            let mut hunks = Vec::new();
            let mut cur_hdr = (os, ol, cmd, ns, nl);
            loop {
                let (os, ol, cmd, ns, nl) = cur_hdr;
                let mut raw_lines = alloc::vec![lines[i].to_vec()];
                i += 1;
                let mut old_lines = Vec::new();
                let mut new_lines = Vec::new();
                if cmd == b'c' || cmd == b'd' {
                    for _ in 0..ol {
                        if i < lines.len() && lines[i].starts_with(b"< ") {
                            raw_lines.push(lines[i].to_vec());
                            old_lines.push(lines[i][2..].to_vec());
                            i += 1;
                        }
                    }
                }
                if cmd == b'c' && i < lines.len() && lines[i] == b"---" {
                    raw_lines.push(lines[i].to_vec());
                    i += 1;
                }
                if cmd == b'c' || cmd == b'a' {
                    for _ in 0..nl {
                        if i < lines.len() && lines[i].starts_with(b"> ") {
                            raw_lines.push(lines[i].to_vec());
                            new_lines.push(lines[i][2..].to_vec());
                            i += 1;
                        }
                    }
                }
                hunks.push(Hunk {
                    old_start: os,
                    old_len: if cmd == b'a' { 0 } else { ol },
                    new_start: ns,
                    new_len: if cmd == b'd' { 0 } else { nl },
                    old_lines,
                    new_lines,
                    ctx_before: 0,
                    ctx_after: 0,
                    old_trailing_nl: true,
                    new_trailing_nl: true,
                    raw_lines,
                });
                if i < lines.len() {
                    if let Some(nxt) = parse_normal_header(lines[i]) {
                        cur_hdr = nxt;
                        continue;
                    }
                }
                break;
            }
            patches.push(FilePatch {
                kind: DiffKind::Normal,
                old_name: None,
                new_name: None,
                header_lines: Vec::new(),
                header_start_line: 1,
                hunks,
            });
            continue;
        }
        i += 1;
    }
    patches
}

fn parse_normal_header(line: &[u8]) -> Option<(usize, usize, u8, usize, usize)> {
    let (a1, p1) = parse_usize_prefix(line)?;
    let mut pos = p1;
    let a2 = if pos < line.len() && line[pos] == b',' {
        pos += 1;
        let (v, pv) = parse_usize_prefix(&line[pos..])?;
        pos += pv;
        v
    } else {
        a1
    };
    if pos >= line.len() || !matches!(line[pos], b'a' | b'c' | b'd') {
        return None;
    }
    let cmd = line[pos];
    pos += 1;
    let (b1, p2) = parse_usize_prefix(&line[pos..])?;
    pos += p2;
    let b2 = if pos < line.len() && line[pos] == b',' {
        pos += 1;
        let (v, pv) = parse_usize_prefix(&line[pos..])?;
        pos += pv;
        v
    } else {
        b1
    };
    if pos != line.len() {
        return None;
    }
    let alen = if cmd == b'a' { 0 } else { a2 - a1 + 1 };
    let blen = if cmd == b'd' { 0 } else { b2 - b1 + 1 };
    Some((a1, alen, cmd, b1, blen))
}

fn strip_path(name: &[u8], strip: Option<usize>) -> Vec<u8> {
    let Some(n) = strip else {
        return name.rsplit(|&b| b == b'/').next().unwrap_or(name).to_vec();
    };
    if n == 0 {
        return name.to_vec();
    }
    let mut skipped = 0usize;
    let mut pos = 0usize;
    while pos < name.len() && skipped < n {
        if name[pos] == b'/' {
            skipped += 1;
            while pos + 1 < name.len() && name[pos + 1] == b'/' {
                pos += 1;
            }
        }
        pos += 1;
    }
    if skipped >= n && pos <= name.len() {
        name[pos..].to_vec()
    } else {
        name.to_vec()
    }
}

fn trim_ws_slice(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut in_ws = false;
    for &b in s {
        if matches!(b, b' ' | b'\t') {
            if !in_ws {
                out.push(b' ');
                in_ws = true;
            }
        } else {
            out.push(b);
            in_ws = false;
        }
    }
    out
}

fn lines_match(a: &[u8], b: &[u8], ignore_ws: bool) -> bool {
    if a == b {
        return true;
    }
    if ignore_ws {
        trim_ws_slice(a) == trim_ws_slice(b)
    } else {
        false
    }
}

fn locate_hunk(
    file_lines: &[Vec<u8>],
    hunk: &Hunk,
    min_start: usize,
    max_fuzz: usize,
    ignore_ws: bool,
) -> Option<(usize, usize, usize)> {
    let pat = &hunk.old_lines;
    let max_f = max_fuzz.min(hunk.ctx_before).min(hunk.ctx_after);
    for fuzz in 0..=max_f {
        let lo = fuzz;
        let hi = pat.len() - fuzz;
        let sub = &pat[lo..hi];
        let want_pos = if hunk.old_start == 0 {
            0
        } else {
            (hunk.old_start - 1 + lo).min(file_lines.len())
        };
        if sub.is_empty() {
            let p = want_pos.max(min_start).min(file_lines.len());
            return Some((p, lo, hi));
        }
        let max_off = file_lines.len();
        for delta in 0..=max_off {
            for sign in [1isize, -1isize] {
                if delta == 0 && sign == -1 {
                    continue;
                }
                let cand = want_pos as isize + sign * (delta as isize);
                if cand < min_start as isize {
                    continue;
                }
                let c = cand as usize;
                if c + sub.len() > file_lines.len() {
                    continue;
                }
                if sub
                    .iter()
                    .enumerate()
                    .all(|(k, pl)| lines_match(&file_lines[c + k], pl, ignore_ws))
                {
                    return Some((c, lo, hi));
                }
            }
        }
    }
    None
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut strip: Option<usize> = None;
    let mut max_fuzz = 2usize;
    let mut ignore_ws = false;
    let mut reverse = false;
    let mut forward = false;
    let mut dry_run = false;
    let mut quiet = false;
    let mut force = false;
    let mut batch = false;
    let mut backup = false;
    let mut suffix: Vec<u8> = b".orig".to_vec();
    let mut remove_empty = false;
    let mut input_patch: Option<Vec<u8>> = None;
    let mut output_file: Option<Vec<u8>> = None;
    let mut reject_file: Option<Vec<u8>> = None;
    let mut ifdef_name: Option<Vec<u8>> = None;
    let mut merge_diff3: Option<bool> = None; // Some(false) = merge, Some(true) = diff3
    let mut dir: Option<Vec<u8>> = None;

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &PATCH_SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(err) => {
            let needle = b"\nTry '";
            if let Some(pos) = err.stderr.windows(needle.len()).position(|w| w == needle) {
                let mut msg = Vec::new();
                msg.extend_from_slice(&err.stderr[..=pos]);
                msg.extend_from_slice(program_name);
                msg.extend_from_slice(b": ");
                msg.extend_from_slice(&err.stderr[pos + 1..]);
                emit_stderr(sys, &msg);
            } else {
                emit_stderr(sys, &err.stderr);
            }
            return 2;
        }
    };

    for ev in parsed.events {
        match ev {
            OptEvent::Option { val, arg: Some(a) } if val == b'p' as i32 => {
                strip = core::str::from_utf8(a).ok().and_then(|s| s.parse().ok());
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'F' as i32 => {
                if let Some(v) = core::str::from_utf8(a).ok().and_then(|s| s.parse().ok()) {
                    max_fuzz = v;
                }
            }
            OptEvent::Option { val, .. } if val == b'l' as i32 => ignore_ws = true,
            OptEvent::Option { val, .. } if val == b'R' as i32 => reverse = true,
            OptEvent::Option { val, .. } if val == b'N' as i32 => forward = true,
            OptEvent::Option { val: 257, .. } => dry_run = true,
            OptEvent::Option { val, .. } if val == b's' as i32 => quiet = true,
            OptEvent::Option { val, .. } if val == b'f' as i32 => force = true,
            OptEvent::Option { val, .. } if val == b't' as i32 => batch = true,
            OptEvent::Option { val, .. } if val == b'b' as i32 => backup = true,
            OptEvent::Option { val, arg: Some(a) } if val == b'z' as i32 => suffix = a.to_vec(),
            OptEvent::Option { val, .. } if val == b'E' as i32 => remove_empty = true,
            OptEvent::Option { val, arg: Some(a) } if val == b'i' as i32 => {
                input_patch = Some(a.to_vec())
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'o' as i32 => {
                output_file = Some(a.to_vec())
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'r' as i32 => {
                reject_file = Some(a.to_vec())
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'D' as i32 => {
                ifdef_name = Some(a.to_vec())
            }
            OptEvent::Option { val: 256, arg } => {
                merge_diff3 = Some(arg.is_some_and(|a| a == b"diff3"));
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'd' as i32 => {
                dir = Some(a.to_vec())
            }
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
                msg.extend_from_slice(b"Usage: ");
                msg.extend_from_slice(program_name);
                msg.push(b' ');
                msg.extend_from_slice(PATCH_HELP);
                return match write_stdout_checked(sys, program_name, &msg, 2) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            _ => {}
        }
    }
    let operands = parsed.operands;

    if let Some(d) = dir {
        if let Err(e) = sys.chdir(&d) {
            let mut msg = Vec::new();
            msg.extend_from_slice(program_name);
            msg.extend_from_slice(b": Can't change to directory ");
            msg.extend_from_slice(&d);
            msg.extend_from_slice(b": ");
            append_strerror(&mut msg, e);
            msg.push(b'\n');
            emit_stderr(sys, &msg);
            return 2;
        }
    }

    let orig_operand = operands.first().copied();
    let patch_path_op = operands.get(1).copied();
    let patch_bytes = if let Some(ip) = input_patch {
        if ip == b"-" {
            read_stdin_all(sys)
        } else {
            match sys.read_file(&ip) {
                Ok(d) => d,
                Err(e) => {
                    let mut msg = Vec::new();
                    msg.extend_from_slice(program_name);
                    msg.extend_from_slice(b": **** Can't open patch file ");
                    msg.extend_from_slice(&ip);
                    msg.extend_from_slice(b" : ");
                    append_strerror(&mut msg, e);
                    msg.push(b'\n');
                    emit_stderr(sys, &msg);
                    return 2;
                }
            }
        }
    } else if let Some(pp) = patch_path_op {
        match sys.read_file(pp) {
            Ok(d) => d,
            Err(e) => {
                let mut msg = Vec::new();
                msg.extend_from_slice(program_name);
                msg.extend_from_slice(b": **** Can't open patch file ");
                msg.extend_from_slice(pp);
                msg.extend_from_slice(b" : ");
                append_strerror(&mut msg, e);
                msg.push(b'\n');
                emit_stderr(sys, &msg);
                return 2;
            }
        }
    } else {
        read_stdin_all(sys)
    };

    let patches = parse_patches(&patch_bytes);
    let _ = (forward, batch);
    let mut stdout_msg = Vec::new();
    let mut any_failed = false;

    for fp in patches {
        let mut hunks = fp.hunks;
        if reverse {
            for h in &mut hunks {
                core::mem::swap(&mut h.old_start, &mut h.new_start);
                core::mem::swap(&mut h.old_len, &mut h.new_len);
                core::mem::swap(&mut h.old_lines, &mut h.new_lines);
                core::mem::swap(&mut h.old_trailing_nl, &mut h.new_trailing_nl);
            }
        }

        // Resolve target path matching GNU patch heuristics:
        let resolved_target: Option<Vec<u8>> = if let Some(op) = orig_operand {
            Some(op.to_vec())
        } else {
            let candidates: [Option<&Vec<u8>>; 2] =
                [fp.old_name.as_ref(), fp.new_name.as_ref()];
            let mut found = None;
            for cand in candidates.into_iter().flatten() {
                if cand.as_slice() == b"/dev/null" {
                    continue;
                }
                let s = strip_path(cand, strip);
                if sys.stat(&s, false).is_ok() {
                    found = Some(s);
                    break;
                }
            }
            if found.is_none() && (force || fp.old_name.as_deref() == Some(b"/dev/null")) {
                // Only auto-create `/dev/null` -> new_name when `-f` or when posix wasn't forcing prompt?
                // Wait: probe showed `./patch -i pcr` with `POSIXLY_CORRECT=1` prints "can't find file to patch" when `created` doesn't exist!
                // Whereas `force` creates it silently, or non-`/dev/null` skips.
                if force {
                    if let Some(nn) = fp.new_name.as_ref().filter(|n| n.as_slice() != b"/dev/null") {
                        found = Some(strip_path(nn, strip));
                    }
                }
            }
            found
        };

        let Some(target) = resolved_target else {
            stdout_msg.extend_from_slice(
                format!(
                    "can't find file to patch at input line {}\n\
Perhaps you should have used the -p or --strip option?\n\
The text leading up to this was:\n\
--------------------------\n",
                    fp.header_start_line
                )
                .as_bytes(),
            );
            for hl in &fp.header_lines {
                stdout_msg.push(b'|');
                stdout_msg.extend_from_slice(hl);
                stdout_msg.push(b'\n');
            }
            stdout_msg.extend_from_slice(b"--------------------------\nFile to patch: \nSkip this patch? [y] \nSkipping patch.\n");
            let n = hunks.len();
            let noun = if n == 1 { "hunk" } else { "hunks" };
            stdout_msg.extend_from_slice(format!("{n} out of {n} {noun} ignored\n").as_bytes());
            any_failed = true;
            continue;
        };

        let existing = sys.read_file(&target).unwrap_or_default();
        let (orig_slices, mut out_trailing_nl) = split_lines_no_eol(&existing);
        let mut lines: Vec<Vec<u8>> = orig_slices.into_iter().map(|s| s.to_vec()).collect();
        if existing.is_empty() {
            out_trailing_nl = true;
        }

        if !quiet {
            let verb = if dry_run { "checking" } else { "patching" };
            stdout_msg.extend_from_slice(format!("{verb} file ").as_bytes());
            stdout_msg.extend_from_slice(&target);
            stdout_msg.push(b'\n');
        }

        let mut cur_min = 0usize;
        let mut cum_offset: isize = 0;
        let mut failed_hunks: Vec<Hunk> = Vec::new();

        for (hidx, hunk) in hunks.iter().enumerate() {
            let hnum = hidx + 1;
            if let Some(def_sym) = ifdef_name.as_ref() {
                let target_idx = hunk
                    .old_start
                    .saturating_sub(1)
                    .saturating_add_signed(cum_offset)
                    .min(lines.len());
                // Trim leading/trailing common lines inside hunk for clean #ifndef block
                let mut lead = 0usize;
                while lead < hunk.old_lines.len()
                    && lead < hunk.new_lines.len()
                    && hunk.old_lines[lead] == hunk.new_lines[lead]
                {
                    lead += 1;
                }
                let mut trail = 0usize;
                while trail < (hunk.old_lines.len() - lead)
                    && trail < (hunk.new_lines.len() - lead)
                    && hunk.old_lines[hunk.old_lines.len() - 1 - trail]
                        == hunk.new_lines[hunk.new_lines.len() - 1 - trail]
                {
                    trail += 1;
                }
                let pos = (target_idx + lead).min(lines.len());
                let old_mid_len = hunk.old_lines.len() - lead - trail;
                let new_mid_len = hunk.new_lines.len() - lead - trail;
                let mut repl = Vec::new();
                repl.push(format!("#ifndef {}", String::from_utf8_lossy(def_sym)).into_bytes());
                repl.extend_from_slice(&hunk.old_lines[lead..lead + old_mid_len]);
                repl.push(b"#else".to_vec());
                repl.extend_from_slice(&hunk.new_lines[lead..lead + new_mid_len]);
                repl.push(b"#endif".to_vec());
                lines.splice(pos..pos + old_mid_len, repl.clone());
                cum_offset += repl.len() as isize - old_mid_len as isize;
                continue;
            }

            let mut adjusted = hunk.clone();
            if cum_offset != 0 {
                adjusted.old_start =
                    adjusted.old_start.saturating_add_signed(cum_offset).max(1);
            }
            if let Some((found_pos, lo, hi)) =
                locate_hunk(&lines, &adjusted, cur_min, max_fuzz, ignore_ws)
            {
                let orig_expected = hunk.old_start.saturating_sub(1) + lo;
                let offset = found_pos as isize - orig_expected as isize;
                let reported_line = (found_pos + 1).saturating_sub(lo);
                let mut fuzz = lo.max(hunk.old_lines.len() - hi);
                if fuzz == 0
                    && hunk.old_start == 1
                    && hunk.ctx_before == 0
                    && hunk.ctx_after > 0
                    && found_pos > 0
                {
                    fuzz = 1;
                }
                if (offset != 0 || fuzz != 0) && !quiet {
                    let mut msg = format!("Hunk #{hnum} succeeded at {reported_line}");
                    if fuzz > 0 {
                        msg.push_str(&format!(" with fuzz {fuzz}"));
                    }
                    if offset != 0 {
                        let unit = if offset.abs() == 1 { "line" } else { "lines" };
                        msg.push_str(&format!(" (offset {offset} {unit})"));
                    }
                    msg.push_str(".\n");
                    stdout_msg.extend_from_slice(msg.as_bytes());
                }
                let old_mid_len = hi - lo;
                let new_lo = lo.min(hunk.new_lines.len());
                let new_hi = hunk.new_lines.len().saturating_sub(hunk.old_lines.len() - hi);
                let new_mid = hunk.new_lines[new_lo..new_hi].to_vec();
                lines.splice(found_pos..found_pos + old_mid_len, new_mid.clone());
                out_trailing_nl = hunk.new_trailing_nl;
                cum_offset += new_mid.len() as isize - old_mid_len as isize;
                cur_min = found_pos + new_mid.len();
            } else if let Some(use_diff3) = merge_diff3 {
                any_failed = true;
                let mut lead = 0usize;
                while lead < hunk.old_lines.len()
                    && lead < hunk.new_lines.len()
                    && hunk.old_lines[lead] == hunk.new_lines[lead]
                {
                    lead += 1;
                }
                let mut trail = 0usize;
                while trail < (hunk.old_lines.len() - lead)
                    && trail < (hunk.new_lines.len() - lead)
                    && hunk.old_lines[hunk.old_lines.len() - 1 - trail]
                        == hunk.new_lines[hunk.new_lines.len() - 1 - trail]
                {
                    trail += 1;
                }
                let target_idx = hunk
                    .old_start
                    .saturating_sub(1)
                    .saturating_add(lead)
                    .saturating_add_signed(cum_offset)
                    .min(lines.len());
                let old_mid = &hunk.old_lines[lead..hunk.old_lines.len() - trail];
                let new_mid = &hunk.new_lines[lead..hunk.new_lines.len() - trail];
                let local_len = old_mid.len().min(lines.len().saturating_sub(target_idx));
                let local_mid = lines[target_idx..target_idx + local_len].to_vec();

                let mut conflict = Vec::new();
                conflict.push(b"<<<<<<<".to_vec());
                conflict.extend_from_slice(&local_mid);
                if use_diff3 {
                    conflict.push(b"|||||||".to_vec());
                    conflict.extend_from_slice(old_mid);
                }
                conflict.push(b"=======".to_vec());
                conflict.extend_from_slice(new_mid);
                conflict.push(b">>>>>>>".to_vec());

                let start_1 = target_idx + 1;
                let end_1 = target_idx + conflict.len();
                lines.splice(target_idx..target_idx + local_len, conflict.clone());
                cum_offset += conflict.len() as isize - local_len as isize;
                if !quiet {
                    stdout_msg.extend_from_slice(
                        format!("Hunk #{hnum} NOT MERGED at {start_1}-{end_1}.\n").as_bytes(),
                    );
                }
            } else {
                any_failed = true;
                failed_hunks.push(hunk.clone());
                if !quiet {
                    stdout_msg.extend_from_slice(
                        format!("Hunk #{hnum} FAILED at {}.\n", hunk.old_start).as_bytes(),
                    );
                }
            }
        }

        if !dry_run {
            let dest = output_file.as_deref().unwrap_or(&target);
            if backup && sys.stat(dest, false).is_ok() {
                let mut bak = dest.to_vec();
                bak.extend_from_slice(&suffix);
                if let Ok(fd) = sys.open_truncate_target(&bak, false) {
                    let _ = sys.ftruncate_fd(fd, 0);
                    let _ = sys.write_fd(fd, &existing);
                    let _ = sys.close_fd(fd);
                }
            }
            let mut final_bytes = Vec::new();
            for (li, ln) in lines.iter().enumerate() {
                final_bytes.extend_from_slice(ln);
                if li + 1 < lines.len() || out_trailing_nl {
                    final_bytes.push(b'\n');
                }
            }
            if remove_empty && final_bytes.is_empty() {
                let _ = sys.unlink(dest);
            } else if let Ok(fd) = sys.open_truncate_target(dest, false) {
                let _ = sys.ftruncate_fd(fd, 0);
                let _ = sys.write_fd(fd, &final_bytes);
                let _ = sys.close_fd(fd);
            }
            if !failed_hunks.is_empty() {
                let rej_path = reject_file.clone().unwrap_or_else(|| {
                    let mut p = target.clone();
                    p.extend_from_slice(b".rej");
                    p
                });
                let mut rej_bytes = Vec::new();
                if fp.kind == DiffKind::Unified {
                    for hl in &fp.header_lines {
                        rej_bytes.extend_from_slice(hl);
                        rej_bytes.push(b'\n');
                    }
                }
                for rh in &failed_hunks {
                    for rl in &rh.raw_lines {
                        rej_bytes.extend_from_slice(rl);
                        rej_bytes.push(b'\n');
                    }
                }
                if let Ok(fd) = sys.open_truncate_target(&rej_path, false) {
                    let _ = sys.ftruncate_fd(fd, 0);
                    let _ = sys.write_fd(fd, &rej_bytes);
                    let _ = sys.close_fd(fd);
                }
                let nf = failed_hunks.len();
                let tot = hunks.len();
                let hunk_word = if nf == 1 { "hunk" } else { "hunks" };
                stdout_msg.extend_from_slice(
                    format!(
                        "{nf} out of {tot} {hunk_word} FAILED -- saving rejects to file {}\n",
                        String::from_utf8_lossy(&rej_path)
                    )
                    .as_bytes(),
                );
            }
        }
    }

    if let Err(c) = write_stdout_checked(sys, program_name, &stdout_msg, 2) {
        return c;
    }
    finish_stdout(sys, program_name, if any_failed { 1 } else { 0 }, 2)
}
