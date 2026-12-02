// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::append_strerror;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::{QuotingStyle, quote_with_style};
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
const OPT_FOLLOW_SYMLINKS: i32 = 266;

const PATCH_SPECS: [OptSpec<'static>; 40] = [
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
    OptSpec { long: "merge", short: None, arg_kind: OptArgKind::Optional, val: OPT_MERGE },
    OptSpec { long: "remove-empty-files", short: Some(b'E'), arg_kind: OptArgKind::None, val: b'E' as i32 },
    OptSpec { long: "set-utc", short: Some(b'Z'), arg_kind: OptArgKind::None, val: b'Z' as i32 },
    OptSpec { long: "set-time", short: Some(b'T'), arg_kind: OptArgKind::None, val: b'T' as i32 },
    OptSpec { long: "backup", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "suffix", short: Some(b'z'), arg_kind: OptArgKind::Required, val: b'z' as i32 },
    OptSpec { long: "prefix", short: Some(b'B'), arg_kind: OptArgKind::Required, val: b'B' as i32 },
    OptSpec { long: "basename-prefix", short: Some(b'Y'), arg_kind: OptArgKind::Required, val: b'Y' as i32 },
    OptSpec { long: "version-control", short: Some(b'V'), arg_kind: OptArgKind::Required, val: b'V' as i32 },
    OptSpec { long: "get", short: Some(b'g'), arg_kind: OptArgKind::Required, val: b'g' as i32 },
    OptSpec { long: "debug", short: Some(b'x'), arg_kind: OptArgKind::Required, val: b'x' as i32 },
    OptSpec { long: "batch", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
    OptSpec { long: "force", short: Some(b'f'), arg_kind: OptArgKind::None, val: b'f' as i32 },
    OptSpec { long: "quiet", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "silent", short: None, arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "dry-run", short: None, arg_kind: OptArgKind::None, val: OPT_DRY_RUN },
    OptSpec { long: "verbose", short: None, arg_kind: OptArgKind::None, val: OPT_VERBOSE },
    OptSpec { long: "binary", short: None, arg_kind: OptArgKind::None, val: OPT_BINARY },
    OptSpec { long: "backup-if-mismatch", short: None, arg_kind: OptArgKind::None, val: OPT_BACKUP_IF_MISMATCH },
    OptSpec { long: "no-backup-if-mismatch", short: None, arg_kind: OptArgKind::None, val: OPT_NO_BACKUP_IF_MISMATCH },
    OptSpec { long: "posix", short: None, arg_kind: OptArgKind::None, val: OPT_POSIX },
    OptSpec { long: "quoting-style", short: None, arg_kind: OptArgKind::Required, val: OPT_QUOTING_STYLE },
    OptSpec { long: "reject-format", short: None, arg_kind: OptArgKind::Required, val: OPT_REJECT_FORMAT },
    OptSpec { long: "read-only", short: None, arg_kind: OptArgKind::Required, val: OPT_READ_ONLY },
    OptSpec { long: "follow-symlinks", short: None, arg_kind: OptArgKind::None, val: OPT_FOLLOW_SYMLINKS },
    OptSpec { long: "directory", short: Some(b'd'), arg_kind: OptArgKind::Required, val: b'd' as i32 },
    OptSpec { long: "version", short: Some(b'v'), arg_kind: OptArgKind::None, val: b'v' as i32 },
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum DiffKind {
    Unified,
    Context,
    Normal,
    Ed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Verbosity {
    Default,
    Silent,
    Verbose,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BackupType {
    None,
    Simple,
    Existing,
    Numbered,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadOnlyBehavior {
    Ignore,
    Warn,
    Fail,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PatchQuotingStyle {
    Literal,
    Shell,
    ShellAlways,
    ShellEscape,
    ShellEscapeAlways,
    C,
    CMaybe,
    Escape,
    Locale,
    CLocale,
}

const QUOTING_CANDIDATES: [(&[u8], PatchQuotingStyle); 10] = [
    (b"literal", PatchQuotingStyle::Literal),
    (b"shell", PatchQuotingStyle::Shell),
    (b"shell-always", PatchQuotingStyle::ShellAlways),
    (b"shell-escape", PatchQuotingStyle::ShellEscape),
    (b"shell-escape-always", PatchQuotingStyle::ShellEscapeAlways),
    (b"c", PatchQuotingStyle::C),
    (b"c-maybe", PatchQuotingStyle::CMaybe),
    (b"escape", PatchQuotingStyle::Escape),
    (b"locale", PatchQuotingStyle::Locale),
    (b"clocale", PatchQuotingStyle::CLocale),
];

const BACKUP_CANDIDATES: [(&[u8], BackupType); 8] = [
    (b"none", BackupType::None),
    (b"off", BackupType::None),
    (b"simple", BackupType::Simple),
    (b"never", BackupType::Simple),
    (b"existing", BackupType::Existing),
    (b"nil", BackupType::Existing),
    (b"numbered", BackupType::Numbered),
    (b"t", BackupType::Numbered),
];

fn quote_patch_name(name: &[u8], style: PatchQuotingStyle, locale: LocaleKind) -> Vec<u8> {
    match style {
        PatchQuotingStyle::Literal => name.to_vec(),
        PatchQuotingStyle::Shell => quote_with_style(name, QuotingStyle::Shell, locale),
        PatchQuotingStyle::ShellAlways => quote_with_style(name, QuotingStyle::ShellAlways, locale),
        PatchQuotingStyle::ShellEscape => quote_with_style(name, QuotingStyle::ShellEscape, locale),
        PatchQuotingStyle::ShellEscapeAlways => {
            quote_with_style(name, QuotingStyle::ShellEscapeAlways, locale)
        }
        PatchQuotingStyle::C => quote_with_style(name, QuotingStyle::C, locale),
        PatchQuotingStyle::CMaybe => {
            let needs_c = name
                .iter()
                .any(|&b| b < 0x20 || b >= 0x7f || matches!(b, b'"' | b'\\' | b' '));
            if needs_c {
                quote_with_style(name, QuotingStyle::C, locale)
            } else {
                name.to_vec()
            }
        }
        PatchQuotingStyle::Escape => {
            let mut out = Vec::with_capacity(name.len() + 4);
            for &b in name {
                match b {
                    0x07 => out.extend_from_slice(b"\\a"),
                    0x08 => out.extend_from_slice(b"\\b"),
                    b'\t' => out.extend_from_slice(b"\\t"),
                    b'\n' => out.extend_from_slice(b"\\n"),
                    0x0b => out.extend_from_slice(b"\\v"),
                    0x0c => out.extend_from_slice(b"\\f"),
                    b'\r' => out.extend_from_slice(b"\\r"),
                    b'\\' => out.extend_from_slice(b"\\\\"),
                    0x20..=0x7e => out.push(b),
                    other => {
                        out.push(b'\\');
                        out.push(b'0' + (other >> 6));
                        out.push(b'0' + ((other >> 3) & 7));
                        out.push(b'0' + (other & 7));
                    }
                }
            }
            out
        }
        PatchQuotingStyle::Locale => quote_with_style(name, QuotingStyle::Locale, locale),
        PatchQuotingStyle::CLocale => quote_with_style(name, QuotingStyle::Locale, LocaleKind::Posix),
    }
}

fn emit_patch_fatal(sys: &mut dyn Sys, prog: &[u8], body: &[u8]) -> i32 {
    let mut msg = Vec::new();
    msg.extend_from_slice(prog);
    msg.extend_from_slice(b": ");
    msg.extend_from_slice(body);
    msg.push(b'\n');
    emit_stderr(sys, &msg);
    2
}

fn emit_patch_usage_err(sys: &mut dyn Sys, prog: &[u8], body: &[u8]) -> i32 {
    let mut msg = Vec::new();
    msg.extend_from_slice(prog);
    msg.extend_from_slice(b": ");
    msg.extend_from_slice(body);
    msg.push(b'\n');
    msg.extend_from_slice(prog);
    msg.extend_from_slice(b": Try '");
    msg.extend_from_slice(prog);
    msg.extend_from_slice(b" --help' for more information.\n");
    emit_stderr(sys, &msg);
    2
}

fn parse_patch_int(s: &[u8], negative_allowed: bool) -> Result<i64, bool> {
    if s.is_empty() {
        return Err(false);
    }
    let mut i = 0usize;
    let mut neg = false;
    if s[0] == b'-' {
        neg = true;
        i += 1;
    } else if s[0] == b'+' {
        i += 1;
    }
    if i >= s.len() || !s[i..].iter().all(|b| b.is_ascii_digit()) {
        return Err(false);
    }
    let text = core::str::from_utf8(s).map_err(|_| false)?;
    let val = text.parse::<i64>().unwrap_or(if neg { i64::MIN } else { i64::MAX });
    if val < 0 && !negative_allowed {
        return Err(true);
    }
    Ok(val)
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
    old_time: Option<(i64, i64)>,
    new_time: Option<(i64, i64)>,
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

fn parse_header_timestamp(ts_raw: &[u8]) -> Option<(i64, i64)> {
    let s = ts_raw.trim_ascii();
    // Format: YYYY-MM-DD HH:MM:SS[.NNNNNNNNN] [+-HHMM]
    if s.len() >= 19 && s[4] == b'-' && s[7] == b'-' && s[10] == b' ' && s[13] == b':' && s[16] == b':' {
        let y: i64 = core::str::from_utf8(&s[0..4]).ok()?.parse().ok()?;
        let mo: i64 = core::str::from_utf8(&s[5..7]).ok()?.parse().ok()?;
        let d: i64 = core::str::from_utf8(&s[8..10]).ok()?.parse().ok()?;
        let hh: i64 = core::str::from_utf8(&s[11..13]).ok()?.parse().ok()?;
        let mm: i64 = core::str::from_utf8(&s[14..16]).ok()?.parse().ok()?;
        let ss: i64 = core::str::from_utf8(&s[17..19]).ok()?.parse().ok()?;
        let mut pos = 19usize;
        let mut nsec = 0i64;
        if pos < s.len() && s[pos] == b'.' {
            pos += 1;
            let mut mult = 100_000_000i64;
            while pos < s.len() && s[pos].is_ascii_digit() {
                if mult > 0 {
                    nsec += ((s[pos] - b'0') as i64) * mult;
                    mult /= 10;
                }
                pos += 1;
            }
        }
        while pos < s.len() && s[pos] == b' ' {
            pos += 1;
        }
        let mut tz_off = 0i64;
        if pos + 5 <= s.len() && (s[pos] == b'+' || s[pos] == b'-') && s[pos + 1..pos + 5].iter().all(|b| b.is_ascii_digit()) {
            let sign = if s[pos] == b'-' { -1i64 } else { 1i64 };
            let tzh: i64 = core::str::from_utf8(&s[pos + 1..pos + 3]).ok()?.parse().ok()?;
            let tzm: i64 = core::str::from_utf8(&s[pos + 3..pos + 5]).ok()?.parse().ok()?;
            tz_off = sign * (tzh * 3600 + tzm * 60);
        }
        let days = rustbox_core::posixtm::days_from_civil(y, mo, d);
        let secs = days * 86400 + hh * 3600 + mm * 60 + ss - tz_off;
        return Some((secs, nsec));
    }
    None
}

fn parse_header_name_and_time(rest: &[u8]) -> (Vec<u8>, Option<(i64, i64)>) {
    let mut start = 0usize;
    while start < rest.len() && rest[start] == b' ' {
        start += 1;
    }
    let slice = &rest[start..];
    if let Some(tab) = slice.iter().position(|&b| b == b'\t') {
        let name = slice[..tab].to_vec();
        let ts = parse_header_timestamp(&slice[tab + 1..]);
        return (name, ts);
    }
    if let Some(sp) = slice.iter().position(|&b| matches!(b, b' ' | b'\r')) {
        return (slice[..sp].to_vec(), None);
    }
    (slice.to_vec(), None)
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

fn parse_ed_header(line: &[u8]) -> Option<(usize, usize, u8)> {
    let (a1, mut pos) = parse_usize_prefix(line)?;
    let a2 = if pos < line.len() && line[pos] == b',' {
        pos += 1;
        let (v, pv) = parse_usize_prefix(&line[pos..])?;
        pos += pv;
        v
    } else {
        a1
    };
    if pos + 1 != line.len() || !matches!(line[pos], b'a' | b'c' | b'd') {
        return None;
    }
    Some((a1, a2, line[pos]))
}

fn parse_patches(patch_bytes: &[u8], forced: Option<DiffKind>) -> Vec<FilePatch> {
    let (lines, _) = split_lines_no_eol(patch_bytes);
    let mut patches = Vec::new();
    let mut i = 0usize;

    while i < lines.len() {
        // Unified header: "--- " followed by "+++ " and "@@ "
        if forced.is_none_or(|f| f == DiffKind::Unified)
            && lines[i].starts_with(b"--- ")
            && i + 1 < lines.len()
            && lines[i + 1].starts_with(b"+++ ")
        {
            let (old_name, old_time) = parse_header_name_and_time(&lines[i][4..]);
            let (new_name, new_time) = parse_header_name_and_time(&lines[i + 1][4..]);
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
                    old_time,
                    new_time,
                    header_lines,
                    header_start_line,
                    hunks,
                });
                continue;
            }
        }

        // Context diff header: "*** " followed by "--- " and "***************"
        if forced.is_none_or(|f| f == DiffKind::Context)
            && lines[i].starts_with(b"*** ")
            && i + 1 < lines.len()
            && lines[i + 1].starts_with(b"--- ")
            && i + 2 < lines.len()
            && lines[i + 2].starts_with(b"***************")
        {
            let (old_name, old_time) = parse_header_name_and_time(&lines[i][4..]);
            let (new_name, new_time) = parse_header_name_and_time(&lines[i + 1][4..]);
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
                    old_time,
                    new_time,
                    header_lines,
                    header_start_line,
                    hunks,
                });
                continue;
            }
        }

        // Normal diff hunk(s): `<n1>[,<n2>](a|c|d)<n3>[,<n4>]`
        if forced.is_none_or(|f| f == DiffKind::Normal)
            && let Some((os, ol, cmd, ns, nl)) = parse_normal_header(lines[i])
        {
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
                old_time: None,
                new_time: None,
                header_lines: Vec::new(),
                header_start_line: 1,
                hunks,
            });
            continue;
        }

        // Ed script hunk(s): `<n1>[,<n2>](a|c|d)`
        if forced.is_none_or(|f| f == DiffKind::Ed)
            && let Some((a1, a2, cmd)) = parse_ed_header(lines[i])
        {
            let mut hunks = Vec::new();
            let mut cur_hdr = (a1, a2, cmd);
            loop {
                let (a1, a2, cmd) = cur_hdr;
                let mut raw_lines = alloc::vec![lines[i].to_vec()];
                i += 1;
                let mut new_lines = Vec::new();
                if cmd == b'a' || cmd == b'c' {
                    while i < lines.len() {
                        raw_lines.push(lines[i].to_vec());
                        if lines[i] == b"." {
                            i += 1;
                            break;
                        }
                        new_lines.push(lines[i].to_vec());
                        i += 1;
                    }
                }
                let old_len = if cmd == b'a' { 0 } else { a2 - a1 + 1 };
                let new_len = new_lines.len();
                hunks.push(Hunk {
                    old_start: a1,
                    old_len,
                    new_start: a1,
                    new_len,
                    old_lines: Vec::new(),
                    new_lines,
                    ctx_before: 0,
                    ctx_after: 0,
                    old_trailing_nl: true,
                    new_trailing_nl: true,
                    raw_lines,
                });
                if i < lines.len() {
                    if let Some(nxt) = parse_ed_header(lines[i]) {
                        cur_hdr = nxt;
                        continue;
                    }
                }
                break;
            }
            patches.push(FilePatch {
                kind: DiffKind::Ed,
                old_name: None,
                new_name: None,
                old_time: None,
                new_time: None,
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

fn strip_patch_cr_if_crlf(raw: &[u8]) -> (Vec<u8>, bool) {
    let mut has_crlf = false;
    for i in 0..raw.len().saturating_sub(1) {
        if raw[i] == b'\r' && raw[i + 1] == b'\n' {
            has_crlf = true;
            break;
        }
    }
    if !has_crlf {
        return (raw.to_vec(), false);
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'\r' && i + 1 < raw.len() && raw[i + 1] == b'\n' {
            i += 1;
            continue;
        }
        out.push(raw[i]);
        i += 1;
    }
    (out, true)
}

fn find_max_numbered_backup(sys: &dyn Sys, dest: &[u8]) -> Option<usize> {
    let (dir, base) = match dest.iter().rposition(|&b| b == b'/') {
        Some(pos) => (&dest[..pos], &dest[pos + 1..]),
        None => (&b"."[..], dest),
    };
    let dir_arg = if dir.is_empty() { b"/" } else { dir };
    let entries = sys.read_dir(dir_arg).ok()?;
    let mut max_n: Option<usize> = None;
    for (name, _) in entries {
        if let Some(rest) = name.strip_prefix(base) {
            if let Some(mid) = rest.strip_prefix(b".~").and_then(|r| r.strip_suffix(b"~")) {
                if !mid.is_empty() && mid.iter().all(|b| b.is_ascii_digit()) {
                    if let Ok(n) = core::str::from_utf8(mid).unwrap_or("").parse::<usize>() {
                        max_n = Some(max_n.map_or(n, |m| m.max(n)));
                    }
                }
            }
        }
    }
    max_n
}

fn compute_backup_path(
    sys: &dyn Sys,
    dest: &[u8],
    backup_type: BackupType,
    origprae: Option<&[u8]>,
    origbase: Option<&[u8]>,
    origsuff: Option<&[u8]>,
    simple_suffix: &[u8],
) -> Option<Vec<u8>> {
    if origprae.is_some() || origbase.is_some() || origsuff.is_some() {
        let p = origprae.unwrap_or(b"");
        let b = origbase.unwrap_or(b"");
        let s = origsuff.unwrap_or(b"");
        let split_pos = dest.iter().rposition(|&ch| ch == b'/').map_or(0, |idx| idx + 1);
        let mut out = Vec::with_capacity(p.len() + dest.len() + b.len() + s.len());
        out.extend_from_slice(p);
        out.extend_from_slice(&dest[..split_pos]);
        out.extend_from_slice(b);
        out.extend_from_slice(&dest[split_pos..]);
        out.extend_from_slice(s);
        return Some(out);
    }
    match backup_type {
        BackupType::None => None,
        BackupType::Simple => {
            let mut out = dest.to_vec();
            out.extend_from_slice(simple_suffix);
            Some(out)
        }
        BackupType::Numbered => {
            let next = find_max_numbered_backup(sys, dest).map_or(1, |m| m + 1);
            let mut out = dest.to_vec();
            out.extend_from_slice(format!(".~{next}~").as_bytes());
            Some(out)
        }
        BackupType::Existing => {
            if let Some(m) = find_max_numbered_backup(sys, dest) {
                let mut out = dest.to_vec();
                out.extend_from_slice(format!(".~{}~", m + 1).as_bytes());
                Some(out)
            } else {
                let mut out = dest.to_vec();
                out.extend_from_slice(simple_suffix);
                Some(out)
            }
        }
    }
}

fn format_reject_file(
    fp: &FilePatch,
    failed_hunks: &[Hunk],
    reject_format: Option<DiffKind>,
    target: &[u8],
) -> Vec<u8> {
    let mut rej = Vec::new();
    let eff = reject_format.unwrap_or(match fp.kind {
        DiffKind::Unified => DiffKind::Unified,
        _ => DiffKind::Context,
    });
    if eff == fp.kind && matches!(fp.kind, DiffKind::Unified | DiffKind::Context) {
        for hl in &fp.header_lines {
            rej.extend_from_slice(hl);
            rej.push(b'\n');
        }
        for rh in failed_hunks {
            for rl in &rh.raw_lines {
                rej.extend_from_slice(rl);
                rej.push(b'\n');
            }
        }
        return rej;
    }

    let old_n = fp.old_name.as_deref().unwrap_or(target);
    let new_n = fp.new_name.as_deref().unwrap_or(target);
    if eff == DiffKind::Unified {
        rej.extend_from_slice(b"--- ");
        rej.extend_from_slice(old_n);
        rej.push(b'\n');
        rej.extend_from_slice(b"+++ ");
        rej.extend_from_slice(new_n);
        rej.push(b'\n');
        for rh in failed_hunks {
            rej.extend_from_slice(
                format!(
                    "@@ -{},{} +{},{} @@\n",
                    rh.old_start, rh.old_len, rh.new_start, rh.new_len
                )
                .as_bytes(),
            );
            for ol in &rh.old_lines {
                rej.push(b'-');
                rej.extend_from_slice(ol);
                rej.push(b'\n');
            }
            for nl in &rh.new_lines {
                rej.push(b'+');
                rej.extend_from_slice(nl);
                rej.push(b'\n');
            }
        }
    } else {
        rej.extend_from_slice(b"*** ");
        rej.extend_from_slice(old_n);
        rej.push(b'\n');
        rej.extend_from_slice(b"--- ");
        rej.extend_from_slice(new_n);
        rej.push(b'\n');
        for rh in failed_hunks {
            rej.extend_from_slice(b"***************\n");
            let o_end = if rh.old_len == 0 {
                0
            } else {
                rh.old_start + rh.old_len - 1
            };
            let n_end = if rh.new_len == 0 {
                0
            } else {
                rh.new_start + rh.new_len - 1
            };
            if rh.old_len <= 1 {
                rej.extend_from_slice(format!("*** {} ****\n", rh.old_start).as_bytes());
            } else {
                rej.extend_from_slice(format!("*** {},{o_end} ****\n", rh.old_start).as_bytes());
            }
            if !rh.old_lines.is_empty() {
                let tag = if rh.new_lines.is_empty() { b"- " } else { b"! " };
                for ol in &rh.old_lines {
                    rej.extend_from_slice(tag);
                    rej.extend_from_slice(ol);
                    rej.push(b'\n');
                }
            }
            if rh.new_len <= 1 {
                rej.extend_from_slice(format!("--- {} ----\n", rh.new_start).as_bytes());
            } else {
                rej.extend_from_slice(format!("--- {},{n_end} ----\n", rh.new_start).as_bytes());
            }
            if !rh.new_lines.is_empty() {
                let tag = if rh.old_lines.is_empty() { b"+ " } else { b"! " };
                for nl in &rh.new_lines {
                    rej.extend_from_slice(tag);
                    rej.extend_from_slice(nl);
                    rej.push(b'\n');
                }
            }
        }
    }
    rej
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let loc = current_locale(sys);
    let mut posixly_correct = is_posixly_correct(sys);
    let mut strip: Option<usize> = None;
    let mut max_fuzz = 2usize;
    let mut ignore_ws = false;
    let mut reverse = false;
    let mut forward = false;
    let mut dry_run = false;
    let mut verbosity = Verbosity::Default;
    let mut force = false;
    let mut batch = false;
    let mut backup = false;
    let mut backup_if_mismatch_spec: Option<bool> = None;
    let mut origprae: Option<Vec<u8>> = None;
    let mut origbase: Option<Vec<u8>> = None;
    let mut origsuff: Option<Vec<u8>> = None;
    let mut simple_suffix: Vec<u8> = sys
        .env_var(b"SIMPLE_BACKUP_SUFFIX")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| b".orig".to_vec());
    let mut version_control: Option<Vec<u8>> = sys
        .env_var(b"PATCH_VERSION_CONTROL")
        .or_else(|| sys.env_var(b"VERSION_CONTROL"));
    let mut version_control_ctx: &[u8] = if sys.env_var(b"PATCH_VERSION_CONTROL").is_some() {
        b"$PATCH_VERSION_CONTROL"
    } else {
        b"$VERSION_CONTROL"
    };
    let mut patch_get: i64 = match sys.env_var(b"PATCH_GET") {
        Some(v) => match parse_patch_int(&v, true) {
            Ok(n) => n,
            Err(_) => {
                let mut body = b"PATCH_GET value ".to_vec();
                body.extend_from_slice(&quote_patch_name(&v, PatchQuotingStyle::Shell, loc));
                body.extend_from_slice(b" is not a number");
                return emit_patch_fatal(sys, program_name, &body);
            }
        },
        None => 0,
    };
    let mut debug_flags: i64 = 0;
    let mut no_strip_trailing_cr = false;
    let mut follow_symlinks = false;
    let mut read_only_behavior = ReadOnlyBehavior::Warn;
    let mut reject_format: Option<DiffKind> = None;
    let mut forced_diff_type: Option<DiffKind> = None;
    let mut set_time = false;
    let mut set_utc = false;
    let mut quoting_style = sys
        .env_var(b"QUOTING_STYLE")
        .and_then(|v| argmatch(&v, &QUOTING_CANDIDATES).ok())
        .unwrap_or(PatchQuotingStyle::Shell);
    let mut remove_empty = false;
    let mut input_patch: Option<Vec<u8>> = None;
    let mut output_file: Option<Vec<u8>> = None;
    let mut reject_file: Option<Vec<u8>> = None;
    let mut ifdef_name: Option<Vec<u8>> = None;
    let mut merge_diff3: Option<bool> = None;
    let mut dir: Option<Vec<u8>> = None;

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &PATCH_SPECS,
        GetoptMode::Permute,
        posixly_correct,
        loc,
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
                match parse_patch_int(a, false) {
                    Ok(v) => strip = Some(v as usize),
                    Err(neg) => {
                        let mut body = b"strip count ".to_vec();
                        body.extend_from_slice(&quote_patch_name(a, quoting_style, loc));
                        body.extend_from_slice(if neg { b" is negative" } else { b" is not a number" });
                        return emit_patch_fatal(sys, program_name, &body);
                    }
                }
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'F' as i32 => {
                match parse_patch_int(a, false) {
                    Ok(v) => max_fuzz = v as usize,
                    Err(neg) => {
                        let mut body = b"fuzz factor ".to_vec();
                        body.extend_from_slice(&quote_patch_name(a, quoting_style, loc));
                        body.extend_from_slice(if neg { b" is negative" } else { b" is not a number" });
                        return emit_patch_fatal(sys, program_name, &body);
                    }
                }
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'g' as i32 => {
                match parse_patch_int(a, true) {
                    Ok(v) => patch_get = v,
                    Err(_) => {
                        let mut body = b"get option value ".to_vec();
                        body.extend_from_slice(&quote_patch_name(a, quoting_style, loc));
                        body.extend_from_slice(b" is not a number");
                        return emit_patch_fatal(sys, program_name, &body);
                    }
                }
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'x' as i32 => {
                match parse_patch_int(a, true) {
                    Ok(v) => debug_flags = v,
                    Err(_) => {
                        let mut body = b"debugging option ".to_vec();
                        body.extend_from_slice(&quote_patch_name(a, quoting_style, loc));
                        body.extend_from_slice(b" is not a number");
                        return emit_patch_fatal(sys, program_name, &body);
                    }
                }
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'V' as i32 => {
                version_control = Some(a.to_vec());
                version_control_ctx = b"--version-control or -V option";
            }
            OptEvent::Option { val, .. } if val == b'l' as i32 => ignore_ws = true,
            OptEvent::Option { val, .. } if val == b'c' as i32 => {
                forced_diff_type = Some(DiffKind::Context);
            }
            OptEvent::Option { val, .. } if val == b'e' as i32 => {
                forced_diff_type = Some(DiffKind::Ed);
            }
            OptEvent::Option { val, .. } if val == b'n' as i32 => {
                forced_diff_type = Some(DiffKind::Normal);
            }
            OptEvent::Option { val, .. } if val == b'u' as i32 => {
                forced_diff_type = Some(DiffKind::Unified);
            }
            OptEvent::Option { val, .. } if val == b'R' as i32 => reverse = true,
            OptEvent::Option { val, .. } if val == b'N' as i32 => forward = true,
            OptEvent::Option { val: OPT_DRY_RUN, .. } => dry_run = true,
            OptEvent::Option { val: OPT_VERBOSE, .. } => verbosity = Verbosity::Verbose,
            OptEvent::Option { val: OPT_BINARY, .. } => no_strip_trailing_cr = true,
            OptEvent::Option { val: OPT_BACKUP_IF_MISMATCH, .. } => {
                backup_if_mismatch_spec = Some(true);
            }
            OptEvent::Option { val: OPT_NO_BACKUP_IF_MISMATCH, .. } => {
                backup_if_mismatch_spec = Some(false);
            }
            OptEvent::Option { val: OPT_POSIX, .. } => posixly_correct = true,
            OptEvent::Option { val: OPT_FOLLOW_SYMLINKS, .. } => follow_symlinks = true,
            OptEvent::Option { val: OPT_QUOTING_STYLE, arg: Some(a) } => {
                match argmatch(a, &QUOTING_CANDIDATES) {
                    Ok(qs) => quoting_style = qs,
                    Err(err) => {
                        let msg = format_argmatch_error(
                            program_name,
                            b"quoting style",
                            a,
                            &QUOTING_CANDIDATES,
                            err,
                            loc,
                        );
                        emit_stderr(sys, &msg);
                        return 2;
                    }
                }
            }
            OptEvent::Option { val: OPT_REJECT_FORMAT, arg: Some(a) } => {
                if a == b"context" {
                    reject_format = Some(DiffKind::Context);
                } else if a == b"unified" {
                    reject_format = Some(DiffKind::Unified);
                } else {
                    return emit_patch_usage_err(sys, program_name, b"invalid reject format");
                }
            }
            OptEvent::Option { val: OPT_READ_ONLY, arg: Some(a) } => {
                if a == b"ignore" {
                    read_only_behavior = ReadOnlyBehavior::Ignore;
                } else if a == b"warn" {
                    read_only_behavior = ReadOnlyBehavior::Warn;
                } else if a == b"fail" {
                    read_only_behavior = ReadOnlyBehavior::Fail;
                } else {
                    return emit_patch_usage_err(sys, program_name, b"invalid --read-only behavior");
                }
            }
            OptEvent::Option { val, .. } if val == b's' as i32 => verbosity = Verbosity::Silent,
            OptEvent::Option { val, .. } if val == b'f' as i32 => force = true,
            OptEvent::Option { val, .. } if val == b't' as i32 => batch = true,
            OptEvent::Option { val, .. } if val == b'b' as i32 => backup = true,
            OptEvent::Option { val, arg: Some(a) } if val == b'B' as i32 => {
                if a.is_empty() {
                    return emit_patch_fatal(sys, program_name, b"backup prefix is empty");
                }
                origprae = Some(a.to_vec());
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'Y' as i32 => {
                if a.is_empty() {
                    return emit_patch_fatal(sys, program_name, b"backup basename prefix is empty");
                }
                origbase = Some(a.to_vec());
            }
            OptEvent::Option { val, arg: Some(a) } if val == b'z' as i32 => {
                if a.is_empty() {
                    return emit_patch_fatal(sys, program_name, b"backup suffix is empty");
                }
                origsuff = Some(a.to_vec());
                simple_suffix = a.to_vec();
            }
            OptEvent::Option { val, .. } if val == b'E' as i32 => remove_empty = true,
            OptEvent::Option { val, .. } if val == b'T' as i32 => set_time = true,
            OptEvent::Option { val, .. } if val == b'Z' as i32 => set_utc = true,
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
            OptEvent::Option { val: OPT_MERGE, arg } => {
                match arg {
                    None | Some(b"merge") => merge_diff3 = Some(false),
                    Some(b"diff3") => merge_diff3 = Some(true),
                    Some(_) => {
                        return emit_patch_usage_err(sys, program_name, b"invalid merge style");
                    }
                }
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

    let backup_if_mismatch = backup_if_mismatch_spec.unwrap_or(!posixly_correct);
    let backup_type = if backup || backup_if_mismatch {
        match version_control.as_deref() {
            None | Some(b"") => BackupType::Existing,
            Some(vc) => match argmatch(vc, &BACKUP_CANDIDATES) {
                Ok(bt) => bt,
                Err(err) => {
                    let msg = format_argmatch_error(
                        program_name,
                        version_control_ctx,
                        vc,
                        &BACKUP_CANDIDATES,
                        err,
                        loc,
                    );
                    emit_stderr(sys, &msg);
                    return 2;
                }
            },
        }
    } else {
        BackupType::None
    };

    let operands = parsed.operands;
    if operands.len() > 2 {
        let mut body = quote_patch_name(operands[2], quoting_style, loc);
        body.extend_from_slice(b": extra operand");
        return emit_patch_usage_err(sys, program_name, &body);
    }

    if let Some(d) = dir {
        if let Err(e) = sys.chdir(&d) {
            let mut msg = Vec::new();
            msg.extend_from_slice(program_name);
            msg.extend_from_slice(b": Can't change to directory ");
            msg.extend_from_slice(&quote_patch_name(&d, quoting_style, loc));
            msg.extend_from_slice(b": ");
            append_strerror(&mut msg, e);
            msg.push(b'\n');
            emit_stderr(sys, &msg);
            return 2;
        }
    }

    let orig_operand = operands.first().copied();
    let patch_path_op = operands.get(1).copied();
    let raw_patch_bytes = if let Some(ip) = input_patch {
        if ip == b"-" {
            read_stdin_all(sys)
        } else {
            match sys.read_file(&ip) {
                Ok(d) => d,
                Err(e) => {
                    let mut msg = Vec::new();
                    msg.extend_from_slice(program_name);
                    msg.extend_from_slice(b": **** Can't open patch file ");
                    msg.extend_from_slice(&quote_patch_name(&ip, quoting_style, loc));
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
                msg.extend_from_slice(&quote_patch_name(pp, quoting_style, loc));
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

    let (patch_bytes, stripped_cr) = if no_strip_trailing_cr {
        (raw_patch_bytes, false)
    } else {
        strip_patch_cr_if_crlf(&raw_patch_bytes)
    };

    let patches = parse_patches(&patch_bytes, forced_diff_type);
    let _ = (batch, patch_get, debug_flags);
    let mut stdout_msg = Vec::new();
    let mut any_failed = false;

    for (pidx, fp) in patches.iter().enumerate() {
        let quiet = verbosity == Verbosity::Silent;
        let verbose = verbosity == Verbosity::Verbose;
        if verbose {
            let kind_str = match fp.kind {
                DiffKind::Unified => "a unified diff",
                DiffKind::Context => "a context diff",
                DiffKind::Normal => "a normal diff",
                DiffKind::Ed => "an ed script",
            };
            let intro = if pidx == 0 {
                "Hmm...  Looks like "
            } else {
                "Hmm...  The next patch looks like "
            };
            stdout_msg.extend_from_slice(format!("{intro}{kind_str} to me...\n").as_bytes());
        }
        if stripped_cr && !quiet {
            stdout_msg.extend_from_slice(
                b"(Stripping trailing CRs from patch; use --binary to disable.)\n",
            );
        }

        let mut hunks = fp.hunks.clone();
        if reverse {
            for h in &mut hunks {
                core::mem::swap(&mut h.old_start, &mut h.new_start);
                core::mem::swap(&mut h.old_len, &mut h.new_len);
                core::mem::swap(&mut h.old_lines, &mut h.new_lines);
                core::mem::swap(&mut h.old_trailing_nl, &mut h.new_trailing_nl);
            }
        }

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
                if sys.stat(&s, follow_symlinks).is_ok() {
                    found = Some(s);
                    break;
                }
            }
            if found.is_none() && (force || fp.old_name.as_deref() == Some(b"/dev/null")) {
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
            stdout_msg.extend_from_slice(
                b"--------------------------\nFile to patch: \nSkip this patch? [y] \nSkipping patch.\n",
            );
            let n = hunks.len();
            let noun = if n == 1 { "hunk" } else { "hunks" };
            stdout_msg.extend_from_slice(format!("{n} out of {n} {noun} ignored\n").as_bytes());
            any_failed = true;
            continue;
        };

        let qtarget = quote_patch_name(&target, quoting_style, loc);
        let target_stat = sys.stat(&target, follow_symlinks);
        if read_only_behavior != ReadOnlyBehavior::Ignore
            && let Ok(st) = target_stat
            && (st.mode & 0o170000) != 0o120000
            && sys.euidaccess(&target, 2).is_err()
        {
            stdout_msg.extend_from_slice(b"File ");
            stdout_msg.extend_from_slice(&qtarget);
            stdout_msg.extend_from_slice(b" is read-only; ");
            if read_only_behavior == ReadOnlyBehavior::Warn {
                stdout_msg.extend_from_slice(b"trying to patch anyway\n");
            } else {
                stdout_msg.extend_from_slice(b"refusing to patch\n");
                any_failed = true;
                continue;
            }
        }

        let existing = sys.read_file(&target).unwrap_or_default();
        let (orig_slices, mut out_trailing_nl) = split_lines_no_eol(&existing);
        let mut lines: Vec<Vec<u8>> = orig_slices.into_iter().map(|s| s.to_vec()).collect();
        if existing.is_empty() {
            out_trailing_nl = true;
        }

        if !quiet {
            let verb = if dry_run { "checking" } else { "patching" };
            stdout_msg.extend_from_slice(format!("{verb} file ").as_bytes());
            stdout_msg.extend_from_slice(&qtarget);
            stdout_msg.push(b'\n');
        }

        let mut cur_min = 0usize;
        let mut cum_offset: isize = 0;
        let mut mismatch = false;
        let mut failed_hunks: Vec<Hunk> = Vec::new();

        if fp.kind == DiffKind::Ed {
            // Ed scripts apply in reverse line order unless already reversed
            for hunk in hunks.iter() {
                let start0 = hunk.old_start.saturating_sub(1);
                if hunk.old_len == 0 {
                    let pos = hunk.old_start.min(lines.len());
                    lines.splice(pos..pos, hunk.new_lines.clone());
                } else if start0 + hunk.old_len <= lines.len() {
                    lines.splice(start0..start0 + hunk.old_len, hunk.new_lines.clone());
                } else {
                    any_failed = true;
                    failed_hunks.push(hunk.clone());
                    mismatch = true;
                }
            }
        } else {
            for (hidx, hunk) in hunks.iter().enumerate() {
                let hnum = hidx + 1;
                if let Some(def_sym) = ifdef_name.as_ref() {
                    let target_idx = hunk
                        .old_start
                        .saturating_sub(1)
                        .saturating_add_signed(cum_offset)
                        .min(lines.len());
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
                    if offset != 0 || fuzz != 0 {
                        mismatch = true;
                    }
                    if verbose || ((offset != 0 || fuzz != 0) && !quiet) {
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
                } else if forward {
                    let mut rev_hunk = adjusted.clone();
                    core::mem::swap(&mut rev_hunk.old_start, &mut rev_hunk.new_start);
                    core::mem::swap(&mut rev_hunk.old_len, &mut rev_hunk.new_len);
                    core::mem::swap(&mut rev_hunk.old_lines, &mut rev_hunk.new_lines);
                    if locate_hunk(&lines, &rev_hunk, cur_min, max_fuzz, ignore_ws).is_some() {
                        if !quiet {
                            stdout_msg.extend_from_slice(
                                b"Reversed (or previously applied) patch detected!  Skipping patch.\n",
                            );
                        }
                        break;
                    }
                    mismatch = true;
                    any_failed = true;
                    failed_hunks.push(hunk.clone());
                    if !quiet {
                        stdout_msg.extend_from_slice(
                            format!("Hunk #{hnum} FAILED at {}.\n", hunk.old_start).as_bytes(),
                        );
                    }
                } else if let Some(use_diff3) = merge_diff3 {
                    mismatch = true;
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
                    mismatch = true;
                    any_failed = true;
                    failed_hunks.push(hunk.clone());
                    if !quiet {
                        stdout_msg.extend_from_slice(
                            format!("Hunk #{hnum} FAILED at {}.\n", hunk.old_start).as_bytes(),
                        );
                    }
                }
            }
        }

        if !dry_run {
            let dest = output_file.as_deref().unwrap_or(&target);
            let need_backup =
                backup || (backup_if_mismatch && (mismatch || !failed_hunks.is_empty()));
            if need_backup && sys.stat(dest, follow_symlinks).is_ok() {
                if let Some(bak) = compute_backup_path(
                    sys,
                    dest,
                    backup_type,
                    origprae.as_deref(),
                    origbase.as_deref(),
                    origsuff.as_deref(),
                    &simple_suffix,
                ) {
                    if let Ok(fd) = sys.open_truncate_target(&bak, false) {
                        let _ = sys.ftruncate_fd(fd, 0);
                        let _ = sys.write_fd(fd, &existing);
                        let _ = sys.close_fd(fd);
                    }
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
            } else {
                if let Ok(fd) = sys.open_truncate_target(dest, false) {
                    let _ = sys.ftruncate_fd(fd, 0);
                    let _ = sys.write_fd(fd, &final_bytes);
                    let _ = sys.close_fd(fd);
                }
                if set_time || set_utc {
                    let target_ts = if reverse { fp.old_time } else { fp.new_time };
                    if let Some(ts) = target_ts {
                        let _ = sys.utimensat_path(None, Some(dest), Some([ts, ts]), false);
                    }
                }
            }
            if !failed_hunks.is_empty() {
                let rej_path = reject_file.clone().unwrap_or_else(|| {
                    let mut p = target.clone();
                    p.extend_from_slice(b".rej");
                    p
                });
                let rej_bytes = format_reject_file(fp, &failed_hunks, reject_format, &target);
                if let Ok(fd) = sys.open_truncate_target(&rej_path, false) {
                    let _ = sys.ftruncate_fd(fd, 0);
                    let _ = sys.write_fd(fd, &rej_bytes);
                    let _ = sys.close_fd(fd);
                }
                let nf = failed_hunks.len();
                let tot = hunks.len();
                let hunk_word = if nf == 1 { "hunk" } else { "hunks" };
                stdout_msg.extend_from_slice(
                    format!("{nf} out of {tot} {hunk_word} FAILED -- saving rejects to file ")
                        .as_bytes(),
                );
                stdout_msg.extend_from_slice(&quote_patch_name(&rej_path, quoting_style, loc));
                stdout_msg.push(b'\n');
            }
        }
    }

    if verbosity == Verbosity::Verbose {
        stdout_msg.extend_from_slice(b"done\n");
    }

    if let Err(c) = write_stdout_checked(sys, program_name, &stdout_msg, 2) {
        return c;
    }
    finish_stdout(sys, program_name, if any_failed { 1 } else { 0 }, 2)
}
