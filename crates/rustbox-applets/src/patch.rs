// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rustbox_core::argmatch::{argmatch, format_argmatch_error};
use rustbox_core::diag::append_strerror;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::{QuotingStyle, quote_with_style};
use rustbox_core::text_diff::{DiffOp, diff_by, split_lines_no_eol};
use rustbox_sys::{FileStat, Sys};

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
    msg.extend_from_slice(b": **** ");
    msg.extend_from_slice(body);
    msg.push(b'\n');
    emit_stderr(sys, &msg);
    2
}

fn emit_patch_write_fatal(
    sys: &mut dyn Sys,
    prog: &[u8],
    path: &[u8],
    errno: i32,
    quoting_style: PatchQuotingStyle,
    loc: LocaleKind,
) -> i32 {
    let mut msg = b"Can't create file ".to_vec();
    msg.extend_from_slice(&quote_patch_name(path, quoting_style, loc));
    msg.extend_from_slice(b" : ");
    append_strerror(&mut msg, errno);
    emit_patch_fatal(sys, prog, &msg)
}

static PATCH_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

fn normalize_patch_key(path: &[u8]) -> Vec<u8> {
    let is_abs = path.starts_with(b"/");
    let mut parts: Vec<&[u8]> = Vec::new();
    for seg in path.split(|&b| b == b'/') {
        if seg.is_empty() || seg == b"." {
            continue;
        }
        parts.push(seg);
    }
    let mut out = Vec::new();
    if is_abs {
        out.push(b'/');
    }
    for (idx, p) in parts.iter().enumerate() {
        if idx > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(p);
    }
    if out.is_empty() {
        out.push(b'.');
    }
    out
}

fn open_patch_parent_nofollow(sys: &mut dyn Sys, dest: &[u8]) -> Result<(i32, bool, Vec<u8>), i32> {
    if dest.is_empty() || dest.contains(&0) {
        return Err(22);
    }
    let (mut cur_dfd, mut owns_fd, sub) = if dest.starts_with(b"/") {
        (sys.open_dir_at(rustbox_sys::AT_FDCWD, b"/", false)?, true, &dest[1..])
    } else {
        (rustbox_sys::AT_FDCWD, false, dest)
    };
    let comps: Vec<&[u8]> = sub
        .split(|&b| b == b'/')
        .filter(|c| !c.is_empty() && *c != b".")
        .collect();
    if comps.is_empty() || (!dest.starts_with(b"/") && comps.contains(&b"..".as_slice())) {
        if owns_fd {
            let _ = sys.close_fd(cur_dfd);
        }
        return Err(1);
    }
    for &part in &comps[..comps.len() - 1] {
        let next = match sys.open_dir_at(cur_dfd, part, true) {
            Ok(fd) => fd,
            Err(2) => {
                match sys.mkdir_at(cur_dfd, part, 0o777) {
                    Ok(()) | Err(17) => {}
                    Err(e) => {
                        if owns_fd {
                            let _ = sys.close_fd(cur_dfd);
                        }
                        return Err(e);
                    }
                }
                match sys.open_dir_at(cur_dfd, part, true) {
                    Ok(fd) => fd,
                    Err(e) => {
                        if owns_fd {
                            let _ = sys.close_fd(cur_dfd);
                        }
                        return Err(e);
                    }
                }
            }
            Err(e) => {
                if owns_fd {
                    let _ = sys.close_fd(cur_dfd);
                }
                return Err(e);
            }
        };
        if owns_fd {
            let _ = sys.close_fd(cur_dfd);
        }
        cur_dfd = next;
        owns_fd = true;
    }
    Ok((cur_dfd, owns_fd, comps[comps.len() - 1].to_vec()))
}

fn write_patch_target_atomic(
    sys: &mut dyn Sys,
    dest: &[u8],
    data: &[u8],
    append: bool,
    mode: Option<u32>,
    mtime: Option<(i64, i64)>,
) -> Result<(), i32> {
    if !append && !dest.starts_with(b"/") {
        match open_patch_parent_nofollow(sys, dest) {
            Ok((pfd, owns, leaf)) => {
                if let Ok(st) = sys.fstat_at(pfd, &leaf, false) {
                    if (st.mode & 0o170000) == 0o040000 {
                        if owns {
                            let _ = sys.close_fd(pfd);
                        }
                        return Err(21);
                    }
                }
                let pid = sys.getpid();
                let mut opened: Option<(Vec<u8>, i32)> = None;
                let mut last_err = 17i32;
                for _ in 0..64 {
                    let seq = PATCH_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
                    let tmp_leaf = format!(".patch.tmp.{pid}.{seq}").into_bytes();
                    match sys.open_create_at_nofollow(pfd, &tmp_leaf, 0o600, true, true) {
                        Ok(fd) => {
                            opened = Some((tmp_leaf, fd));
                            break;
                        }
                        Err(e) => last_err = e,
                    }
                }
                if let Some((tmp_leaf, fd)) = opened {
                    let mut off = 0usize;
                    while off < data.len() {
                        match sys.write_fd_partial(fd, &data[off..]) {
                            Ok(0) => {
                                let _ = sys.close_fd(fd);
                                let _ = sys.unlink_at(pfd, &tmp_leaf, false);
                                if owns {
                                    let _ = sys.close_fd(pfd);
                                }
                                return Err(5);
                            }
                            Ok(n) => off += n,
                            Err(e) => {
                                let _ = sys.close_fd(fd);
                                let _ = sys.unlink_at(pfd, &tmp_leaf, false);
                                if owns {
                                    let _ = sys.close_fd(pfd);
                                }
                                return Err(e);
                            }
                        }
                    }
                    if let Some(m) = mode {
                        let _ = sys.fchmod_fd(fd, m & 0o0777);
                    } else {
                        let _ = sys.fchmod_fd(fd, 0o644);
                    }
                    if let Some(ts) = mtime {
                        let _ = sys.utimensat_path(Some(fd), None, Some([ts, ts]), false);
                    }
                    if let Err(e) = sys.close_fd(fd) {
                        let _ = sys.unlink_at(pfd, &tmp_leaf, false);
                        if owns {
                            let _ = sys.close_fd(pfd);
                        }
                        return Err(e);
                    }
                    let ren = sys.rename_at(pfd, &tmp_leaf, pfd, &leaf);
                    if ren.is_err() {
                        let _ = sys.unlink_at(pfd, &tmp_leaf, false);
                    }
                    if owns {
                        let _ = sys.close_fd(pfd);
                    }
                    return ren;
                }
                if owns {
                    let _ = sys.close_fd(pfd);
                }
                if last_err != 38 {
                    return Err(last_err);
                }
            }
            Err(38) => {}
            Err(e) => return Err(e),
        }
    }
    if let Ok(st) = sys.stat(dest, false) {
        if (st.mode & 0o170000) == 0o040000 {
            return Err(21);
        }
    }
    if append {
        let fd = sys.open_write_target(dest, true)?;
        let mut off = 0usize;
        while off < data.len() {
            match sys.write_fd_partial(fd, &data[off..]) {
                Ok(0) => {
                    let _ = sys.close_fd(fd);
                    return Err(5);
                }
                Ok(n) => off += n,
                Err(e) => {
                    let _ = sys.close_fd(fd);
                    return Err(e);
                }
            }
        }
        sys.close_fd(fd)?;
    } else {
        let slash_pos = dest.iter().rposition(|&b| b == b'/');
        let dir_prefix = slash_pos.map_or(&b""[..], |idx| &dest[..=idx]);
        let pid = sys.getpid();
        let mut opened: Option<(Vec<u8>, i32)> = None;
        let mut last_err = 17i32;
        for _ in 0..64 {
            let seq = PATCH_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let suf = format!(".patch.tmp.{}.{}", pid, seq);
            let mut cand = Vec::with_capacity(dir_prefix.len() + suf.len());
            cand.extend_from_slice(dir_prefix);
            cand.extend_from_slice(suf.as_bytes());
            match sys.open_create_mode(&cand, 0o600, true, true) {
                Ok(fd) => {
                    opened = Some((cand, fd));
                    break;
                }
                Err(17) => {
                    last_err = 17;
                    continue;
                }
                Err(e) => {
                    last_err = e;
                    break;
                }
            }
        }
        let (tmp_path, fd) = opened.ok_or(last_err)?;
        let mut off = 0usize;
        while off < data.len() {
            match sys.write_fd_partial(fd, &data[off..]) {
                Ok(0) => {
                    let _ = sys.close_fd(fd);
                    let _ = sys.unlink(&tmp_path);
                    return Err(5);
                }
                Ok(n) => off += n,
                Err(e) => {
                    let _ = sys.close_fd(fd);
                    let _ = sys.unlink(&tmp_path);
                    return Err(e);
                }
            }
        }
        let mut need_path_chmod = false;
        let want_mode = mode.unwrap_or(0o644) & 0o7777;
        if mode.is_some() {
            if let Err(e) = sys.fchmod_fd(fd, want_mode) {
                if e == 38 {
                    need_path_chmod = true;
                } else {
                    let _ = sys.close_fd(fd);
                    let _ = sys.unlink(&tmp_path);
                    return Err(e);
                }
            }
        }
        if let Err(e) = sys.close_fd(fd) {
            let _ = sys.unlink(&tmp_path);
            return Err(e);
        }
        if need_path_chmod {
            if let Err(e) = sys.chmod_path(&tmp_path, want_mode) {
                let _ = sys.unlink(&tmp_path);
                return Err(e);
            }
        }
        if let Err(e) = sys.rename_noreplace(&tmp_path, dest, false) {
            let _ = sys.unlink(&tmp_path);
            return Err(e);
        }
    }
    if let Some(ts) = mtime {
        let _ = sys.utimensat_path(None, Some(dest), Some([ts, ts]), false);
    }
    Ok(())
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
    ed_cmd: u8,
}

struct FilePatch {
    kind: DiffKind,
    is_git_diff: bool,
    is_git_binary: bool,
    is_binary_diff: bool,
    old_name: Option<Vec<u8>>,
    new_name: Option<Vec<u8>>,
    index_name: Option<Vec<u8>>,
    old_time: Option<(i64, i64)>,
    new_time: Option<(i64, i64)>,
    old_mode: Option<u32>,
    new_mode: Option<u32>,
    copy_from: Option<Vec<u8>>,
    copy_to: Option<Vec<u8>>,
    rename_from: Option<Vec<u8>>,
    rename_to: Option<Vec<u8>>,
    old_nonexistent: u8,
    new_nonexistent: u8,
    header_lines: Vec<Vec<u8>>,
    header_start_line: usize,
    hunks: Vec<Hunk>,
    parse_error: Option<Vec<u8>>,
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

fn unquote_c_name(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() >= 2 && raw[0] == b'"' && raw[raw.len() - 1] == b'"' {
        let inner = &raw[1..raw.len() - 1];
        let mut out = Vec::with_capacity(inner.len());
        let mut i = 0usize;
        while i < inner.len() {
            if inner[i] != b'\\' {
                if inner[i] == 0 {
                    return None;
                }
                out.push(inner[i]);
                i += 1;
                continue;
            }
            i += 1;
            if i >= inner.len() {
                return None;
            }
            let b = match inner[i] {
                b'a' => {
                    i += 1;
                    0x07
                }
                b'b' => {
                    i += 1;
                    0x08
                }
                b'f' => {
                    i += 1;
                    0x0c
                }
                b'n' => {
                    i += 1;
                    b'\n'
                }
                b'r' => {
                    i += 1;
                    b'\r'
                }
                b't' => {
                    i += 1;
                    b'\t'
                }
                b'v' => {
                    i += 1;
                    0x0b
                }
                b'\\' => {
                    i += 1;
                    b'\\'
                }
                b'"' => {
                    i += 1;
                    b'"'
                }
                b'\'' => {
                    i += 1;
                    b'\''
                }
                b'?' => {
                    i += 1;
                    b'?'
                }
                c if (b'0'..=b'7').contains(&c) => {
                    let mut val = (c - b'0') as u16;
                    i += 1;
                    for _ in 0..2 {
                        if i < inner.len() && (b'0'..=b'7').contains(&inner[i]) {
                            val = val * 8 + (inner[i] - b'0') as u16;
                            i += 1;
                        } else {
                            break;
                        }
                    }
                    if val > 255 {
                        return None;
                    }
                    val as u8
                }
                other => {
                    i += 1;
                    other
                }
            };
            if b == 0 {
                return None;
            }
            out.push(b);
        }
        Some(out)
    } else if raw.contains(&0) {
        None
    } else {
        Some(raw.to_vec())
    }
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

fn parse_header_name_and_time(rest: &[u8]) -> (Option<Vec<u8>>, Option<(i64, i64)>) {
    let mut start = 0usize;
    while start < rest.len() && rest[start] == b' ' {
        start += 1;
    }
    let slice = &rest[start..];
    if slice.starts_with(b"\"") {
        let mut i = 1usize;
        while i < slice.len() {
            if slice[i] == b'\\' {
                i += 2;
                continue;
            }
            if slice[i] == b'"' {
                let name = unquote_c_name(&slice[..=i]);
                let after = &slice[i + 1..];
                let ts = if let Some(after_tab) = after.strip_prefix(b"\t") {
                    parse_header_timestamp(after_tab)
                } else {
                    None
                };
                return (name, ts);
            }
            i += 1;
        }
    }
    if let Some(tab) = slice.iter().position(|&b| b == b'\t') {
        let name = unquote_c_name(&slice[..tab]);
        let ts = parse_header_timestamp(&slice[tab + 1..]);
        return (name, ts);
    }
    if let Some(sp) = slice.iter().position(|&b| matches!(b, b' ' | b'\r')) {
        return (unquote_c_name(&slice[..sp]), None);
    }
    (unquote_c_name(slice), None)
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

fn parse_ctx_range(s: &[u8]) -> Option<(usize, usize, bool)> {
    let mut trimmed = s;
    while let Some(&last) = trimmed.last() {
        if last == b'*' || last == b'-' || last == b' ' || last == b'\t' || last == b'\r' {
            trimmed = &trimmed[..trimmed.len() - 1];
        } else {
            break;
        }
    }
    let mut p = 0usize;
    while p < trimmed.len() && (trimmed[p] == b' ' || trimmed[p] == b'\t') {
        p += 1;
    }
    let (start, len1) = parse_usize_prefix(&trimmed[p..])?;
    p += len1;
    while p < trimmed.len() && (trimmed[p] == b' ' || trimmed[p] == b'\t') {
        p += 1;
    }
    if p < trimmed.len() && trimmed[p] == b',' {
        p += 1;
        while p < trimmed.len() && (trimmed[p] == b' ' || trimmed[p] == b'\t') {
            p += 1;
        }
        let end = parse_usize_prefix(&trimmed[p..]).map_or(start, |(v, _)| v);
        Some((start, end, true))
    } else {
        Some((start, start, false))
    }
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

fn parse_octal_mode(s: &[u8]) -> Option<u32> {
    let trimmed = s.trim_ascii();
    if trimmed.is_empty() || !trimmed.iter().all(|b| (b'0'..=b'7').contains(b)) {
        return None;
    }
    u32::from_str_radix(core::str::from_utf8(trimmed).ok()?, 8).ok()
}

fn parse_git_diff_names(rest: &[u8]) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    let s = rest.trim_ascii();
    if s.starts_with(b"\"") {
        let mut i = 1usize;
        while i < s.len() {
            if s[i] == b'\\' {
                i += 2;
                continue;
            }
            if s[i] == b'"' {
                let first = unquote_c_name(&s[..=i]);
                let rem = s[i + 1..].trim_ascii_start();
                let second = unquote_c_name(rem);
                return (first, second);
            }
            i += 1;
        }
    }
    // Look for ` b/` or ` a/` boundary
    if let Some(pos) = s.windows(3).position(|w| w == b" b/" || w == b" a/") {
        return (unquote_c_name(&s[..pos]), unquote_c_name(&s[pos + 1..]));
    }
    if let Some(sp) = s.iter().position(|&b| b == b' ') {
        return (
            unquote_c_name(&s[..sp]),
            unquote_c_name(s[sp + 1..].trim_ascii_start()),
        );
    }
    (None, None)
}

fn parse_patches(
    patch_bytes: &[u8],
    forced: Option<DiffKind>,
    has_orig_operand: bool,
) -> Result<Vec<FilePatch>, (usize, Vec<u8>)> {
    let (lines, _) = split_lines_no_eol(patch_bytes);
    for (idx, ln) in lines.iter().enumerate() {
        if ln.contains(&0) {
            return Err((
                idx + 1,
                format!("patch line {} contains NUL byte", idx + 1).into_bytes(),
            ));
        }
    }
    let mut patches = Vec::new();
    let mut i = 0usize;
    let mut pending_index: Option<Vec<u8>> = None;
    let mut pending_index_line: Option<Vec<u8>> = None;

    let parse_unified_hunks = |lines: &[&[u8]], i: &mut usize| -> (Vec<Hunk>, Option<Vec<u8>>) {
        let mut hunks = Vec::new();
        let mut parse_err: Option<Vec<u8>> = None;
        while *i < lines.len() && lines[*i].starts_with(b"@@ -") {
            let raw_hdr = lines[*i];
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
            *i += 1;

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

            while *i < lines.len() && (old_rem > 0 || new_rem > 0) {
                let ln = lines[*i];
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
                    *i += 1;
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
                            parse_err = Some(
                                format!(
                                    "malformed patch at line {}: {}\n",
                                    *i + 1,
                                    String::from_utf8_lossy(ln)
                                )
                                .into_bytes(),
                            );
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
                            parse_err = Some(
                                format!(
                                    "malformed patch at line {}: {}\n",
                                    *i + 1,
                                    String::from_utf8_lossy(ln)
                                )
                                .into_bytes(),
                            );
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
                            parse_err = Some(
                                format!(
                                    "malformed patch at line {}: {}\n",
                                    *i + 1,
                                    String::from_utf8_lossy(ln)
                                )
                                .into_bytes(),
                            );
                            break;
                        }
                        new_rem -= 1;
                        new_lines.push(content.to_vec());
                        seen_change = true;
                        ctx_after = 0;
                        last_tag = b'+';
                    }
                    _ => {
                        parse_err = Some(
                            format!(
                                "malformed patch at line {}: {}\n",
                                *i + 1,
                                String::from_utf8_lossy(ln)
                            )
                            .into_bytes(),
                        );
                        break;
                    }
                }
                raw_lines.push(ln.to_vec());
                *i += 1;
            }
            if parse_err.is_none() && (old_rem > 0 || new_rem > 0) {
                parse_err = Some(
                    format!("unexpected end of file in patch at line {}", *i + 1).into_bytes(),
                );
            }
            while *i < lines.len() && lines[*i].starts_with(b"\\ ") {
                raw_lines.push(lines[*i].to_vec());
                match last_tag {
                    b'-' => old_trailing_nl = false,
                    b'+' => new_trailing_nl = false,
                    b' ' => {
                        old_trailing_nl = false;
                        new_trailing_nl = false;
                    }
                    _ => {}
                }
                *i += 1;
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
                ed_cmd: 0,
            });
            if parse_err.is_some() {
                break;
            }
        }
        (hunks, parse_err)
    };

    let parse_ed_hunks = |lines: &[&[u8]], i: &mut usize| -> (Vec<Hunk>, Option<Vec<u8>>) {
        let mut hunks = Vec::new();
        let mut parse_err: Option<Vec<u8>> = None;
        while *i < lines.len() {
            let Some((a1, a2, cmd)) = parse_ed_header(lines[*i]) else {
                break;
            };
            let mut raw_lines = alloc::vec![lines[*i].to_vec()];
            *i += 1;
            let mut new_lines = Vec::new();
            let mut found_dot = cmd == b'd';
            if cmd == b'a' || cmd == b'c' {
                while *i < lines.len() {
                    raw_lines.push(lines[*i].to_vec());
                    if lines[*i] == b"." {
                        *i += 1;
                        found_dot = true;
                        break;
                    }
                    new_lines.push(lines[*i].to_vec());
                    *i += 1;
                }
            }
            if !found_dot {
                parse_err = Some(b"unexpected end of file in patch".to_vec());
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
                ed_cmd: cmd,
            });
            if parse_err.is_some() {
                break;
            }
        }
        (hunks, parse_err)
    };

    while i < lines.len() {
        if let Some(idx_rest) = lines[i].strip_prefix(b"Index:") {
            let trimmed = idx_rest.trim_ascii();
            pending_index = unquote_c_name(trimmed);
            pending_index_line = Some(lines[i].to_vec());
            i += 1;
            continue;
        }

        // Git diff header: "diff --git ..."
        if lines[i].starts_with(b"diff --git ") {
            let header_start_line = i + 1;
            let (mut old_name, mut new_name) = parse_git_diff_names(&lines[i][11..]);
            let mut old_time = None;
            let mut new_time = None;
            let mut old_mode: Option<u32> = None;
            let mut new_mode: Option<u32> = None;
            let mut copy_from: Option<Vec<u8>> = None;
            let mut copy_to: Option<Vec<u8>> = None;
            let mut rename_from: Option<Vec<u8>> = None;
            let mut rename_to: Option<Vec<u8>> = None;
            let mut old_nonexistent = 0u8;
            let mut new_nonexistent = 0u8;
            let mut is_git_binary = false;
            let mut is_binary_diff = false;
            let mut header_lines = Vec::new();
            if let Some(il) = pending_index_line.take() {
                header_lines.push(il);
            }
            i += 1;
            while i < lines.len() {
                let ln = lines[i];
                if let Some(m) = ln.strip_prefix(b"old mode ") {
                    old_mode = parse_octal_mode(m);
                } else if let Some(m) = ln.strip_prefix(b"new mode ") {
                    new_mode = parse_octal_mode(m);
                } else if let Some(m) = ln.strip_prefix(b"deleted file mode ") {
                    old_mode = parse_octal_mode(m);
                    new_nonexistent = 2;
                } else if let Some(m) = ln.strip_prefix(b"new file mode ") {
                    new_mode = parse_octal_mode(m);
                    old_nonexistent = 2;
                } else if let Some(rest) = ln.strip_prefix(b"copy from ") {
                    copy_from = unquote_c_name(rest.trim_ascii());
                } else if let Some(rest) = ln.strip_prefix(b"copy to ") {
                    copy_to = unquote_c_name(rest.trim_ascii());
                } else if let Some(rest) = ln.strip_prefix(b"rename from ") {
                    rename_from = unquote_c_name(rest.trim_ascii());
                } else if let Some(rest) = ln.strip_prefix(b"rename to ") {
                    rename_to = unquote_c_name(rest.trim_ascii());
                } else if ln.starts_with(b"similarity index ")
                    || ln.starts_with(b"dissimilarity index ")
                {
                } else if let Some(rest) = ln.strip_prefix(b"index ") {
                    if let Some(sp) = rest.iter().position(|&b| b == b' ') {
                        if let Some(m) = parse_octal_mode(&rest[sp + 1..]) {
                            if old_mode.is_none() {
                                old_mode = Some(m);
                            }
                            if new_mode.is_none() {
                                new_mode = Some(m);
                            }
                        }
                    }
                } else if ln == b"GIT binary patch" {
                    is_git_binary = true;
                    i += 1;
                    while i < lines.len() && !lines[i].starts_with(b"diff ") {
                        i += 1;
                    }
                    break;
                } else if ln.starts_with(b"Binary files ") && ln.ends_with(b" differ") {
                    is_binary_diff = true;
                } else {
                    break;
                }
                i += 1;
            }
            if !is_git_binary
                && i + 1 < lines.len()
                && lines[i].starts_with(b"--- ")
                && lines[i + 1].starts_with(b"+++ ")
            {
                let (on, ot) = parse_header_name_and_time(&lines[i][4..]);
                let (nn, nt) = parse_header_name_and_time(&lines[i + 1][4..]);
                old_name = on;
                new_name = nn;
                old_time = ot;
                new_time = nt;
                header_lines.push(lines[i].to_vec());
                header_lines.push(lines[i + 1].to_vec());
                i += 2;
            } else if header_lines.is_empty() {
                if let Some(ref on) = old_name {
                    header_lines.push([b"--- ", on.as_slice()].concat());
                }
                if let Some(ref nn) = new_name {
                    header_lines.push([b"+++ ", nn.as_slice()].concat());
                }
            }
            if old_name.as_deref() == Some(b"/dev/null") {
                old_nonexistent = 2;
            }
            if new_name.as_deref() == Some(b"/dev/null") {
                new_nonexistent = 2;
            }
            let (hunks, parse_error) = if is_git_binary {
                (Vec::new(), None)
            } else {
                parse_unified_hunks(&lines, &mut i)
            };
            if old_nonexistent == 0 {
                if hunks.first().is_some_and(|h| h.old_start == 0) {
                    old_nonexistent = 1 + u8::from(old_time.is_none());
                } else if old_time.is_some_and(|(s, _)| s == 0) {
                    old_nonexistent = 2;
                }
            }
            if new_nonexistent == 0 {
                if !hunks.is_empty() && hunks.iter().all(|h| h.new_len == 0) {
                    new_nonexistent = if new_time.is_some_and(|(s, _)| s == 0) { 2 } else { 1 };
                } else if new_time.is_some_and(|(s, _)| s == 0) {
                    new_nonexistent = 2;
                }
            }
            let idx_name = pending_index.take();
            patches.push(FilePatch {
                kind: DiffKind::Unified,
                is_git_diff: true,
                is_git_binary,
                is_binary_diff,
                old_name,
                new_name,
                index_name: idx_name,
                old_time,
                new_time,
                old_mode,
                new_mode,
                copy_from,
                copy_to,
                rename_from,
                rename_to,
                old_nonexistent,
                new_nonexistent,
                header_lines,
                header_start_line,
                hunks,
                parse_error,
            });
            continue;
        }

        // Unified header: "--- " followed by "+++ "
        if lines[i].starts_with(b"--- ") && i + 1 < lines.len() && lines[i + 1].starts_with(b"+++ ")
        {
            let (old_name, old_time) = parse_header_name_and_time(&lines[i][4..]);
            let (new_name, new_time) = parse_header_name_and_time(&lines[i + 1][4..]);
            let mut header_lines = Vec::new();
            if let Some(il) = pending_index_line.take() {
                header_lines.push(il);
            }
            header_lines.push(lines[i].to_vec());
            header_lines.push(lines[i + 1].to_vec());
            let header_start_line = i + 3;
            let saved_i = i;
            i += 2;
            if forced == Some(DiffKind::Ed) && i < lines.len() && parse_ed_header(lines[i]).is_some()
            {
                let (hunks, parse_error) = parse_ed_hunks(&lines, &mut i);
                if !hunks.is_empty() || parse_error.is_some() {
                    patches.push(FilePatch {
                        kind: DiffKind::Ed,
                        is_git_diff: false,
                        is_git_binary: false,
                        is_binary_diff: false,
                        old_name,
                        new_name,
                        index_name: pending_index.take(),
                        old_time,
                        new_time,
                        old_mode: None,
                        new_mode: None,
                        copy_from: None,
                        copy_to: None,
                        rename_from: None,
                        rename_to: None,
                        old_nonexistent: 0,
                        new_nonexistent: 0,
                        header_lines,
                        header_start_line,
                        hunks,
                        parse_error,
                    });
                    continue;
                }
            }
            if forced.is_none_or(|f| f == DiffKind::Unified)
                && i < lines.len()
                && lines[i].starts_with(b"@@ -")
            {
                let (hunks, parse_error) = parse_unified_hunks(&lines, &mut i);
                let old_nonexistent = if old_name.as_deref() == Some(b"/dev/null") {
                    2
                } else if hunks.first().is_some_and(|h| h.old_start == 0) {
                    1 + u8::from(old_time.is_none())
                } else if old_time.is_some_and(|(s, _)| s == 0) {
                    2
                } else {
                    0
                };
                let new_nonexistent = if new_name.as_deref() == Some(b"/dev/null") {
                    2
                } else if new_time.is_some_and(|(s, _)| s == 0) {
                    2
                } else if !hunks.is_empty() && hunks.iter().all(|h| h.new_len == 0) {
                    1
                } else {
                    0
                };
                if !hunks.is_empty() || parse_error.is_some() {
                    patches.push(FilePatch {
                        kind: DiffKind::Unified,
                        is_git_diff: false,
                        is_git_binary: false,
                        is_binary_diff: false,
                        old_name,
                        new_name,
                        index_name: pending_index.take(),
                        old_time,
                        new_time,
                        old_mode: None,
                        new_mode: None,
                        copy_from: None,
                        copy_to: None,
                        rename_from: None,
                        rename_to: None,
                        old_nonexistent,
                        new_nonexistent,
                        header_lines,
                        header_start_line,
                        hunks,
                        parse_error,
                    });
                    continue;
                }
            }
            i = saved_i;
        }

        // Naked unified hunks when orig_operand or forced Unified or Index: was given
        if (forced == Some(DiffKind::Unified)
            || (forced.is_none() && (has_orig_operand || pending_index.is_some())))
            && lines[i].starts_with(b"@@ -")
        {
            let header_start_line = i + 1;
            let mut header_lines = Vec::new();
            if let Some(il) = pending_index_line.take() {
                header_lines.push(il);
            }
            let (hunks, parse_error) = parse_unified_hunks(&lines, &mut i);
            if !hunks.is_empty() || parse_error.is_some() {
                let idx_name = pending_index.take();
                let old_nonexistent = if hunks.first().is_some_and(|h| h.old_start == 0) {
                    2
                } else {
                    0
                };
                let new_nonexistent = if !hunks.is_empty() && hunks.iter().all(|h| h.new_len == 0) {
                    1
                } else {
                    0
                };
                patches.push(FilePatch {
                    kind: DiffKind::Unified,
                    is_git_diff: false,
                    is_git_binary: false,
                    is_binary_diff: false,
                    old_name: None,
                    new_name: None,
                    index_name: idx_name,
                    old_time: None,
                    new_time: None,
                    old_mode: None,
                    new_mode: None,
                    copy_from: None,
                    copy_to: None,
                    rename_from: None,
                    rename_to: None,
                    old_nonexistent,
                    new_nonexistent,
                    header_lines,
                    header_start_line,
                    hunks,
                    parse_error,
                });
                continue;
            }
        }

        // Context diff header: "*** " followed by "--- " and "***************"
        let has_ctx_header = forced.is_none_or(|f| f == DiffKind::Context)
            && lines[i].starts_with(b"*** ")
            && i + 1 < lines.len()
            && lines[i + 1].starts_with(b"--- ")
            && i + 2 < lines.len()
            && lines[i + 2].starts_with(b"***************");
        let has_naked_ctx = !has_ctx_header
            && (forced == Some(DiffKind::Context)
                || (forced.is_none() && (has_orig_operand || pending_index.is_some())))
            && lines[i].starts_with(b"***************")
            && i + 1 < lines.len()
            && lines[i + 1].starts_with(b"*** ");

        if has_ctx_header || has_naked_ctx {
            let (old_name, old_time, new_name, new_time, header_lines, header_start_line) =
                if has_ctx_header {
                    let (on, ot) = parse_header_name_and_time(&lines[i][4..]);
                    let (nn, nt) = parse_header_name_and_time(&lines[i + 1][4..]);
                    let mut hl = Vec::new();
                    if let Some(il) = pending_index_line.take() {
                        hl.push(il);
                    }
                    hl.push(lines[i].to_vec());
                    hl.push(lines[i + 1].to_vec());
                    let hsl = i + 3;
                    i += 2;
                    (on, ot, nn, nt, hl, hsl)
                } else {
                    let mut hl = Vec::new();
                    if let Some(il) = pending_index_line.take() {
                        hl.push(il);
                    }
                    (None, None, None, None, hl, i + 1)
                };
            let mut hunks = Vec::new();
            let mut parse_error: Option<Vec<u8>> = None;
            while i < lines.len() && lines[i].starts_with(b"***************") {
                let mut raw_lines = alloc::vec![lines[i].to_vec()];
                i += 1;
                if i >= lines.len() || !lines[i].starts_with(b"*** ") {
                    break;
                }
                let hunk_beg_line = i + 1;
                let (os, oe, o_has_comma) = parse_ctx_range(&lines[i][4..]).unwrap_or((1, 0, false));
                raw_lines.push(lines[i].to_vec());
                i += 1;
                let mut old_lines = Vec::new();
                let mut old_tags = Vec::new();
                let mut old_trailing_nl = true;
                while i < lines.len() && !lines[i].starts_with(b"--- ") {
                    let ln = lines[i];
                    if ln.starts_with(b"\\ ") {
                        raw_lines.push(ln.to_vec());
                        old_trailing_nl = false;
                        i += 1;
                        continue;
                    }
                    if ln.len() >= 2 && matches!(&ln[..2], b"  " | b"- " | b"! ") {
                        raw_lines.push(ln.to_vec());
                        old_tags.push(ln[0]);
                        old_lines.push(ln[2..].to_vec());
                    } else if ln.starts_with(b" ") {
                        // Single leading space in context hunk line
                        let mut fixed_raw = b"  ".to_vec();
                        fixed_raw.extend_from_slice(&ln[1..]);
                        raw_lines.push(fixed_raw);
                        old_tags.push(b' ');
                        old_lines.push(ln[1..].to_vec());
                    } else if ln.starts_with(b"-") || ln.starts_with(b"!") {
                        let mut fixed_raw = alloc::vec![ln[0], b' '];
                        fixed_raw.extend_from_slice(&ln[1..]);
                        raw_lines.push(fixed_raw);
                        old_tags.push(ln[0]);
                        old_lines.push(ln[1..].to_vec());
                    } else {
                        raw_lines.push(ln.to_vec());
                    }
                    i += 1;
                }
                if i >= lines.len() || !lines[i].starts_with(b"--- ") {
                    parse_error = Some(
                        format!("no '---' found in patch at line {hunk_beg_line}").into_bytes(),
                    );
                    break;
                }
                let (ns, ne, n_has_comma) = parse_ctx_range(&lines[i][4..]).unwrap_or((1, 0, false));
                raw_lines.push(lines[i].to_vec());
                i += 1;
                let mut new_lines = Vec::new();
                let mut new_tags = Vec::new();
                let mut new_trailing_nl = true;
                while i < lines.len()
                    && !lines[i].starts_with(b"***************")
                    && !lines[i].starts_with(b"*** ")
                    && !lines[i].starts_with(b"--- ")
                    && !lines[i].starts_with(b"diff ")
                {
                    let ln = lines[i];
                    if ln.starts_with(b"\\ ") {
                        raw_lines.push(ln.to_vec());
                        new_trailing_nl = false;
                        i += 1;
                        continue;
                    }
                    if ln.len() >= 2 && matches!(&ln[..2], b"  " | b"+ " | b"! ") {
                        raw_lines.push(ln.to_vec());
                        new_tags.push(ln[0]);
                        new_lines.push(ln[2..].to_vec());
                    } else if ln.starts_with(b" ") {
                        let mut fixed_raw = b"  ".to_vec();
                        fixed_raw.extend_from_slice(&ln[1..]);
                        raw_lines.push(fixed_raw);
                        new_tags.push(b' ');
                        new_lines.push(ln[1..].to_vec());
                    } else if ln.starts_with(b"+") || ln.starts_with(b"!") {
                        let mut fixed_raw = alloc::vec![ln[0], b' '];
                        fixed_raw.extend_from_slice(&ln[1..]);
                        raw_lines.push(fixed_raw);
                        new_tags.push(ln[0]);
                        new_lines.push(ln[1..].to_vec());
                    } else {
                        break;
                    }
                    i += 1;
                }
                let old_len = if (!o_has_comma && old_lines.is_empty()) || os == 0 || oe < os {
                    0
                } else {
                    oe - os + 1
                };
                let new_len = if (!n_has_comma && new_lines.is_empty()) || ns == 0 || ne < ns {
                    0
                } else {
                    ne - ns + 1
                };

                let mut repl_missing = false;
                if new_lines.is_empty() && new_len > 0 && !old_lines.is_empty() {
                    repl_missing = true;
                    for (idx, tag) in old_tags.iter().enumerate() {
                        if *tag == b' ' {
                            new_lines.push(old_lines[idx].clone());
                            new_tags.push(b' ');
                            let mut rl = b"  ".to_vec();
                            rl.extend_from_slice(&old_lines[idx]);
                            raw_lines.push(rl);
                        }
                    }
                }
                let mut ptrn_missing = false;
                if old_lines.is_empty() && old_len > 0 && !new_lines.is_empty() {
                    ptrn_missing = true;
                    for (idx, tag) in new_tags.iter().enumerate() {
                        if *tag == b' ' {
                            old_lines.push(new_lines[idx].clone());
                            old_tags.push(b' ');
                        }
                    }
                }

                if (!ptrn_missing && !old_lines.is_empty() && old_lines.len() != old_len)
                    || (!repl_missing && !new_lines.is_empty() && new_lines.len() != new_len)
                {
                    parse_error = Some(
                        format!(
                            "replacement text or line numbers mangled in hunk at line {hunk_beg_line}"
                        )
                        .into_bytes(),
                    );
                }

                let tags_for_ctx = if !old_tags.is_empty() {
                    &old_tags
                } else {
                    &new_tags
                };
                let mut ctx_before = 0usize;
                while ctx_before < tags_for_ctx.len() && tags_for_ctx[ctx_before] == b' ' {
                    ctx_before += 1;
                }
                let mut ctx_after = 0usize;
                if ctx_before < tags_for_ctx.len() {
                    while ctx_after < tags_for_ctx.len()
                        && tags_for_ctx[tags_for_ctx.len() - 1 - ctx_after] == b' '
                    {
                        ctx_after += 1;
                    }
                }
                hunks.push(Hunk {
                    old_start: os,
                    old_len,
                    new_start: ns,
                    new_len,
                    old_lines,
                    new_lines,
                    ctx_before,
                    ctx_after,
                    old_trailing_nl,
                    new_trailing_nl,
                    raw_lines,
                    ed_cmd: 0,
                });
                if parse_error.is_some() {
                    break;
                }
            }
            if !hunks.is_empty() || parse_error.is_some() {
                let old_nonexistent = if old_name.as_deref() == Some(b"/dev/null") {
                    2
                } else if hunks.first().is_some_and(|h| h.old_start == 0) {
                    1 + u8::from(old_time.is_none())
                } else {
                    0
                };
                let new_nonexistent = if new_name.as_deref() == Some(b"/dev/null") {
                    2
                } else if !hunks.is_empty() && hunks.iter().all(|h| h.new_len == 0) {
                    1
                } else {
                    0
                };
                patches.push(FilePatch {
                    kind: DiffKind::Context,
                    is_git_diff: false,
                    is_git_binary: false,
                    is_binary_diff: false,
                    old_name,
                    new_name,
                    index_name: pending_index.take(),
                    old_time,
                    new_time,
                    old_mode: None,
                    new_mode: None,
                    copy_from: None,
                    copy_to: None,
                    rename_from: None,
                    rename_to: None,
                    old_nonexistent,
                    new_nonexistent,
                    header_lines,
                    header_start_line,
                    hunks,
                    parse_error,
                });
                continue;
            }
        }

        // Normal diff hunk(s): `<n1>[,<n2>](a|c|d)<n3>[,<n4>]`
        if (forced == Some(DiffKind::Normal)
            || (forced.is_none() && (has_orig_operand || pending_index.is_some())))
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
                let mut old_trailing_nl = true;
                let mut new_trailing_nl = true;
                if cmd == b'c' || cmd == b'd' {
                    for _ in 0..ol {
                        if i < lines.len() && lines[i].starts_with(b"< ") {
                            raw_lines.push(lines[i].to_vec());
                            old_lines.push(lines[i][2..].to_vec());
                            i += 1;
                        }
                    }
                    if i < lines.len() && lines[i].starts_with(b"\\ ") {
                        raw_lines.push(lines[i].to_vec());
                        old_trailing_nl = false;
                        i += 1;
                    }
                }
                if cmd == b'c'
                    && i < lines.len()
                    && lines[i].strip_suffix(b"\r").unwrap_or(lines[i]) == b"---"
                {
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
                    if i < lines.len() && lines[i].starts_with(b"\\ ") {
                        raw_lines.push(lines[i].to_vec());
                        new_trailing_nl = false;
                        i += 1;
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
                    old_trailing_nl,
                    new_trailing_nl,
                    raw_lines,
                    ed_cmd: 0,
                });
                if i < lines.len() {
                    if let Some(nxt) = parse_normal_header(lines[i]) {
                        cur_hdr = nxt;
                        continue;
                    }
                }
                break;
            }
            let idx_name = pending_index.take();
            let mut hl = Vec::new();
            if let Some(il) = pending_index_line.take() {
                hl.push(il);
            }
            patches.push(FilePatch {
                kind: DiffKind::Normal,
                is_git_diff: false,
                is_git_binary: false,
                is_binary_diff: false,
                old_name: None,
                new_name: None,
                index_name: idx_name,
                old_time: None,
                new_time: None,
                old_mode: None,
                new_mode: None,
                copy_from: None,
                copy_to: None,
                rename_from: None,
                rename_to: None,
                old_nonexistent: 0,
                new_nonexistent: 0,
                header_lines: hl,
                header_start_line: 1,
                hunks,
                parse_error: None,
            });
            continue;
        }

        // Ed script hunk(s): `<n1>[,<n2>](a|c|d)`
        if (forced == Some(DiffKind::Ed)
            || (forced.is_none() && (has_orig_operand || pending_index.is_some())))
            && parse_ed_header(lines[i]).is_some()
        {
            let (hunks, parse_error) = parse_ed_hunks(&lines, &mut i);
            let idx_name = pending_index.take();
            let mut hl = Vec::new();
            if let Some(il) = pending_index_line.take() {
                hl.push(il);
            }
            patches.push(FilePatch {
                kind: DiffKind::Ed,
                is_git_diff: false,
                is_git_binary: false,
                is_binary_diff: false,
                old_name: None,
                new_name: None,
                index_name: idx_name,
                old_time: None,
                new_time: None,
                old_mode: None,
                new_mode: None,
                copy_from: None,
                copy_to: None,
                rename_from: None,
                rename_to: None,
                old_nonexistent: 0,
                new_nonexistent: 0,
                header_lines: hl,
                header_start_line: 1,
                hunks,
                parse_error,
            });
            continue;
        }

        i += 1;
    }
    Ok(patches)
}

fn parse_normal_header(line: &[u8]) -> Option<(usize, usize, u8, usize, usize)> {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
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

fn strip_path(name: &[u8], strip: Option<usize>) -> Option<Vec<u8>> {
    let Some(n) = strip else {
        let base = name.rsplit(|&b| b == b'/').next().unwrap_or(name);
        return if base.is_empty() {
            None
        } else {
            Some(base.to_vec())
        };
    };
    if n == 0 {
        return if name.is_empty() {
            None
        } else {
            Some(name.to_vec())
        };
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
    if skipped >= n && pos < name.len() {
        Some(name[pos..].to_vec())
    } else {
        None
    }
}

fn filename_is_safe(name: &[u8], cwd_is_root: bool) -> bool {
    if name.is_empty() || name.contains(&0) {
        return false;
    }
    if name.starts_with(b"/") && !cwd_is_root {
        return false;
    }
    for comp in name.split(|&b| b == b'/') {
        if comp == b".." {
            return false;
        }
    }
    true
}

fn count_components(name: &[u8], existing_only: bool, sys: &dyn Sys) -> usize {
    let mut count = 0usize;
    let mut cur = Vec::new();
    let comps: Vec<&[u8]> = name.split(|&b| b == b'/').filter(|c| !c.is_empty() && *c != b".").collect();
    let parent_count = comps.len().saturating_sub(1);
    for (idx, comp) in comps.iter().take(parent_count).enumerate() {
        if idx > 0 || name.starts_with(b"/") {
            cur.push(b'/');
        }
        cur.extend_from_slice(comp);
        if !existing_only || sys.stat(&cur, true).is_ok() {
            count += 1;
        } else {
            break;
        }
    }
    count
}

fn canonicalize_rel_within_cwd(sys: &dyn Sys, cwd: &[u8], path: &[u8]) -> Result<Vec<Vec<u8>>, ()> {
    let mut stack: Vec<Vec<u8>> = if path.starts_with(b"/") {
        Vec::new()
    } else {
        cwd.split(|&b| b == b'/')
            .filter(|c| !c.is_empty() && *c != b".")
            .map(|c| c.to_vec())
            .collect()
    };
    let cwd_comps: Vec<Vec<u8>> = cwd
        .split(|&b| b == b'/')
        .filter(|c| !c.is_empty() && *c != b".")
        .map(|c| c.to_vec())
        .collect();

    let mut queue: Vec<Vec<u8>> = path
        .split(|&b| b == b'/')
        .filter(|c| !c.is_empty() && *c != b".")
        .map(|c| c.to_vec())
        .collect();
    let target_name = queue.pop();
    let mut steps = 0usize;
    let mut idx = 0usize;
    while idx < queue.len() {
        steps += 1;
        if steps > 64 {
            return Err(());
        }
        let comp = queue[idx].clone();
        idx += 1;
        if comp == b".." {
            if stack.pop().is_none() {
                return Err(());
            }
            if stack.len() < cwd_comps.len() || stack[..cwd_comps.len()] != cwd_comps[..] {
                return Err(());
            }
            continue;
        }
        stack.push(comp);
        let mut cur_abs = Vec::new();
        for s in &stack {
            cur_abs.push(b'/');
            cur_abs.extend_from_slice(s);
        }
        if cur_abs.is_empty() {
            cur_abs.push(b'/');
        }
        if let Ok(st) = sys.stat(&cur_abs, false) {
            if (st.mode & 0o170000) == 0o120000 {
                let link_target = sys.readlink(&cur_abs).map_err(|_| ())?;
                if link_target.starts_with(b"/") {
                    stack.clear();
                } else {
                    stack.pop();
                }
                let mut rest: Vec<Vec<u8>> = link_target
                    .split(|&b| b == b'/')
                    .filter(|c| !c.is_empty() && *c != b".")
                    .map(|c| c.to_vec())
                    .collect();
                rest.extend_from_slice(&queue[idx..]);
                queue = rest;
                idx = 0;
            }
        }
    }
    if stack.len() < cwd_comps.len() || stack[..cwd_comps.len()] != cwd_comps[..] {
        return Err(());
    }
    if let Some(t) = target_name {
        if t == b".." && (stack.len() <= cwd_comps.len()) {
            return Err(());
        }
    }
    Ok(stack)
}

fn ensure_parent_dirs(sys: &mut dyn Sys, path: &[u8]) {
    let Some(slash) = path.iter().rposition(|&b| b == b'/') else {
        return;
    };
    let parent = &path[..slash];
    if parent.is_empty() {
        return;
    }
    let mut cur = Vec::new();
    for (idx, comp) in parent.split(|&b| b == b'/').enumerate() {
        if idx == 0 && path.starts_with(b"/") {
            cur.push(b'/');
            continue;
        }
        if comp.is_empty() {
            continue;
        }
        if !cur.is_empty() && !cur.ends_with(b"/") {
            cur.push(b'/');
        }
        cur.extend_from_slice(comp);
        if cur != b"." {
            let _ = sys.mkdir(&cur, 0o777);
        }
    }
}

fn remove_empty_parent_dirs(sys: &mut dyn Sys, path: &[u8]) {
    let mut cur = path.to_vec();
    while let Some(slash) = cur.iter().rposition(|&b| b == b'/') {
        cur.truncate(slash);
        if cur.is_empty() || cur == b"." || cur == b"/" {
            break;
        }
        if sys.rmdir(&cur).is_err() {
            break;
        }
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

fn patch_match_at(
    orig_lines: &[Vec<u8>],
    pat: &[Vec<u8>],
    where_1: isize,
    prefix_fuzz: usize,
    suffix_fuzz: usize,
    ignore_ws: bool,
) -> bool {
    let sub_len = pat.len().saturating_sub(prefix_fuzz + suffix_fuzz);
    if sub_len == 0 {
        return where_1 >= 1 && (where_1 as usize) <= orig_lines.len() + 1;
    }
    let start_1 = where_1 + prefix_fuzz as isize;
    if start_1 < 1 {
        return false;
    }
    let start0 = (start_1 - 1) as usize;
    if start0 + sub_len > orig_lines.len() {
        return false;
    }
    for k in 0..sub_len {
        if !lines_match(&orig_lines[start0 + k], &pat[prefix_fuzz + k], ignore_ws) {
            return false;
        }
    }
    true
}

fn locate_hunk_gnu(
    orig_lines: &[Vec<u8>],
    hunk: &Hunk,
    in_offset: &mut isize,
    last_frozen_line: usize,
    max_fuzz: usize,
    ignore_ws: bool,
) -> Option<(usize, usize, usize, usize)> {
    let pat = &hunk.old_lines;
    let pat_lines = pat.len();
    let prefix_context = hunk.ctx_before;
    let suffix_context = hunk.ctx_after;
    let context = prefix_context.max(suffix_context);
    let mymaxfuzz = max_fuzz.min(context);
    let first_guess = hunk.old_start as isize + *in_offset;

    if pat_lines == 0 {
        let w = (first_guess + 1).max(last_frozen_line as isize + 1).max(1) as usize;
        return Some((w, 0, 0, 0));
    }

    for fuzz in 0..=mymaxfuzz {
        let mut prefix_fuzz = fuzz as isize + prefix_context as isize - context as isize;
        let suffix_fuzz = fuzz as isize + suffix_context as isize - context as isize;
        let eff_suffix = suffix_fuzz.max(0) as usize;
        let max_where = orig_lines.len() as isize - (pat_lines as isize - suffix_fuzz) + 1;
        let min_where = last_frozen_line as isize + 1;
        let max_pos_offset = max_where - first_guess;
        let mut max_neg_offset = first_guess - min_where;
        if first_guess <= max_neg_offset {
            max_neg_offset = first_guess - 1;
        }
        let max_offset = max_pos_offset.max(max_neg_offset);

        if prefix_fuzz < 0 && hunk.old_start <= 1 {
            if suffix_fuzz < 0
                && (pat_lines != orig_lines.len() || prefix_context < last_frozen_line)
            {
                continue;
            }
            let offset = 1 - first_guess;
            if last_frozen_line <= prefix_context
                && offset <= max_pos_offset
                && patch_match_at(orig_lines, pat, 1, 0, eff_suffix, ignore_ws)
            {
                *in_offset += offset;
                return Some((1, fuzz, 0, eff_suffix));
            }
            continue;
        } else if prefix_fuzz < 0 {
            prefix_fuzz = 0;
        }
        let eff_prefix = prefix_fuzz as usize;

        if suffix_fuzz < 0 {
            let offset = first_guess - (orig_lines.len() as isize - pat_lines as isize + 1);
            let target_w = first_guess - offset;
            if offset <= max_neg_offset
                && target_w >= min_where
                && patch_match_at(orig_lines, pat, target_w, eff_prefix, 0, ignore_ws)
            {
                *in_offset -= offset;
                return Some((target_w as usize, fuzz, eff_prefix, 0));
            }
            continue;
        }

        let min_offset = if max_pos_offset < 0 {
            first_guess - max_where
        } else if max_neg_offset < 0 {
            first_guess - min_where
        } else {
            0
        };
        let mut offset = min_offset;
        while offset <= max_offset {
            if offset <= max_pos_offset {
                let w = first_guess + offset;
                if w >= min_where
                    && patch_match_at(orig_lines, pat, w, eff_prefix, eff_suffix, ignore_ws)
                {
                    *in_offset += offset;
                    return Some((w as usize, fuzz, eff_prefix, eff_suffix));
                }
            }
            if offset > 0 && offset <= max_neg_offset {
                let w = first_guess - offset;
                if w >= min_where
                    && patch_match_at(orig_lines, pat, w, eff_prefix, eff_suffix, ignore_ws)
                {
                    *in_offset -= offset;
                    return Some((w as usize, fuzz, eff_prefix, eff_suffix));
                }
            }
            offset += 1;
        }
    }
    None
}

enum MergeOutcome {
    Clean,
    Merged(Vec<u8>),
    Conflict(Vec<u8>),
}

fn format_linerange(from: usize, to: usize) -> String {
    if to <= from {
        format!("{from}")
    } else {
        format!("{from}-{to}")
    }
}

fn bestmatch_merge(
    old_lines: &[Vec<u8>],
    orig_lines: &[Vec<u8>],
    yoff_in: usize,
    min_matched_in: usize,
    min_y_abs: usize,
    max_in: usize,
    ignore_ws: bool,
) -> Option<(usize, usize)> {
    let xoff = 0isize;
    let xlim = old_lines.len() as isize;
    let yoff = yoff_in as isize;
    let ylim = orig_lines.len() as isize;
    let max = max_in as isize;
    let min_matched = (min_matched_in as isize).min(xlim);
    let min_y = min_y_abs as isize;
    if min_y > ylim {
        return None;
    }

    let dmin = xoff - ylim;
    let dmax = xlim - yoff;
    let fmid = xoff - yoff;
    let mut fmin = fmid;
    let mut fmax = fmid;

    let fmid_plus_2_min = if min_matched > 0 {
        fmid + 2 * min_matched
    } else {
        0
    };

    let mut x = xoff;
    let mut y = yoff;
    while x < xlim
        && y < ylim
        && lines_match(&old_lines[x as usize], &orig_lines[y as usize], ignore_ws)
    {
        x += 1;
        y += 1;
    }
    if x == xlim && y >= min_y && (min_matched == 0 || x + y >= fmid_plus_2_min) {
        return Some((0, y as usize));
    }

    let mut fd = alloc::vec![-1isize; (2 * max + 3) as usize];
    let fd_idx = |d: isize| -> usize { (d - fmid + max + 1) as usize };
    fd[fd_idx(fmid)] = x;

    let mut ymax = -1isize;
    for step in 1..=max {
        if fmin > dmin {
            fmin -= 1;
            fd[fd_idx(fmin - 1)] = -1;
        } else {
            fmin += 1;
        }
        if fmax < dmax {
            fmax += 1;
            fd[fd_idx(fmax + 1)] = -1;
        } else {
            fmax -= 1;
        }
        let mut d = fmax;
        while d >= fmin {
            let mut cur_x = if fd[fd_idx(d - 1)] < fd[fd_idx(d + 1)] {
                fd[fd_idx(d + 1)]
            } else {
                fd[fd_idx(d - 1)] + 1
            };
            let mut cur_y = cur_x - d;
            while cur_x >= 0
                && cur_y >= 0
                && cur_x < xlim
                && cur_y < ylim
                && lines_match(
                    &old_lines[cur_x as usize],
                    &orig_lines[cur_y as usize],
                    ignore_ws,
                )
            {
                cur_x += 1;
                cur_y += 1;
            }
            fd[fd_idx(d)] = cur_x;
            if cur_x == xlim
                && cur_y >= min_y
                && (min_matched == 0 || cur_x + cur_y - step >= fmid_plus_2_min)
            {
                if ymax < cur_y {
                    ymax = cur_y;
                }
                if cur_y == ylim {
                    return Some((step as usize, ymax as usize));
                }
            }
            d -= 2;
        }
        if ymax != -1 {
            return Some((step as usize, ymax as usize));
        }
    }
    None
}

fn locate_merge(
    old_lines: &[Vec<u8>],
    orig_lines: &[Vec<u8>],
    hunk: &Hunk,
    in_offset: isize,
    last_frozen_line: usize,
    ignore_ws: bool,
) -> (usize, usize) {
    let first_guess = hunk.old_start as isize + in_offset;
    let pat_lines = old_lines.len();
    let context_lines = hunk.ctx_before + hunk.ctx_after;
    let min_where = last_frozen_line + 1;
    let max_where = orig_lines.len() as isize - pat_lines as isize + context_lines as isize + 1;
    let mut max_pos_offset = max_where - first_guess;
    let mut max_neg_offset = first_guess - min_where as isize;
    let max_offset = max_pos_offset.max(max_neg_offset);
    let mut where_1 = first_guess;
    let mut max_matched = 0usize;

    if context_lines > 0 && pat_lines > 0 && max_offset >= 0 {
        let mut max_chg = 2 * context_lines;
        let mut min_m = pat_lines.saturating_sub(context_lines);
        let ctx_diff = hunk.ctx_after as isize - hunk.ctx_before as isize;
        if ctx_diff > 0 && hunk.old_start <= 1 {
            max_pos_offset = 0;
        }
        let match_until_eof = ctx_diff < 0;
        if first_guess <= max_neg_offset {
            max_neg_offset = first_guess - 1;
        }

        for off in 0..=max_offset {
            if off <= max_pos_offset {
                let guess = first_guess + off;
                if guess >= 1 && guess <= orig_lines.len() as isize + 1 {
                    let yoff = (guess - 1) as usize;
                    let req_min_y = if match_until_eof {
                        orig_lines.len()
                    } else {
                        yoff + min_m
                    };
                    if let Some((changes, last)) = bestmatch_merge(
                        old_lines,
                        orig_lines,
                        yoff,
                        min_m,
                        req_min_y,
                        max_chg,
                        ignore_ws,
                    ) {
                        if changes <= max_chg && max_matched < last.saturating_sub(yoff) {
                            max_matched = last - yoff;
                            where_1 = guess;
                            if changes == 0 {
                                break;
                            }
                            min_m = max_matched;
                            max_chg = changes - 1;
                        }
                    }
                }
            }
            if 0 < off && off <= max_neg_offset {
                let guess = first_guess - off;
                if guess >= 1 && guess <= orig_lines.len() as isize + 1 {
                    let yoff = (guess - 1) as usize;
                    let req_min_y = if match_until_eof {
                        orig_lines.len()
                    } else {
                        yoff + min_m
                    };
                    if let Some((changes, last)) = bestmatch_merge(
                        old_lines,
                        orig_lines,
                        yoff,
                        min_m,
                        req_min_y,
                        max_chg,
                        ignore_ws,
                    ) {
                        if changes <= max_chg && max_matched < last.saturating_sub(yoff) {
                            max_matched = last - yoff;
                            where_1 = guess;
                            if changes == 0 {
                                break;
                            }
                            min_m = max_matched;
                            max_chg = changes - 1;
                        }
                    }
                }
            }
        }
    }

    let final_w = where_1.max(min_where as isize).min(orig_lines.len() as isize + 1) as usize;
    (final_w, max_matched)
}

fn merge_hunk_lines(
    hunk_num: usize,
    old_lines: &[Vec<u8>],
    new_lines: &[Vec<u8>],
    orig_lines: &[Vec<u8>],
    hunk: &Hunk,
    in_offset: isize,
    last_frozen_line: usize,
    out_offset: &mut isize,
    use_diff3: bool,
    ignore_ws: bool,
    clean_where: Option<usize>,
    out_lines: &mut Vec<Vec<u8>>,
    next_orig_idx: &mut usize,
    quiet: bool,
    verbose: bool,
) -> (usize, MergeOutcome) {
    let applies_cleanly = clean_where.is_some();
    let (mut where_1, matched) = if let Some(w) = clean_where {
        (w, old_lines.len())
    } else {
        locate_merge(old_lines, orig_lines, hunk, in_offset, last_frozen_line, ignore_ws)
    };

    // Copy input lines before where_1
    while *next_orig_idx < where_1.saturating_sub(1) && *next_orig_idx < orig_lines.len() {
        out_lines.push(orig_lines[*next_orig_idx].clone());
        *next_orig_idx += 1;
    }

    // Build diff(old, new) and diff(old, in_slice)
    let in_start0 = where_1.saturating_sub(1);
    let in_slice = &orig_lines[in_start0..(in_start0 + matched).min(orig_lines.len())];

    let ops_new = diff_by(old_lines, new_lines, |a, b| a == b);
    let ops_in = diff_by(old_lines, in_slice, |a, b| lines_match(a, b, ignore_ws));

    // Convert ops into per-old-index actions and before-old-index insertions
    let mut new_ins_before = alloc::vec![Vec::<usize>::new(); old_lines.len() + 1];
    let mut old_del_new = alloc::vec![false; old_lines.len()];
    let mut old_idx = 0usize;
    let mut new_idx = 0usize;
    for op in &ops_new {
        match *op {
            DiffOp::Equal(_, _) => {
                old_idx += 1;
                new_idx += 1;
            }
            DiffOp::Delete(_) => {
                old_del_new[old_idx] = true;
                old_idx += 1;
            }
            DiffOp::Insert(_) => {
                new_ins_before[old_idx].push(new_idx);
                new_idx += 1;
            }
        }
    }

    let mut in_ins_before = alloc::vec![Vec::<usize>::new(); old_lines.len() + 1];
    let mut old_del_in = alloc::vec![false; old_lines.len()];
    let mut oi = 0usize;
    let mut ii = 0usize;
    for op in &ops_in {
        match *op {
            DiffOp::Equal(_, _) => {
                oi += 1;
                ii += 1;
            }
            DiffOp::Delete(_) => {
                old_del_in[oi] = true;
                oi += 1;
            }
            DiffOp::Insert(_) => {
                in_ins_before[oi].push(ii);
                ii += 1;
            }
        }
    }

    // Walk 0..=old_lines.len() emitting clean, merged, already-applied, or conflict regions
    let orig_at = |idx: usize, fallback_p: usize| -> Vec<u8> {
        if idx >= in_start0 {
            if let Some(line) = in_slice.get(idx - in_start0) {
                return line.clone();
            }
        }
        old_lines.get(fallback_p).cloned().unwrap_or_default()
    };
    let mut results: Vec<(&'static str, usize, usize)> = Vec::new();
    let mut has_conflict = false;
    let mut p = 0usize;
    while p <= old_lines.len() {
        let patch_wants_ins = !new_ins_before[p].is_empty();
        let patch_wants_del = p < old_lines.len() && old_del_new[p];
        let local_has_ins = !in_ins_before[p].is_empty();
        let local_has_del = p < old_lines.len() && old_del_in[p];

        if !patch_wants_ins && !patch_wants_del && !local_has_ins && !local_has_del {
            if p < old_lines.len() {
                out_lines.push(orig_at(*next_orig_idx, p));
                *next_orig_idx += 1;
                where_1 += 1;
            }
            p += 1;
            continue;
        }

        // Check non-conflicting cases first:
        // Case 1: Only patch modifies at p (no local change spanning or touching this range)
        if (patch_wants_ins || patch_wants_del) && !local_has_ins && !local_has_del {
            let mut ins_lines_list: Vec<Vec<u8>> = new_ins_before[p]
                .iter()
                .map(|&ni| new_lines[ni].clone())
                .collect();
            let mut conflict_here = false;
            let mut q = p;
            let mut consumed_ins_at_q = !patch_wants_del;
            while q < old_lines.len() && old_del_new[q] {
                if old_del_in[q] || !in_ins_before[q].is_empty() {
                    conflict_here = true;
                    break;
                }
                q += 1;
                if q <= old_lines.len()
                    && !new_ins_before[q].is_empty()
                    && !old_del_new.get(q).copied().unwrap_or(false)
                {
                    if (q < old_lines.len() && old_del_in[q]) || !in_ins_before[q].is_empty() {
                        conflict_here = true;
                        break;
                    }
                    for &ni in &new_ins_before[q] {
                        ins_lines_list.push(new_lines[ni].clone());
                    }
                    consumed_ins_at_q = true;
                    break;
                }
            }
            if !conflict_here
                && ((q < old_lines.len() && old_del_in[q]) || !in_ins_before[q].is_empty())
            {
                conflict_here = true;
            }
            if !conflict_here {
                let old_span = q - p;
                let rep_from = (where_1 as isize + *out_offset) as usize;
                let rep_to = rep_from + ins_lines_list.len().saturating_sub(1);
                if verbose || (!quiet && !applies_cleanly) {
                    results.push(("merged", rep_from, rep_to));
                }
                for l in &ins_lines_list {
                    out_lines.push(l.clone());
                }
                *next_orig_idx += old_span;
                where_1 += old_span;
                *out_offset += ins_lines_list.len() as isize - old_span as isize;
                if consumed_ins_at_q {
                    if q >= old_lines.len() {
                        break;
                    }
                    out_lines.push(orig_at(*next_orig_idx, q));
                    *next_orig_idx += 1;
                    where_1 += 1;
                    p = q + 1;
                } else {
                    p = q;
                }
                continue;
            }
        }

        // Case 2: Only local modifies at p (patch keeps context and doesn't touch this range)
        if !patch_wants_ins && !patch_wants_del && (local_has_ins || local_has_del) {
            let mut local_ins_list: Vec<Vec<u8>> = in_ins_before[p]
                .iter()
                .map(|&li| in_slice[li].clone())
                .collect();
            let mut conflict_here = false;
            let mut q = p;
            let mut consumed_ins_at_q = !local_has_del;
            while q < old_lines.len() && old_del_in[q] {
                if old_del_new[q] || !new_ins_before[q].is_empty() {
                    conflict_here = true;
                    break;
                }
                q += 1;
                if q <= old_lines.len()
                    && !in_ins_before[q].is_empty()
                    && !old_del_in.get(q).copied().unwrap_or(false)
                {
                    if (q < old_lines.len() && old_del_new[q]) || !new_ins_before[q].is_empty() {
                        conflict_here = true;
                        break;
                    }
                    for &li in &in_ins_before[q] {
                        local_ins_list.push(in_slice[li].clone());
                    }
                    consumed_ins_at_q = true;
                    break;
                }
            }
            if !conflict_here
                && ((q < old_lines.len() && old_del_new[q]) || !new_ins_before[q].is_empty())
            {
                conflict_here = true;
            }
            if !conflict_here {
                for l in local_ins_list {
                    out_lines.push(l);
                    *next_orig_idx += 1;
                    where_1 += 1;
                }
                if consumed_ins_at_q {
                    if q >= old_lines.len() {
                        break;
                    }
                    out_lines.push(orig_at(*next_orig_idx, q));
                    *next_orig_idx += 1;
                    where_1 += 1;
                    p = q + 1;
                } else {
                    p = q;
                }
                continue;
            }
        }

        // Conflict or already-applied region! Expand to cover contiguous changes on either side.
        let start_p = p;
        let mut end_p = p;
        let mut local_seg: Vec<Vec<u8>> = Vec::new();
        let mut patch_seg: Vec<Vec<u8>> = Vec::new();
        let mut base_seg: Vec<Vec<u8>> = Vec::new();

        loop {
            for &li in &in_ins_before[end_p] {
                local_seg.push(in_slice[li].clone());
                *next_orig_idx += 1;
                where_1 += 1;
            }
            for &ni in &new_ins_before[end_p] {
                patch_seg.push(new_lines[ni].clone());
            }
            if end_p >= old_lines.len() {
                break;
            }
            let d_new = old_del_new[end_p];
            let d_in = old_del_in[end_p];
            if d_new || d_in {
                base_seg.push(old_lines[end_p].clone());
                if !d_in {
                    local_seg.push(orig_at(*next_orig_idx, end_p));
                    *next_orig_idx += 1;
                    where_1 += 1;
                }
                if !d_new {
                    patch_seg.push(old_lines[end_p].clone());
                }
                end_p += 1;
            } else {
                break;
            }
        }
        let _ = start_p;

        if local_seg == patch_seg {
            let from = (where_1 as isize - local_seg.len() as isize + *out_offset) as usize;
            let to = from + local_seg.len().saturating_sub(1);
            if !quiet {
                results.push(("already applied", from, to));
            }
            for l in local_seg {
                out_lines.push(l);
            }
        } else {
            // Trim common prefix/suffix when not diff3
            let mut cpre = 0usize;
            if !use_diff3 {
                while cpre < local_seg.len()
                    && cpre < patch_seg.len()
                    && local_seg[cpre] == patch_seg[cpre]
                {
                    cpre += 1;
                }
            }
            let mut csuf = 0usize;
            if !use_diff3 {
                while csuf < (local_seg.len() - cpre)
                    && csuf < (patch_seg.len() - cpre)
                    && local_seg[local_seg.len() - 1 - csuf]
                        == patch_seg[patch_seg.len() - 1 - csuf]
                {
                    csuf += 1;
                }
            }
            let orig_here = where_1 - local_seg.len();
            for l in &local_seg[..cpre] {
                out_lines.push(l.clone());
            }
            let loc_mid = &local_seg[cpre..local_seg.len() - csuf];
            let pat_mid = &patch_seg[cpre..patch_seg.len() - csuf];
            let mut conflict_block = Vec::new();
            conflict_block.push(b"<<<<<<<".to_vec());
            conflict_block.extend_from_slice(loc_mid);
            if use_diff3 {
                conflict_block.push(b"|||||||".to_vec());
                conflict_block.extend_from_slice(&base_seg);
            }
            conflict_block.push(b"=======".to_vec());
            conflict_block.extend_from_slice(pat_mid);
            conflict_block.push(b">>>>>>>".to_vec());

            let rep_from = ((orig_here + cpre) as isize + *out_offset) as usize;
            let rep_to = rep_from + conflict_block.len() - 1;
            has_conflict = true;
            if !quiet {
                results.push(("NOT MERGED", rep_from, rep_to));
            }
            *out_offset += conflict_block.len() as isize - loc_mid.len() as isize;
            out_lines.extend(conflict_block);
            for l in &local_seg[local_seg.len() - csuf..] {
                out_lines.push(l.clone());
            }
        }
        let _ = start_p;
        if end_p >= old_lines.len() {
            break;
        }
        out_lines.push(orig_at(*next_orig_idx, end_p));
        *next_orig_idx += 1;
        where_1 += 1;
        p = end_p + 1;
    }

    let final_last_frozen = (in_start0 + matched).max(last_frozen_line);
    if results.is_empty() {
        return (final_last_frozen, MergeOutcome::Clean);
    }
    let mut msg = format!("Hunk #{hunk_num} ");
    let mut prev_what = "";
    for (idx, &(what, from, to)) in results.iter().enumerate() {
        if idx == 0 {
            msg.push_str(&format!("{what} at "));
        } else if prev_what == what {
            msg.push(',');
        } else {
            msg.push_str(&format!(", {what} at "));
        }
        msg.push_str(&format_linerange(from, to));
        prev_what = what;
    }
    msg.push_str(".\n");
    if has_conflict {
        (final_last_frozen, MergeOutcome::Conflict(msg.into_bytes()))
    } else {
        (final_last_frozen, MergeOutcome::Merged(msg.into_bytes()))
    }
}

fn detect_and_strip_patch_cr(raw: &[u8], no_strip: bool) -> (Vec<u8>, bool) {
    if no_strip {
        return (raw.to_vec(), false);
    }
    let mut total_checked = 0usize;
    let mut crlf_checked = 0usize;
    let mut pos = 0usize;
    while pos < raw.len() {
        let end = raw[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(raw.len(), |p| pos + p);
        let line = &raw[pos..end];
        let ends_cr = line.ends_with(b"\r");
        let stripped = line.strip_suffix(b"\r").unwrap_or(line);
        // Do not inspect @@ lines (diff -p function names may have CRs)
        if !stripped.starts_with(b"@@ ")
            && (stripped.starts_with(b"--- ")
                || stripped.starts_with(b"+++ ")
                || stripped.starts_with(b"*** ")
                || stripped.starts_with(b" ")
                || stripped.starts_with(b"-")
                || stripped.starts_with(b"+")
                || stripped.starts_with(b"!")
                || stripped.starts_with(b"< ")
                || stripped.starts_with(b"> ")
                || stripped == b"---"
                || parse_normal_header(stripped).is_some())
        {
            total_checked += 1;
            if ends_cr {
                crlf_checked += 1;
            }
        }
        pos = if end < raw.len() { end + 1 } else { raw.len() };
    }
    if total_checked == 0 || crlf_checked != total_checked {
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

fn extract_hunk_function(rh: &Hunk) -> &[u8] {
    let Some(hdr) = rh.raw_lines.first() else {
        return b"";
    };
    if hdr.starts_with(b"***************") {
        return &hdr[15..];
    }
    if hdr.starts_with(b"@@ ") {
        if let Some(pos) = hdr[3..].windows(3).position(|w| w == b" @@") {
            return &hdr[3 + pos + 3..];
        }
    }
    b""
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
    if let Some(il) = fp.header_lines.iter().find(|l| l.starts_with(b"Index:")) {
        rej.extend_from_slice(il);
        rej.push(b'\n');
    }
    if eff == DiffKind::Unified {
        rej.extend_from_slice(b"--- ");
        rej.extend_from_slice(old_n);
        rej.push(b'\n');
        rej.extend_from_slice(b"+++ ");
        rej.extend_from_slice(new_n);
        rej.push(b'\n');
        for rh in failed_hunks {
            let func = extract_hunk_function(rh);
            let old_r = if rh.old_len == 1 {
                format!("{}", rh.old_start)
            } else {
                format!("{},{}", rh.old_start, rh.old_len)
            };
            let new_r = if rh.new_len == 1 {
                format!("{}", rh.new_start)
            } else {
                format!("{},{}", rh.new_start, rh.new_len)
            };
            rej.extend_from_slice(format!("@@ -{old_r} +{new_r} @@").as_bytes());
            rej.extend_from_slice(func);
            rej.push(b'\n');
            let ops = diff_by(&rh.old_lines, &rh.new_lines, |a, b| a == b);
            for op in ops {
                match op {
                    DiffOp::Equal(i, _) => {
                        rej.push(b' ');
                        rej.extend_from_slice(&rh.old_lines[i]);
                        rej.push(b'\n');
                    }
                    DiffOp::Delete(i) => {
                        rej.push(b'-');
                        rej.extend_from_slice(&rh.old_lines[i]);
                        rej.push(b'\n');
                    }
                    DiffOp::Insert(j) => {
                        rej.push(b'+');
                        rej.extend_from_slice(&rh.new_lines[j]);
                        rej.push(b'\n');
                    }
                }
            }
            if !rh.old_trailing_nl || !rh.new_trailing_nl {
                rej.extend_from_slice(b"\\ No newline at end of file\n");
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
            let func = extract_hunk_function(rh);
            rej.extend_from_slice(b"***************");
            rej.extend_from_slice(func);
            rej.push(b'\n');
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
            let ops = diff_by(&rh.old_lines, &rh.new_lines, |a, b| a == b);
            let mut old_emitted: Vec<(&'static [u8], usize)> = Vec::new();
            let mut new_emitted: Vec<(&'static [u8], usize)> = Vec::new();
            let mut k = 0usize;
            while k < ops.len() {
                match ops[k] {
                    DiffOp::Equal(oi, ni) => {
                        old_emitted.push((b"  ", oi));
                        new_emitted.push((b"  ", ni));
                        k += 1;
                    }
                    _ => {
                        let mut dels = Vec::new();
                        let mut inss = Vec::new();
                        while k < ops.len() {
                            match ops[k] {
                                DiffOp::Delete(oi) => dels.push(oi),
                                DiffOp::Insert(ni) => inss.push(ni),
                                DiffOp::Equal(_, _) => break,
                            }
                            k += 1;
                        }
                        let o_tag = if inss.is_empty() { b"- " } else { b"! " };
                        let n_tag = if dels.is_empty() { b"+ " } else { b"! " };
                        for oi in dels {
                            old_emitted.push((o_tag, oi));
                        }
                        for ni in inss {
                            new_emitted.push((n_tag, ni));
                        }
                    }
                }
            }
            if old_emitted.iter().any(|(t, _)| *t != b"  ") {
                for (tag, oi) in &old_emitted {
                    rej.extend_from_slice(tag);
                    rej.extend_from_slice(&rh.old_lines[*oi]);
                    rej.push(b'\n');
                }
                if !rh.old_trailing_nl {
                    rej.extend_from_slice(b"\\ No newline at end of file\n");
                }
            }
            if rh.new_len <= 1 {
                rej.extend_from_slice(format!("--- {} ----\n", rh.new_start).as_bytes());
            } else {
                rej.extend_from_slice(format!("--- {},{n_end} ----\n", rh.new_start).as_bytes());
            }
            if new_emitted.iter().any(|(t, _)| *t != b"  ") {
                for (tag, ni) in &new_emitted {
                    rej.extend_from_slice(tag);
                    rej.extend_from_slice(&rh.new_lines[*ni]);
                    rej.push(b'\n');
                }
                if !rh.new_trailing_nl {
                    rej.extend_from_slice(b"\\ No newline at end of file\n");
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

    let (patch_bytes, stripped_cr) =
        detect_and_strip_patch_cr(&raw_patch_bytes, no_strip_trailing_cr);

    let patches = match parse_patches(&patch_bytes, forced_diff_type, orig_operand.is_some()) {
        Ok(p) => p,
        Err((_, msg)) => {
            return emit_patch_fatal(sys, program_name, &msg);
        }
    };
    let _ = (patch_get, debug_flags);
    let mut stdout_msg = Vec::new();
    let mut any_failed = false;

    if patches.is_empty() {
        if !patch_bytes.is_empty() {
            return emit_patch_fatal(
                sys,
                program_name,
                b"Only garbage was found in the patch input.",
            );
        }
        if let (Some(orig), Some(out_p)) = (orig_operand, output_file.as_ref()) {
            let data = sys.read_file(orig).unwrap_or_default();
            if !dry_run {
                ensure_parent_dirs(sys, out_p);
                let _ = sys.unlink(out_p);
                if let Ok(fd) = sys.open_truncate_target(out_p, false) {
                    let _ = sys.ftruncate_fd(fd, 0);
                    let _ = sys.write_fd(fd, &data);
                    let _ = sys.close_fd(fd);
                }
            }
            if verbosity != Verbosity::Silent {
                let verb = if dry_run { "checking" } else { "patching" };
                stdout_msg.extend_from_slice(format!("{verb} file ").as_bytes());
                stdout_msg.extend_from_slice(&quote_patch_name(out_p, quoting_style, loc));
                stdout_msg.extend_from_slice(b" (read from ");
                stdout_msg.extend_from_slice(&quote_patch_name(orig, quoting_style, loc));
                stdout_msg.extend_from_slice(b")\n");
            }
        }
        if !stdout_msg.is_empty() {
            if let Err(c) = write_stdout_checked(sys, program_name, &stdout_msg, 2) {
                return c;
            }
        }
        return finish_stdout(sys, program_name, 0, 2);
    }

    let quiet = verbosity == Verbosity::Silent;
    let verbose = verbosity == Verbosity::Verbose;
    if stripped_cr && !quiet {
        stdout_msg.extend_from_slice(
            b"(Stripping trailing CRs from patch; use --binary to disable.)\n",
        );
    }

    let cwd = sys.getcwd().unwrap_or_else(|_| b"/".to_vec());
    let cwd_is_root = cwd == b"/";
    let mut created_backups: Vec<Vec<u8>> = Vec::new();
    let mut created_rejects: Vec<Vec<u8>> = Vec::new();
    let mut deleted_paths: Vec<Vec<u8>> = Vec::new();
    let mut dash_o_inputs: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut dash_o_written = false;

    struct QueuedWrite {
        deleted: bool,
        data: Vec<u8>,
        symlink_target: Option<Vec<u8>>,
        mode: Option<u32>,
        mtime: Option<(i64, i64)>,
        clean_empty_dirs: bool,
    }
    let mut queued_writes: BTreeMap<Vec<u8>, QueuedWrite> = BTreeMap::new();
    let mut queued_order: Vec<Vec<u8>> = Vec::new();

    let queued_hits = |qw: &BTreeMap<Vec<u8>, QueuedWrite>, path: &[u8]| -> bool {
        let norm_p = normalize_patch_key(path);
        qw.iter().any(|(k, v)| {
            v.symlink_target.is_some()
                || k.as_slice() == norm_p.as_slice()
                || (norm_p.len() > k.len()
                    && norm_p.starts_with(k)
                    && norm_p[k.len()] == b'/')
                || (k.len() > norm_p.len()
                    && k.starts_with(&norm_p)
                    && k[norm_p.len()] == b'/')
        })
    };

    let out_to_stdout = output_file.as_deref() == Some(b"-");
    let flush_info_msgs = |sys: &mut dyn Sys, msgs: &[u8]| -> Result<(), i32> {
        if msgs.is_empty() {
            return Ok(());
        }
        if out_to_stdout {
            emit_stderr(sys, msgs);
            Ok(())
        } else {
            write_stdout_checked(sys, program_name, msgs, 2)
        }
    };

    let flush_queued = |sys: &mut dyn Sys,
                        qw: &mut BTreeMap<Vec<u8>, QueuedWrite>,
                        qo: &mut Vec<Vec<u8>>|
     -> Result<(), (Vec<u8>, i32)> {
        for key in qo.drain(..) {
            if let Some(item) = qw.remove(&key) {
                if item.deleted {
                    if let Err(e) = sys.unlink(&key) {
                        if e != 2 {
                            return Err((key, e));
                        }
                    }
                    if item.clean_empty_dirs {
                        remove_empty_parent_dirs(sys, &key);
                    }
                } else if let Some(ref lt) = item.symlink_target {
                    ensure_parent_dirs(sys, &key);
                    let _ = sys.unlink(&key);
                    sys.symlink(lt, &key).map_err(|e| (key.clone(), e))?;
                } else {
                    ensure_parent_dirs(sys, &key);
                    write_patch_target_atomic(
                        sys,
                        &key,
                        &item.data,
                        false,
                        item.mode,
                        item.mtime,
                    )
                    .map_err(|e| (key.clone(), e))?;
                }
            }
        }
        Ok(())
    };

    for (pidx, fp) in patches.iter().enumerate() {
        let deferred_malformed = match fp.parse_error {
            Some(ref err_msg) if err_msg.starts_with(b"malformed patch") => {
                Some(err_msg.clone())
            }
            Some(ref err_msg) => {
                if let Err((fp_path, e)) = flush_queued(sys, &mut queued_writes, &mut queued_order) {
                    let _ = flush_info_msgs(sys, &stdout_msg);
                    return emit_patch_write_fatal(sys, program_name, &fp_path, e, quoting_style, loc);
                }
                let _ = flush_info_msgs(sys, &stdout_msg);
                return emit_patch_fatal(sys, program_name, err_msg);
            }
            None => None,
        };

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

        let mut eff_reverse = reverse;
        let is_copy = fp.copy_from.is_some() || fp.copy_to.is_some();
        let is_rename = fp.rename_from.is_some() || fp.rename_to.is_some();

        let old_git_mode_pre = if eff_reverse { fp.new_mode } else { fp.old_mode };
        let new_git_mode_pre = if eff_reverse { fp.old_mode } else { fp.new_mode };
        let is_git_symlink_pre = new_git_mode_pre.is_some_and(|m| (m & 0o170000) == 0o120000)
            || old_git_mode_pre.is_some_and(|m| (m & 0o170000) == 0o120000);

        let (resolved_in, resolved_out, early_symlink_refusal): (Option<Vec<u8>>, Option<Vec<u8>>, Option<(Vec<u8>, Option<Vec<u8>>)>) =
            {
                let mut stripped_cands: [Option<Vec<u8>>; 3] = [None, None, None];
                let mut stats: [Option<FileStat>; 3] = [None, None, None];
                let mut valid_safe: [bool; 3] = [false, false, false];
                let mut warned_invalid: Vec<Vec<u8>> = Vec::new();
                let mut check_valid = |cand: &[u8], out: &mut Vec<u8>| -> bool {
                    if filename_is_safe(cand, cwd_is_root) {
                        true
                    } else {
                        if !warned_invalid.iter().any(|w| w.as_slice() == cand) {
                            out.extend_from_slice(b"Ignoring potentially dangerous file name ");
                            out.extend_from_slice(&quote_patch_name(cand, quoting_style, loc));
                            out.push(b'\n');
                            warned_invalid.push(cand.to_vec());
                        }
                        false
                    }
                };

                if let Some(op) = orig_operand {
                    stripped_cands[0] = Some(op.to_vec());
                    if fp.is_git_diff {
                        if !queued_writes.is_empty() && queued_hits(&queued_writes, op) {
                            if let Err((fp_path, e)) = flush_queued(sys, &mut queued_writes, &mut queued_order) {
                                let _ = flush_info_msgs(sys, &stdout_msg);
                                return emit_patch_write_fatal(sys, program_name, &fp_path, e, quoting_style, loc);
                            }
                        }
                    } else if !queued_writes.is_empty() {
                        if let Err((fp_path, e)) = flush_queued(sys, &mut queued_writes, &mut queued_order) {
                            let _ = flush_info_msgs(sys, &stdout_msg);
                            return emit_patch_write_fatal(sys, program_name, &fp_path, e, quoting_style, loc);
                        }
                    }
                    stats[0] = if deleted_paths.iter().any(|d| d == op) {
                        None
                    } else {
                        sys.stat(op, follow_symlinks).ok()
                    };
                    valid_safe[0] = true;
                } else {
                    let raw_cands: [Option<&Vec<u8>>; 3] = [
                        fp.old_name.as_ref(),
                        fp.new_name.as_ref(),
                        if posixly_correct || (fp.old_name.is_none() && fp.new_name.is_none()) {
                            fp.index_name.as_ref()
                        } else {
                            None
                        },
                    ];
                    for idx in 0..3 {
                        if let Some(raw) = raw_cands[idx] {
                            if raw.as_slice() == b"/dev/null" {
                                continue;
                            }
                            stripped_cands[idx] = strip_path(raw, strip);
                        }
                    }
                    if fp.is_git_diff {
                        if !queued_writes.is_empty() {
                            let need_flush = if is_copy || is_rename {
                                let out_idx = if eff_reverse { 0 } else { 1 };
                                let out_hit = stripped_cands[out_idx]
                                    .as_deref()
                                    .is_some_and(|s| queued_hits(&queued_writes, s));
                                let prefix_hit = stripped_cands.iter().flatten().any(|s| {
                                    let ns = normalize_patch_key(s);
                                    queued_writes.iter().any(|(k, v)| {
                                        v.symlink_target.is_some()
                                            || (ns.len() > k.len()
                                                && ns.starts_with(k)
                                                && ns[k.len()] == b'/')
                                    })
                                });
                                out_hit || prefix_hit
                            } else {
                                stripped_cands
                                    .iter()
                                    .flatten()
                                    .any(|s| queued_hits(&queued_writes, s))
                            };
                            if need_flush {
                                if let Err((fp_path, e)) = flush_queued(sys, &mut queued_writes, &mut queued_order) {
                                    let _ = flush_info_msgs(sys, &stdout_msg);
                                    return emit_patch_write_fatal(sys, program_name, &fp_path, e, quoting_style, loc);
                                }
                            }
                        }
                    } else if !queued_writes.is_empty() {
                        if let Err((fp_path, e)) = flush_queued(sys, &mut queued_writes, &mut queued_order) {
                            let _ = flush_info_msgs(sys, &stdout_msg);
                            return emit_patch_write_fatal(sys, program_name, &fp_path, e, quoting_style, loc);
                        }
                    }
                    for idx in 0..3 {
                        if let Some(ref s) = stripped_cands[idx] {
                            let st = if deleted_paths.iter().any(|d| d == s) {
                                None
                            } else {
                                sys.stat(s, follow_symlinks).ok()
                            };
                            if st.is_some() {
                                valid_safe[idx] = check_valid(s, &mut stdout_msg);
                            }
                            stats[idx] = st;
                        }
                    }
                }

                let mut chosen_idx: Option<usize> = if orig_operand.is_some() { Some(0) } else { None };
                if chosen_idx.is_none() {
                    if posixly_correct {
                        for idx in 0..3 {
                            if stats[idx].is_some() && valid_safe[idx] {
                                chosen_idx = Some(idx);
                                break;
                            }
                        }
                    } else {
                        // best_name among existing files
                        let mut best_key: Option<(usize, usize, usize)> = None;
                        for idx in 0..3 {
                            if stats[idx].is_some() && valid_safe[idx] {
                                if let Some(ref name) = stripped_cands[idx] {
                                    let key = (
                                        count_components(name, false, sys),
                                        name.rsplit(|&b| b == b'/').next().unwrap_or(name).len(),
                                        name.len(),
                                    );
                                    if best_key.is_none_or(|bk| key < bk) {
                                        best_key = Some(key);
                                        chosen_idx = Some(idx);
                                    }
                                }
                            }
                        }
                    }
                }

                // Symlink refusal check before maybe_reverse (e.g. creating over an existing symlink)
                let sym_refusal = if let Some(cidx) = chosen_idx {
                    if let (Some(st), Some(cname)) = (stats[cidx], stripped_cands[cidx].as_ref()) {
                        if (st.mode & 0o170000) == 0o120000 && !is_git_symlink_pre && !follow_symlinks {
                            Some((cname.clone(), output_file.clone()))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };

                // maybe_reverse check
                let first_non_null = stripped_cands
                    .iter()
                    .enumerate()
                    .find_map(|(idx, o)| o.as_ref().map(|v| (idx, v.clone())));
                let mut skip_due_to_reverse_prompt = false;
                let mut skipped_hunk_msg = false;

                if sym_refusal.is_none() {
                    if let Some((f_idx, f_name)) = first_non_null {
                        let check_idx = chosen_idx.unwrap_or(f_idx);
                        let check_name = stripped_cands[check_idx].as_deref().unwrap_or(&f_name);
                        let nonexistent = stats[check_idx].is_none();
                        let is_empty = nonexistent
                            || stats[check_idx].is_some_and(|st| st.size == 0);
                        let says_nonex = if eff_reverse ^ is_empty {
                            fp.new_nonexistent
                        } else {
                            fp.old_nonexistent
                        };
                        let mut looks_reversed = (!is_empty as u8) < says_nonex;
                        if is_empty {
                            let a = if eff_reverse ^ nonexistent {
                                fp.new_nonexistent
                            } else {
                                fp.old_nonexistent
                            };
                            let b = if (!eff_reverse) ^ nonexistent {
                                fp.new_nonexistent
                            } else {
                                fp.old_nonexistent
                            };
                            if a == 1 && b == 2 {
                                looks_reversed = false;
                            }
                        }
                        if fp.hunks.is_empty()
                            && !eff_reverse
                            && fp.new_nonexistent == 2
                            && !nonexistent
                        {
                            looks_reversed = false;
                        }
                        if looks_reversed && !is_copy && !is_rename {
                            let action = if nonexistent {
                                "delete"
                            } else if is_empty {
                                "empty out"
                            } else {
                                "create"
                            };
                            let state = if nonexistent {
                                "does not exist"
                            } else if is_empty {
                                "is already empty"
                            } else {
                                "already exists"
                            };
                            let qn = quote_patch_name(check_name, quoting_style, loc);
                            let rev_note = if eff_reverse { ", when reversed," } else { "" };
                            stdout_msg.extend_from_slice(
                                format!("The next patch{rev_note} would {action} the file ")
                                    .as_bytes(),
                            );
                            stdout_msg.extend_from_slice(&qn);
                            stdout_msg.extend_from_slice(format!(",\nwhich {state}!").as_bytes());
                            if force {
                                stdout_msg.extend_from_slice(b"  Applying it anyway.\n");
                                if chosen_idx.is_none() {
                                    chosen_idx = Some(f_idx);
                                }
                            } else if batch {
                                stdout_msg.extend_from_slice(b"  Assuming -R.\n");
                                eff_reverse = !eff_reverse;
                                if chosen_idx.is_none() {
                                    chosen_idx = Some(f_idx);
                                }
                            } else {
                                stdout_msg.extend_from_slice(
                                    b"  Assume -R? [n] \nApply anyway? [n] \nSkipping patch.\n",
                                );
                                skip_due_to_reverse_prompt = true;
                                skipped_hunk_msg = true;
                            }
                        }
                    }
                }

                if skip_due_to_reverse_prompt {
                    if skipped_hunk_msg && fp.kind != DiffKind::Ed {
                        let n = fp.hunks.len();
                        let noun = if n == 1 { "hunk" } else { "hunks" };
                        stdout_msg.extend_from_slice(
                            format!("{n} out of {n} {noun} ignored\n").as_bytes(),
                        );
                    }
                    any_failed = true;
                    continue;
                }

                if sym_refusal.is_none() && chosen_idx.is_none() {
                    let creating = if eff_reverse {
                        fp.new_nonexistent
                    } else {
                        fp.old_nonexistent
                    } > 0;
                    if creating {
                        let mut min_newdirs = usize::MAX;
                        let mut newdirs = [usize::MAX; 3];
                        for idx in 0..3 {
                            if let Some(ref name) = stripped_cands[idx] {
                                let nd = count_components(name, false, sys)
                                    .saturating_sub(count_components(name, true, sys));
                                newdirs[idx] = nd;
                                if nd < min_newdirs {
                                    min_newdirs = nd;
                                }
                            }
                        }
                        let mut best_key: Option<(usize, usize, usize)> = None;
                        for idx in 0..3 {
                            if newdirs[idx] == min_newdirs {
                                if let Some(ref name) = stripped_cands[idx] {
                                    if check_valid(name, &mut stdout_msg) {
                                        let key = (
                                            count_components(name, false, sys),
                                            name.rsplit(|&b| b == b'/')
                                                .next()
                                                .unwrap_or(name)
                                                .len(),
                                            name.len(),
                                        );
                                        if best_key.is_none_or(|bk| key < bk) {
                                            best_key = Some(key);
                                            chosen_idx = Some(idx);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                if is_copy || is_rename {
                    let in_idx = if eff_reverse { 1 } else { 0 };
                    let out_idx = if eff_reverse { 0 } else { 1 };
                    let in_c = stripped_cands[in_idx]
                        .clone()
                        .filter(|n| check_valid(n, &mut stdout_msg));
                    let out_c = stripped_cands[out_idx]
                        .clone()
                        .filter(|n| check_valid(n, &mut stdout_msg));
                    if let (Some(inn), Some(outn)) = (in_c, out_c) {
                        if stats[in_idx].is_none() && stats[out_idx].is_some() && is_rename {
                            // Already renamed
                            (Some(outn.clone()), Some(outn), sym_refusal)
                        } else {
                            (Some(inn), Some(outn), sym_refusal)
                        }
                    } else {
                        (None, None, sym_refusal)
                    }
                } else {
                    let t = chosen_idx.and_then(|idx| stripped_cands[idx].clone());
                    (t.clone(), t, sym_refusal)
                }
            };

        let _ = early_symlink_refusal;
        let (Some(in_target), Some(out_target)) = (resolved_in, resolved_out) else {
            stdout_msg.extend_from_slice(
                format!("can't find file to patch at input line {}\n", fp.header_start_line)
                    .as_bytes(),
            );
            if !matches!(fp.kind, DiffKind::Ed | DiffKind::Normal) {
                stdout_msg.extend_from_slice(if strip.is_none() {
                    b"Perhaps you should have used the -p or --strip option?\n"
                } else {
                    b"Perhaps you used the wrong -p or --strip option?\n"
                });
            }
            if !fp.header_lines.is_empty() {
                stdout_msg.extend_from_slice(b"The text leading up to this was:\n--------------------------\n");
                for hl in &fp.header_lines {
                    stdout_msg.push(b'|');
                    stdout_msg.extend_from_slice(hl);
                    stdout_msg.push(b'\n');
                }
                stdout_msg.extend_from_slice(b"--------------------------\n");
                if !force && !batch {
                    stdout_msg.extend_from_slice(b"File to patch: \nSkip this patch? [y] \n");
                }
            }
            stdout_msg.extend_from_slice(b"No file to patch.  Skipping patch.\n");
            if fp.kind != DiffKind::Ed {
                let n = fp.hunks.len();
                let noun = if n == 1 { "hunk" } else { "hunks" };
                stdout_msg.extend_from_slice(format!("{n} out of {n} {noun} ignored\n").as_bytes());
            }
            any_failed = true;
            continue;
        };

        let dest = output_file.as_deref().unwrap_or(&out_target).to_vec();
        let qin = quote_patch_name(&in_target, quoting_style, loc);
        let qdest = quote_patch_name(&dest, quoting_style, loc);

        if output_file.is_some() && !out_to_stdout && dest.contains(&b'\n') {
            if let Err((fp_path, e)) = flush_queued(sys, &mut queued_writes, &mut queued_order) {
                let _ = flush_info_msgs(sys, &stdout_msg);
                return emit_patch_write_fatal(sys, program_name, &fp_path, e, quoting_style, loc);
            }
            let _ = flush_info_msgs(sys, &stdout_msg);
            let mut msg = b"Can't create file ".to_vec();
            msg.extend_from_slice(&qdest);
            msg.extend_from_slice(b" : Invalid byte sequence");
            return emit_patch_fatal(sys, program_name, &msg);
        }

        if fp.is_git_binary {
            stdout_msg.extend_from_slice(b"File ");
            stdout_msg.extend_from_slice(&qdest);
            stdout_msg.extend_from_slice(b": git binary diffs are not supported.\n");
            any_failed = true;
            continue;
        }

        // Check symlink traversal safety on dest and in_target
        if orig_operand.is_none()
            && ((!out_to_stdout && canonicalize_rel_within_cwd(sys, &cwd, &dest).is_err())
                || canonicalize_rel_within_cwd(sys, &cwd, &in_target).is_err())
        {
            stdout_msg.extend_from_slice(b"Invalid file name ");
            stdout_msg.extend_from_slice(&qdest);
            stdout_msg.extend_from_slice(b" -- skipping patch\n");
            any_failed = true;
            continue;
        }

        let old_git_mode = if eff_reverse { fp.new_mode } else { fp.old_mode };
        let new_git_mode = if eff_reverse { fp.old_mode } else { fp.new_mode };
        let is_git_symlink = new_git_mode.is_some_and(|m| (m & 0o170000) == 0o120000)
            || old_git_mode.is_some_and(|m| (m & 0o170000) == 0o120000);

        let in_lstat = sys.stat(&in_target, follow_symlinks);
        let in_is_symlink = matches!(in_lstat, Ok(st) if (st.mode & 0o170000) == 0o120000);

        if in_is_symlink && !is_git_symlink && !follow_symlinks {
            stdout_msg.extend_from_slice(b"File ");
            stdout_msg.extend_from_slice(&qin);
            stdout_msg.extend_from_slice(b" is not a regular file -- refusing to patch\n");
            let mut failed_hunks = fp.hunks.clone();
            if eff_reverse {
                for h in &mut failed_hunks {
                    core::mem::swap(&mut h.old_start, &mut h.new_start);
                    core::mem::swap(&mut h.old_len, &mut h.new_len);
                    core::mem::swap(&mut h.old_lines, &mut h.new_lines);
                    core::mem::swap(&mut h.old_trailing_nl, &mut h.new_trailing_nl);
                }
            }
            let nf = failed_hunks.len();
            let hunk_word = if nf == 1 { "hunk" } else { "hunks" };
            let rej_path = reject_file.clone().unwrap_or_else(|| {
                let mut p = dest.clone();
                p.extend_from_slice(b".rej");
                p
            });
            stdout_msg.extend_from_slice(
                format!("{nf} out of {nf} {hunk_word} ignored").as_bytes(),
            );
            if !dry_run && !failed_hunks.is_empty() {
                stdout_msg.extend_from_slice(b" -- saving rejects to file ");
                stdout_msg.extend_from_slice(&quote_patch_name(&rej_path, quoting_style, loc));
                let rej_bytes = format_reject_file(fp, &failed_hunks, reject_format, &dest);
                let append_rej = created_rejects.iter().any(|r| r == &rej_path);
                if !append_rej {
                    let _ = sys.unlink(&rej_path);
                    created_rejects.push(rej_path.clone());
                }
                ensure_parent_dirs(sys, &rej_path);
                if let Ok(fd) = sys.open_write_target(&rej_path, append_rej) {
                    let _ = sys.write_fd(fd, &rej_bytes);
                    let _ = sys.close_fd(fd);
                }
            }
            stdout_msg.push(b'\n');
            any_failed = true;
            continue;
        }

        if read_only_behavior != ReadOnlyBehavior::Ignore
            && let Ok(st) = in_lstat
            && (st.mode & 0o170000) != 0o120000
            && sys.euidaccess(&in_target, 2).is_err()
        {
            stdout_msg.extend_from_slice(b"File ");
            stdout_msg.extend_from_slice(&qin);
            stdout_msg.extend_from_slice(b" is read-only; ");
            if read_only_behavior == ReadOnlyBehavior::Warn {
                stdout_msg.extend_from_slice(b"trying to patch anyway\n");
            } else {
                stdout_msg.extend_from_slice(b"refusing to patch\n");
                let n = fp.hunks.len();
                let hunk_word = if n == 1 { "hunk" } else { "hunks" };
                let rej_path = reject_file.clone().unwrap_or_else(|| {
                    let mut p = dest.clone();
                    p.extend_from_slice(b".rej");
                    p
                });
                stdout_msg.extend_from_slice(
                    format!("{n} out of {n} {hunk_word} ignored").as_bytes(),
                );
                if !dry_run && !fp.hunks.is_empty() {
                    stdout_msg.extend_from_slice(b" -- saving rejects to file ");
                    stdout_msg.extend_from_slice(&quote_patch_name(&rej_path, quoting_style, loc));
                    let rej_bytes = format_reject_file(fp, &fp.hunks, reject_format, &dest);
                    let append_rej = created_rejects.iter().any(|r| r == &rej_path);
                    if !append_rej {
                        let _ = sys.unlink(&rej_path);
                        created_rejects.push(rej_path.clone());
                    }
                    ensure_parent_dirs(sys, &rej_path);
                    if let Ok(fd) = sys.open_write_target(&rej_path, append_rej) {
                        let _ = sys.write_fd(fd, &rej_bytes);
                        let _ = sys.close_fd(fd);
                    }
                }
                stdout_msg.push(b'\n');
                any_failed = true;
                continue;
            }
        }

        let mut hunks = fp.hunks.clone();
        if eff_reverse {
            for h in &mut hunks {
                core::mem::swap(&mut h.old_start, &mut h.new_start);
                core::mem::swap(&mut h.old_len, &mut h.new_len);
                core::mem::swap(&mut h.old_lines, &mut h.new_lines);
                core::mem::swap(&mut h.old_trailing_nl, &mut h.new_trailing_nl);
            }
        }

        let old_symlink_target: Option<Vec<u8>> = if in_is_symlink && is_git_symlink {
            sys.readlink(&in_target).ok()
        } else {
            None
        };
        let existing: Vec<u8> = if let Some(ref lt) = old_symlink_target {
            lt.clone()
        } else if output_file.is_some()
            && let Some(prev_out) = dash_o_inputs.get(&in_target)
        {
            prev_out.clone()
        } else if deleted_paths.iter().any(|d| d == &in_target) {
            Vec::new()
        } else {
            sys.read_file(&in_target).unwrap_or_default()
        };

        let (orig_slices, mut out_trailing_nl) = split_lines_no_eol(&existing);
        let orig_lines: Vec<Vec<u8>> = orig_slices.iter().map(|s| s.to_vec()).collect();
        let mut lines: Vec<Vec<u8>> = orig_lines.clone();
        if existing.is_empty() {
            out_trailing_nl = true;
        }

        if !quiet && (fp.kind != DiffKind::Ed || verbose) {
            let verb = if dry_run { "checking" } else { "patching" };
            let kind_label = if is_git_symlink {
                "symbolic link"
            } else {
                "file"
            };
            stdout_msg.extend_from_slice(format!("{verb} {kind_label} ").as_bytes());
            stdout_msg.extend_from_slice(&qdest);
            let renamed_or_copied = in_target != dest;
            let already_renamed = !renamed_or_copied && is_rename;
            if renamed_or_copied || already_renamed {
                stdout_msg.push(b' ');
                let orig_src = if already_renamed {
                    if eff_reverse {
                        fp.new_name
                            .as_deref()
                            .and_then(|n| strip_path(n, strip))
                            .unwrap_or_else(|| in_target.clone())
                    } else {
                        fp.old_name
                            .as_deref()
                            .and_then(|n| strip_path(n, strip))
                            .unwrap_or_else(|| in_target.clone())
                    }
                } else {
                    in_target.clone()
                };
                let qsrc = quote_patch_name(&orig_src, quoting_style, loc);
                let act_word = if already_renamed {
                    "already renamed"
                } else if is_copy {
                    "copied"
                } else if is_rename {
                    "renamed"
                } else {
                    "read"
                };
                stdout_msg.extend_from_slice(format!("({act_word} from ").as_bytes());
                stdout_msg.extend_from_slice(&qsrc);
                stdout_msg.extend_from_slice(b")\n");
            } else {
                stdout_msg.push(b'\n');
            }
        }

        if let Some(ref err_msg) = deferred_malformed {
            if let Err((fp_path, e)) = flush_queued(sys, &mut queued_writes, &mut queued_order) {
                let _ = flush_info_msgs(sys, &stdout_msg);
                return emit_patch_write_fatal(sys, program_name, &fp_path, e, quoting_style, loc);
            }
            let _ = flush_info_msgs(sys, &stdout_msg);
            return emit_patch_fatal(sys, program_name, err_msg);
        }

        let mut in_offset: isize = 0;
        let mut out_offset: isize = 0;
        let mut last_frozen_line: usize = 0;
        let mut mismatch = false;
        let mut applied_count = 0usize;
        let mut failed_hunks: Vec<Hunk> = Vec::new();
        let mut merge_next_orig_idx = 0usize;
        let mut merged_lines: Vec<Vec<u8>> = Vec::new();
        let use_merge = merge_diff3.is_some();

        if fp.kind == DiffKind::Ed {
            for hunk in hunks.iter() {
                if hunk.ed_cmd == b'a' {
                    if hunk.old_start > lines.len() {
                        if let Err((fp_path, e)) = flush_queued(sys, &mut queued_writes, &mut queued_order) {
                            let _ = flush_info_msgs(sys, &stdout_msg);
                            return emit_patch_write_fatal(sys, program_name, &fp_path, e, quoting_style, loc);
                        }
                        let _ = flush_info_msgs(sys, &stdout_msg);
                        return emit_patch_fatal(
                            sys,
                            program_name,
                            b"ed script failed: line out of range",
                        );
                    }
                    lines.splice(hunk.old_start..hunk.old_start, hunk.new_lines.clone());
                    applied_count += 1;
                } else {
                    let start0 = hunk.old_start.saturating_sub(1);
                    if hunk.old_start == 0 || start0 + hunk.old_len > lines.len() {
                        if let Err((fp_path, e)) = flush_queued(sys, &mut queued_writes, &mut queued_order) {
                            let _ = flush_info_msgs(sys, &stdout_msg);
                            return emit_patch_write_fatal(sys, program_name, &fp_path, e, quoting_style, loc);
                        }
                        let _ = flush_info_msgs(sys, &stdout_msg);
                        return emit_patch_fatal(
                            sys,
                            program_name,
                            b"ed script failed: line out of range",
                        );
                    }
                    lines.splice(start0..start0 + hunk.old_len, hunk.new_lines.clone());
                    applied_count += 1;
                }
            }
        } else if fp.is_binary_diff {
            if !existing.is_empty() {
                mismatch = true;
            }
        } else {
            for (hidx, hunk) in hunks.iter().enumerate() {
                let hnum = hidx + 1;
                if let Some(def_sym) = ifdef_name.as_ref() {
                    let target_idx = hunk
                        .old_start
                        .saturating_sub(1)
                        .saturating_add_signed(out_offset)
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
                    out_offset += repl.len() as isize - old_mid_len as isize;
                    applied_count += 1;
                    continue;
                }

                let hunk_max_fuzz = if use_merge { 0 } else { max_fuzz };
                let prev_in_off = in_offset;
                let loc_res = locate_hunk_gnu(
                    &orig_lines,
                    hunk,
                    &mut in_offset,
                    last_frozen_line,
                    hunk_max_fuzz,
                    ignore_ws,
                );

                let create_conflict = match loc_res {
                    Some((1, _, _, _))
                        if (if eff_reverse {
                            fp.new_nonexistent
                        } else {
                            fp.old_nonexistent
                        }) == 2
                            && !existing.is_empty() =>
                    {
                        true
                    }
                    _ => false,
                };

                if let Some((where_1, fuzz, p_fuzz, s_fuzz)) = loc_res.filter(|_| !create_conflict)
                {
                    if use_merge {
                        let (new_frozen, outcome) = merge_hunk_lines(
                            hnum,
                            &hunk.old_lines,
                            &hunk.new_lines,
                            &orig_lines,
                            hunk,
                            prev_in_off,
                            last_frozen_line,
                            &mut out_offset,
                            merge_diff3.unwrap_or(false),
                            ignore_ws,
                            Some(where_1),
                            &mut merged_lines,
                            &mut merge_next_orig_idx,
                            quiet,
                            verbose,
                        );
                        last_frozen_line = new_frozen;
                        if let MergeOutcome::Merged(m) = outcome {
                            stdout_msg.extend_from_slice(&m);
                        }
                        out_trailing_nl = hunk.new_trailing_nl;
                        applied_count += 1;
                    } else {
                        let newwhere = (where_1 as isize + out_offset) as usize;
                        if fuzz > 0 || in_offset != 0 {
                            mismatch = true;
                        }
                        if verbose || ((in_offset != 0 || fuzz != 0) && !quiet) {
                            let mut msg = format!("Hunk #{hnum} succeeded at {newwhere}");
                            if fuzz > 0 {
                                msg.push_str(&format!(" with fuzz {fuzz}"));
                            }
                            if in_offset != 0 {
                                let unit = if in_offset == 1 { "line" } else { "lines" };
                                msg.push_str(&format!(" (offset {in_offset} {unit})"));
                            }
                            msg.push_str(".\n");
                            stdout_msg.extend_from_slice(msg.as_bytes());
                        }
                        let old_mid_len = hunk.old_lines.len().saturating_sub(p_fuzz + s_fuzz);
                        let new_lo = p_fuzz.min(hunk.new_lines.len());
                        let new_hi = hunk.new_lines.len().saturating_sub(s_fuzz);
                        let new_mid = hunk.new_lines[new_lo..new_hi].to_vec();
                        let apply_idx = ((where_1 - 1 + p_fuzz) as isize + out_offset) as usize;
                        lines.splice(apply_idx..apply_idx + old_mid_len, new_mid.clone());
                        out_trailing_nl = hunk.new_trailing_nl;
                        out_offset += new_mid.len() as isize - old_mid_len as isize;
                        last_frozen_line = where_1 - 1 + hunk.old_lines.len().saturating_sub(s_fuzz);
                        applied_count += 1;
                    }
                } else if forward {
                    let mut rev_hunk = hunk.clone();
                    core::mem::swap(&mut rev_hunk.old_start, &mut rev_hunk.new_start);
                    core::mem::swap(&mut rev_hunk.old_len, &mut rev_hunk.new_len);
                    core::mem::swap(&mut rev_hunk.old_lines, &mut rev_hunk.new_lines);
                    let mut tmp_off = prev_in_off;
                    if locate_hunk_gnu(
                        &orig_lines,
                        &rev_hunk,
                        &mut tmp_off,
                        last_frozen_line,
                        hunk_max_fuzz,
                        ignore_ws,
                    )
                    .is_some()
                    {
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
                    let newwhere = (hunk.old_start as isize + out_offset).max(1) as usize;
                    if !quiet {
                        stdout_msg.extend_from_slice(
                            format!("Hunk #{hnum} FAILED at {newwhere}.\n").as_bytes(),
                        );
                    }
                } else if let Some(use_diff3) = merge_diff3 {
                    let (new_frozen, outcome) = merge_hunk_lines(
                        hnum,
                        &hunk.old_lines,
                        &hunk.new_lines,
                        &orig_lines,
                        hunk,
                        prev_in_off,
                        last_frozen_line,
                        &mut out_offset,
                        use_diff3,
                        ignore_ws,
                        None,
                        &mut merged_lines,
                        &mut merge_next_orig_idx,
                        quiet,
                        verbose,
                    );
                    last_frozen_line = new_frozen;
                    out_trailing_nl = hunk.new_trailing_nl;
                    applied_count += 1;
                    match outcome {
                        MergeOutcome::Clean => {}
                        MergeOutcome::Merged(m) => {
                            stdout_msg.extend_from_slice(&m);
                        }
                        MergeOutcome::Conflict(m) => {
                            mismatch = true;
                            any_failed = true;
                            stdout_msg.extend_from_slice(&m);
                        }
                    }
                } else {
                    mismatch = true;
                    any_failed = true;
                    failed_hunks.push(hunk.clone());
                    let newwhere = (hunk.old_start as isize + out_offset).max(1) as usize;
                    let patch_cr = hunk
                        .old_lines
                        .first()
                        .or_else(|| hunk.new_lines.first())
                        .is_some_and(|l| l.ends_with(b"\r"));
                    let inp_cr = if !orig_lines.is_empty() {
                        let idx = newwhere.min(orig_lines.len()).saturating_sub(1);
                        orig_lines[idx].ends_with(b"\r")
                    } else {
                        false
                    };
                    let cr_note = if !orig_lines.is_empty() && patch_cr != inp_cr {
                        " (different line endings)"
                    } else {
                        ""
                    };
                    if !quiet {
                        stdout_msg.extend_from_slice(
                            format!("Hunk #{hnum} FAILED at {newwhere}{cr_note}.\n").as_bytes(),
                        );
                    }
                }
            }
            if use_merge {
                while merge_next_orig_idx < orig_lines.len() {
                    merged_lines.push(orig_lines[merge_next_orig_idx].clone());
                    merge_next_orig_idx += 1;
                }
                lines = merged_lines;
            }
        }

        let mut final_bytes = Vec::new();
        for (li, ln) in lines.iter().enumerate() {
            final_bytes.extend_from_slice(ln);
            if li + 1 < lines.len() || out_trailing_nl {
                final_bytes.push(b'\n');
            }
        }

        let expected_empty = (if eff_reverse {
            fp.old_nonexistent
        } else {
            fp.new_nonexistent
        }) == 2;
        let should_delete = final_bytes.is_empty()
            && (remove_empty || (expected_empty && !posixly_correct) || is_git_symlink);

        if !final_bytes.is_empty()
            && expected_empty
            && (remove_empty || !posixly_correct)
            && !(use_merge && any_failed)
        {
            mismatch = true;
            any_failed = true;
            if !quiet {
                stdout_msg.extend_from_slice(b"Not deleting file ");
                stdout_msg.extend_from_slice(&qdest);
                stdout_msg.extend_from_slice(b" as content differs from patch\n");
            }
        }

        let set_mode = new_git_mode.is_some() && old_git_mode != new_git_mode;
        let anything_changed = applied_count > 0
            || fp.kind == DiffKind::Ed
            || set_mode
            || is_copy
            || is_rename
            || (should_delete && in_lstat.is_ok());

        if !dry_run {
            if output_file.is_none() && dest.contains(&b'\n') {
                if let Err((fp_path, e)) = flush_queued(sys, &mut queued_writes, &mut queued_order) {
                    let _ = flush_info_msgs(sys, &stdout_msg);
                    return emit_patch_write_fatal(sys, program_name, &fp_path, e, quoting_style, loc);
                }
                let _ = flush_info_msgs(sys, &stdout_msg);
                let mut msg = b"Can't rename file ab.XXXXXX to ".to_vec();
                msg.extend_from_slice(&qdest);
                msg.extend_from_slice(b" : Invalid byte sequence");
                return emit_patch_fatal(sys, program_name, &msg);
            }

            let need_backup =
                backup || (backup_if_mismatch && (mismatch || !failed_hunks.is_empty()));
            if need_backup && output_file.is_none() {
                let mut bak_targets: Vec<&[u8]> = Vec::new();
                if is_rename && in_target != dest {
                    bak_targets.push(&in_target);
                }
                bak_targets.push(&dest);
                for bt in bak_targets {
                    if let Some(bak) = compute_backup_path(
                        sys,
                        bt,
                        backup_type,
                        origprae.as_deref(),
                        origbase.as_deref(),
                        origsuff.as_deref(),
                        &simple_suffix,
                    ) {
                        if !created_backups.iter().any(|b| b == &bak) {
                            ensure_parent_dirs(sys, &bak);
                            let _ = sys.unlink(&bak);
                            if bt == in_target.as_slice() && is_git_symlink {
                                if let Some(ref lt) = old_symlink_target {
                                    let _ = sys.symlink(lt, &bak);
                                } else if let Ok(fd) = sys.open_write_target(&bak, false) {
                                    let _ = sys.close_fd(fd);
                                }
                            } else if let Ok(st) = sys.stat(bt, follow_symlinks) {
                                let bt_data = if bt == in_target.as_slice() {
                                    existing.clone()
                                } else {
                                    sys.read_file(bt).unwrap_or_default()
                                };
                                if let Ok(fd) = sys.open_write_target(&bak, false) {
                                    let _ = sys.write_fd(fd, &bt_data);
                                    let _ = sys.close_fd(fd);
                                }
                                let _ = sys.chmod_path(&bak, st.mode & 0o7777);
                            } else if let Ok(fd) = sys.open_write_target(&bak, false) {
                                let _ = sys.close_fd(fd);
                            }
                            created_backups.push(bak);
                        }
                    }
                }
            }

            let mut target_mtime: Option<(i64, i64)> = None;
            if (set_time || set_utc) && anything_changed {
                let old_ts = if eff_reverse { fp.new_time } else { fp.old_time };
                let new_ts = if eff_reverse { fp.old_time } else { fp.new_time };
                let old_nonex = if eff_reverse {
                    fp.new_nonexistent
                } else {
                    fp.old_nonexistent
                };
                if let Some(nts) = new_ts {
                    let time_mismatch = !force
                        && old_nonex != 2
                        && old_ts.is_some()
                        && in_lstat.is_ok_and(|st| {
                            (st.mtime_sec, st.mtime_nsec) != old_ts.unwrap()
                        });
                    if time_mismatch {
                        stdout_msg.extend_from_slice(b"Not setting time of file ");
                        stdout_msg.extend_from_slice(&qdest);
                        stdout_msg.extend_from_slice(b" (time mismatch)\n");
                    } else if !force && (mismatch || !failed_hunks.is_empty()) {
                        stdout_msg.extend_from_slice(b"Not setting time of file ");
                        stdout_msg.extend_from_slice(&qdest);
                        stdout_msg.extend_from_slice(b" (contents mismatch)\n");
                    } else {
                        target_mtime = Some(nts);
                    }
                }
            }

            let target_mode = if set_mode {
                new_git_mode
            } else if let Ok(st) = in_lstat {
                Some(st.mode & 0o7777)
            } else {
                None
            };

            if anything_changed || out_to_stdout {
                if output_file.is_some() {
                    dash_o_inputs.insert(in_target.clone(), final_bytes.clone());
                }
                if should_delete && !out_to_stdout {
                    deleted_paths.push(dest.clone());
                } else {
                    deleted_paths.retain(|d| d != &dest);
                }
                if out_to_stdout {
                    let _ = flush_info_msgs(sys, &stdout_msg);
                    stdout_msg.clear();
                    if let Err(c) = write_stdout_checked(sys, program_name, &final_bytes, 2) {
                        return c;
                    }
                } else if fp.is_git_diff && output_file.is_none() && !should_delete {
                    if is_rename && in_target != dest {
                        let _ = sys.unlink(&in_target);
                    }
                    let qkey = normalize_patch_key(&dest);
                    if !queued_writes.contains_key(&qkey) {
                        queued_order.push(qkey.clone());
                    }
                    queued_writes.insert(
                        qkey,
                        QueuedWrite {
                            deleted: false,
                            data: final_bytes.clone(),
                            symlink_target: if is_git_symlink {
                                Some(
                                    final_bytes
                                        .strip_suffix(b"\n")
                                        .unwrap_or(&final_bytes)
                                        .to_vec(),
                                )
                            } else {
                                None
                            },
                            mode: target_mode,
                            mtime: target_mtime,
                            clean_empty_dirs: remove_empty,
                        },
                    );
                    if is_git_symlink {
                        if let Err((fp_path, e)) =
                            flush_queued(sys, &mut queued_writes, &mut queued_order)
                        {
                            let _ = flush_info_msgs(sys, &stdout_msg);
                            return emit_patch_write_fatal(
                                sys,
                                program_name,
                                &fp_path,
                                e,
                                quoting_style,
                                loc,
                            );
                        }
                    }
                } else if should_delete && output_file.is_none() {
                    if let Err(e) = sys.unlink(&dest) {
                        if e != 2 {
                            let _ = flush_info_msgs(sys, &stdout_msg);
                            return emit_patch_write_fatal(sys, program_name, &dest, e, quoting_style, loc);
                        }
                    }
                    if remove_empty {
                        remove_empty_parent_dirs(sys, &dest);
                    }
                } else if is_git_symlink && output_file.is_none() {
                    if is_rename && in_target != dest {
                        let _ = sys.unlink(&in_target);
                    }
                    ensure_parent_dirs(sys, &dest);
                    let _ = sys.unlink(&dest);
                    let lt = final_bytes.strip_suffix(b"\n").unwrap_or(&final_bytes);
                    if let Err(e) = sys.symlink(lt, &dest) {
                        let _ = flush_info_msgs(sys, &stdout_msg);
                        return emit_patch_write_fatal(sys, program_name, &dest, e, quoting_style, loc);
                    }
                } else {
                    ensure_parent_dirs(sys, &dest);
                    let append_out = output_file.is_some() && dash_o_written;
                    if let Err(e) = write_patch_target_atomic(
                        sys,
                        &dest,
                        &final_bytes,
                        append_out,
                        target_mode,
                        target_mtime,
                    ) {
                        let _ = flush_info_msgs(sys, &stdout_msg);
                        return emit_patch_write_fatal(sys, program_name, &dest, e, quoting_style, loc);
                    }
                    if is_rename && in_target != dest && output_file.is_none() {
                        let _ = sys.unlink(&in_target);
                    }
                    if output_file.is_some() {
                        dash_o_written = true;
                    }
                }
            }
        }

        if !failed_hunks.is_empty() {
            let nf = failed_hunks.len();
            let tot = hunks.len();
            let hunk_word = if tot == 1 { "hunk" } else { "hunks" };
            stdout_msg.extend_from_slice(
                format!("{nf} out of {tot} {hunk_word} FAILED").as_bytes(),
            );
            if !dry_run {
                let rej_path = reject_file.clone().unwrap_or_else(|| {
                    let mut p = if out_to_stdout { in_target.clone() } else { dest.clone() };
                    p.extend_from_slice(b".rej");
                    p
                });
                let rej_bytes = format_reject_file(fp, &failed_hunks, reject_format, &dest);
                let append_rej = created_rejects.iter().any(|r| r == &rej_path);
                if !append_rej {
                    let _ = sys.unlink(&rej_path);
                    created_rejects.push(rej_path.clone());
                }
                ensure_parent_dirs(sys, &rej_path);
                if let Err(e) = write_patch_target_atomic(sys, &rej_path, &rej_bytes, append_rej, None, None) {
                    let _ = flush_info_msgs(sys, &stdout_msg);
                    return emit_patch_write_fatal(sys, program_name, &rej_path, e, quoting_style, loc);
                }
                stdout_msg.extend_from_slice(b" -- saving rejects to file ");
                stdout_msg.extend_from_slice(&quote_patch_name(&rej_path, quoting_style, loc));
            }
            stdout_msg.push(b'\n');
        }
    }

    if !dry_run {
        if let Err((fp_path, e)) = flush_queued(sys, &mut queued_writes, &mut queued_order) {
            let _ = flush_info_msgs(sys, &stdout_msg);
            return emit_patch_write_fatal(sys, program_name, &fp_path, e, quoting_style, loc);
        }
    }

    if verbose {
        stdout_msg.extend_from_slice(b"done\n");
    }

    if let Err(c) = flush_info_msgs(sys, &stdout_msg) {
        return c;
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
    fn test_asymmetric_hunks_and_fuzz() {
        let mut sys = MockSys::default();
        sys.files.insert(b"a".to_vec(), b"1\n2\n3\n4\n5\n".to_vec());
        let diff = b"--- a\n+++ a\n@@ -2,3 +2,4 @@\n 2\n 3\n+3a\n 4\n";
        let rc = run_patch_mock(&mut sys, &[], diff);
        assert_eq!(rc, 0);
        let out = core::str::from_utf8(&sys.stdout).unwrap();
        assert!(out.contains("Hunk #1 succeeded at 2 with fuzz 1.\n"));
        assert_eq!(sys.files.get(b"a".as_slice()).unwrap(), b"1\n2\n3\n3a\n4\n5\n");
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
    fn test_reject_format_conversion() {
        let mut sys = MockSys::default();
        sys.files.insert(b"f".to_vec(), b"a() {\n2\n3\n\n5a\n6\n}\n".to_vec());
        let diff = b"*** f.orig\n--- f\n*************** a() {\n*** 2,7 ****\n  2\n  3\n  \n! 5\n  6\n  }\n--- 2,7 ----\n  2\n  3\n  \n! 5a\n  6\n  }\n";
        let rc = run_patch_mock(&mut sys, &[b"-f", b"-F0", b"--no-backup-if-mismatch", b"--reject-format=unified", b"f"], diff);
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

        // Normal diff with CRLF + --binary against LF file -> FAILED (different line endings)
        let mut sys_n = MockSys::default();
        sys_n.files.insert(b"c".to_vec(), b"1\n".to_vec());
        let ndiff = b"1c1\r\n< 1\r\n---\r\n> 1b\r\n";
        let rc_n_bin = run_patch_mock(&mut sys_n, &[b"--binary", b"c"], ndiff);
        assert_eq!(rc_n_bin, 1);
        let out_n = core::str::from_utf8(&sys_n.stdout).unwrap();
        assert!(out_n.contains("Hunk #1 FAILED at 1 (different line endings)."), "out={out_n}");

        // Normal diff with CRLF + --binary against CRLF file -> succeeds and preserves CRLF
        sys_n.stdout.clear();
        sys_n.files.insert(b"c".to_vec(), b"1\r\n".to_vec());
        let rc_n_crlf = run_patch_mock(&mut sys_n, &[b"--binary", b"c"], ndiff);
        assert_eq!(rc_n_crlf, 0);
        assert_eq!(sys_n.files.get(b"c".as_slice()).unwrap(), b"1b\r\n");

        // @@ context\r should not trigger CR stripping
        let mut sys_ctx = MockSys::default();
        sys_ctx.files.insert(b"c".to_vec(), b"1\n".to_vec());
        let udiff = b"--- a\n+++ b\n@@ -1 +1 @@ context\r\n-1\n+2\n";
        let rc_ctx = run_patch_mock(&mut sys_ctx, &[b"c"], udiff);
        assert_eq!(rc_ctx, 0);
        assert_eq!(
            core::str::from_utf8(&sys_ctx.stdout).unwrap(),
            "patching file c\n"
        );
        assert_eq!(sys_ctx.files.get(b"c".as_slice()).unwrap(), b"2\n");
    }

    #[test]
    fn test_ed_style_and_copy_rename() {
        let mut sys = MockSys::default();
        sys.files.insert(b"foo".to_vec(), b"".to_vec());
        let rc = run_patch_mock(&mut sys, &[b"-e", b"foo"], b"0a\nfoo\n.\n");
        assert_eq!(rc, 0);
        assert!(sys.stdout.is_empty());
        assert_eq!(sys.files.get(b"foo".as_slice()).unwrap(), b"foo\n");

        let mut sys2 = MockSys::default();
        sys2.files.insert(b"f".to_vec(), b"old\n".to_vec());
        let diff = b"diff --git a/f b/g\ncopy from f\ncopy to g\n--- a/f\n+++ b/g\n@@ -1 +1 @@\n-old\n+new\n";
        let rc2 = run_patch_mock(&mut sys2, &[b"-p1"], diff);
        assert_eq!(rc2, 0);
        assert_eq!(sys2.files.get(b"f".as_slice()).unwrap(), b"old\n");
        assert_eq!(sys2.files.get(b"g".as_slice()).unwrap(), b"new\n");
        assert!(core::str::from_utf8(&sys2.stdout).unwrap().contains("patching file g (copied from f)\n"));
    }

    #[test]
    fn test_merge_simultaneous_insert_terminates() {
        let mut sys = MockSys::default();
        sys.files.insert(b"c".to_vec(), b"1\nlocal\n2\n".to_vec());
        let diff = b"--- a\n+++ b\n@@ -1,2 +1,3 @@\n 1\n+patch\n 2\n";
        let rc = run_patch_mock(&mut sys, &[b"--merge", b"-f", b"c"], diff);
        assert_eq!(rc, 1);
        let merged = core::str::from_utf8(sys.files.get(b"c".as_slice()).unwrap()).unwrap();
        assert!(merged.contains("<<<<<<<") && merged.contains("local") && merged.contains("patch") && merged.contains("2\n"));
    }

    #[test]
    fn test_merge_upstream_cases() {
        // 2d -- 3d: adjacent deletions must conflict
        let mut sys1 = MockSys::default();
        sys1.files.insert(b"c".to_vec(), b"1\n2\n4\n".to_vec());
        let diff_2d = b"--- a\n+++ b\n@@ -1,4 +1,3 @@\n 1\n-2\n 3\n 4\n";
        assert_eq!(run_patch_mock(&mut sys1, &[b"--merge", b"-f", b"c"], diff_2d), 1);
        assert_eq!(
            core::str::from_utf8(sys1.files.get(b"c".as_slice()).unwrap()).unwrap(),
            "1\n<<<<<<<\n2\n=======\n3\n>>>>>>>\n4\n"
        );

        // 3i\ b -- 2d: deletion adjacent to insertion must conflict
        let mut sys2 = MockSys::default();
        sys2.files.insert(b"c".to_vec(), b"1\n3\n".to_vec());
        let diff_3ib = b"--- a\n+++ b\n@@ -1,3 +1,4 @@\n 1\n 2\n+b\n 3\n";
        assert_eq!(run_patch_mock(&mut sys2, &[b"--merge=diff3", b"-f", b"c"], diff_3ib), 1);
        assert_eq!(
            core::str::from_utf8(sys2.files.get(b"c".as_slice()).unwrap()).unwrap(),
            "1\n<<<<<<<\n|||||||\n2\n=======\n2\nb\n>>>>>>>\n3\n"
        );

        // 3c\ 3c -- 2,4d: deletion spanning replacement must conflict as one block
        let mut sys3 = MockSys::default();
        sys3.files.insert(b"c".to_vec(), b"1\n5\n".to_vec());
        let diff_3c = b"--- a\n+++ b\n@@ -1,5 +1,5 @@\n 1\n 2\n-3\n+3c\n 4\n 5\n";
        assert_eq!(run_patch_mock(&mut sys3, &[b"--merge=diff3", b"-f", b"c"], diff_3c), 1);
        assert_eq!(
            core::str::from_utf8(sys3.files.get(b"c".as_slice()).unwrap()).unwrap(),
            "1\n<<<<<<<\n|||||||\n2\n3\n4\n=======\n2\n3c\n4\n>>>>>>>\n5\n"
        );

        // 1i\ a 1i\ b -- 1i\ a 1i\ b: already applied at start of file
        let mut sys4 = MockSys::default();
        sys4.files.insert(b"c".to_vec(), b"a\nb\n1\n2\n".to_vec());
        let diff_1i = b"--- a\n+++ b\n@@ -1,2 +1,4 @@\n+a\n+b\n 1\n 2\n";
        assert_eq!(run_patch_mock(&mut sys4, &[b"--merge", b"-f", b"c"], diff_1i), 0);
        assert_eq!(
            core::str::from_utf8(sys4.files.get(b"c".as_slice()).unwrap()).unwrap(),
            "a\nb\n1\n2\n"
        );
        assert!(core::str::from_utf8(&sys4.stdout).unwrap().contains("Hunk #1 already applied at 1-2.\n"));

        // 2a\ a 2a\ b -- 2a\ a 2a\ b: already applied at end of file
        let mut sys5 = MockSys::default();
        sys5.files.insert(b"c".to_vec(), b"1\n2\na\nb\n".to_vec());
        let diff_2a = b"--- a\n+++ b\n@@ -1,2 +1,4 @@\n 1\n 2\n+a\n+b\n";
        assert_eq!(run_patch_mock(&mut sys5, &[b"--merge", b"-f", b"c"], diff_2a), 0);
        assert_eq!(
            core::str::from_utf8(sys5.files.get(b"c".as_slice()).unwrap()).unwrap(),
            "1\n2\na\nb\n"
        );
        assert!(core::str::from_utf8(&sys5.stdout).unwrap().contains("Hunk #1 already applied at 3-4.\n"));
    }

    #[test]
    fn test_patch_stdout_and_dir_target_error() {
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
    }
}
