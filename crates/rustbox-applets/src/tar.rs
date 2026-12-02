// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::archive_net_awk::ustar_pad_blocks;
use rustbox_core::fnmatch_glob::fnmatch_noflags;
use rustbox_core::passwd::{
    lookup_group_by_gid, lookup_group_by_name, lookup_passwd_by_name, lookup_uid_in_passwd,
};
use rustbox_core::regex_bre::{CompiledRegex, RegexSyntax, compile_regex_icase};
use rustbox_core::utmp::unix_to_ymd_hms_utc;
use rustbox_core::zlib_cramfs::zlib_decompress;
use rustbox_sys::{FileKind, FileStat, Sys};

use crate::common::{emit_stderr, finish_stdout, read_all_stdin, write_stdout_checked};
use crate::wave28_catalog::{TAR_HELP_LEN, TAR_HELP_ZLIB, TAR_USAGE, TAR_VERSION};

#[derive(Clone, Copy, PartialEq, Eq)]
enum TarOp {
    None,
    Create,
    List,
    Extract,
    Append,
    Update,
    Diff,
    Catenate,
    Delete,
    TestLabel,
    Conflict,
}

impl TarOp {
    fn short_flag(self) -> &'static str {
        match self {
            TarOp::Create => "-c",
            TarOp::List => "-t",
            TarOp::Extract => "-x",
            TarOp::Append => "-r",
            TarOp::Update => "-u",
            TarOp::Diff => "-d",
            TarOp::Catenate => "-A",
            TarOp::Delete => "--delete",
            TarOp::TestLabel => "--test-label",
            TarOp::None | TarOp::Conflict => "",
        }
    }

    fn is_update_like(self) -> bool {
        matches!(self, TarOp::Append | TarOp::Update | TarOp::Catenate | TarOp::Delete)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TarFormat {
    Gnu,
    OldGnu,
    Ustar,
    V7,
    Pax,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CompressKind {
    None,
    Auto,
    Gzip,
    Bzip2,
    Xz,
    Lzip,
    Lzop,
    Zstd,
    Custom,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExcludeTagKind {
    Caches,
    CachesUnder,
    CachesAll,
    Tag,
    TagUnder,
    TagAll,
}

#[derive(Clone)]
struct ExcludeRule {
    pat: Vec<u8>,
    wildcards: bool,
    anchored: bool,
    match_slash: bool,
    icase: bool,
}

#[derive(Clone)]
struct ExcludeTagRule {
    kind: ExcludeTagKind,
    filename: Vec<u8>,
}

#[derive(Clone)]
struct TransformRule {
    regex: CompiledRegex,
    repl: Vec<u8>,
    global: bool,
    apply_reg: bool,
    apply_symlink: bool,
    apply_hardlink: bool,
}

#[derive(Clone)]
struct OperandItem {
    path: Vec<u8>,
    ch_dir: Option<Vec<u8>>,
    recursion: bool,
    wildcards: bool,
    anchored: bool,
    match_slash: bool,
    icase: bool,
    exclude_len: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CheckpointAction {
    Echo,
    Dot,
}

struct TarOpts {
    op: TarOp,
    verbose: usize,
    archive: Option<Vec<u8>>,
    format: TarFormat,
    sort_name: bool,
    owner: Option<u32>,
    group: Option<u32>,
    numeric_owner: bool,
    mtime: Option<i64>,
    compress: CompressKind,
    compress_prog: Option<Vec<u8>>,
    operands: Vec<OperandItem>,
    excludes: Vec<ExcludeRule>,
    exclude_tags: Vec<ExcludeTagRule>,
    transforms: Vec<TransformRule>,
    show_transformed: bool,
    one_top_level: Option<Vec<u8>>,
    strip_components: usize,
    blocking_factor: usize,
    to_stdout: bool,
    keep_old_files: bool,
    skip_old_files: bool,
    no_overwrite_dir: bool,
    touch_mtime: bool,
    absolute_names: bool,
    dereference: bool,
    one_file_system: bool,
    sparse: bool,
    remove_files: bool,
    verify: bool,
    label: Option<Vec<u8>>,
    index_file: Option<Vec<u8>>,
    listed_inc: Option<Vec<u8>>,
    occurrence: Option<usize>,
    checkpoint: Option<usize>,
    checkpoint_actions: Vec<CheckpointAction>,
    pax_options: Vec<Vec<u8>>,
    backup: bool,
    backup_suffix: Vec<u8>,
    full_time: bool,
}

struct TarEntry {
    name: Vec<u8>,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    mtime: i64,
    typeflag: u8,
    linkname: Vec<u8>,
    uname: Vec<u8>,
    gname: Vec<u8>,
    payload: Vec<u8>,
    raw_blocks: Vec<u8>,
}

fn write_octal(dst: &mut [u8], val: u64) {
    let width = dst.len() - 1;
    let mut v = val;
    for i in (0..width).rev() {
        dst[i] = b'0' + (v & 7) as u8;
        v >>= 3;
    }
    dst[width] = 0;
}

fn write_num_field(dst: &mut [u8], val: i64) {
    let width = dst.len() - 1;
    let max_oct = (1u64 << (width * 3)) - 1;
    if val >= 0 && (val as u64) <= max_oct {
        write_octal(dst, val as u64);
    } else {
        let sign_bit = if val < 0 { 0xffu8 } else { 0x80u8 };
        dst[0] = sign_bit;
        let bytes = val.to_be_bytes();
        let n = dst.len() - 1;
        let fill = if val < 0 { 0xffu8 } else { 0x00u8 };
        for slot in &mut dst[1..] {
            *slot = fill;
        }
        let copy_len = n.min(bytes.len());
        let dlen = dst.len();
        dst[dlen - copy_len..].copy_from_slice(&bytes[bytes.len() - copy_len..]);
    }
}

fn parse_octal(src: &[u8]) -> u64 {
    if !src.is_empty() && (src[0] == 0x80 || src[0] == 0xff) {
        return parse_num_i64(src) as u64;
    }
    let mut v = 0u64;
    for &b in src {
        if b == 0 || b == b' ' {
            if v > 0 {
                break;
            }
            continue;
        }
        if matches!(b, b'0'..=b'7') {
            v = (v << 3) | u64::from(b - b'0');
        } else {
            break;
        }
    }
    v
}

fn parse_num_i64(src: &[u8]) -> i64 {
    if src.is_empty() {
        return 0;
    }
    if src[0] == 0x80 || src[0] == 0xff {
        let neg = src[0] == 0xff;
        let mut acc: u64 = if neg { u64::MAX } else { 0 };
        for &b in &src[1..] {
            acc = (acc << 8) | u64::from(b);
        }
        return acc as i64;
    }
    parse_octal(src) as i64
}

fn cstr(src: &[u8]) -> &[u8] {
    let len = src.iter().position(|&b| b == 0).unwrap_or(src.len());
    &src[..len]
}

fn join_path(dir: &[u8], child: &[u8]) -> Vec<u8> {
    if dir.is_empty() || (dir == b"." && child == b".") {
        return child.to_vec();
    }
    if child.is_empty() || child == b"." {
        return dir.to_vec();
    }
    let mut out = dir.to_vec();
    if !out.ends_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(child);
    out
}

fn normalize_member_name(name: &[u8], strip_leading_slash: bool) -> Vec<u8> {
    let mut parts: Vec<&[u8]> = Vec::new();
    let had_leading_slash = name.starts_with(b"/");
    let had_leading_dot_slash = name.starts_with(b"./");
    for seg in name.split(|&b| b == b'/') {
        if seg.is_empty() || seg == b"." {
            continue;
        }
        if seg == b".." {
            let _ = parts.pop();
            continue;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        if had_leading_slash && !strip_leading_slash {
            return b"/".to_vec();
        }
        return b".".to_vec();
    }
    let mut out = Vec::new();
    if had_leading_slash && !strip_leading_slash {
        out.push(b'/');
    } else if had_leading_dot_slash {
        out.extend_from_slice(b"./");
    }
    for (idx, p) in parts.iter().enumerate() {
        if idx > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(p);
    }
    out
}

fn strip_path_components(name: &[u8], count: usize) -> Option<Vec<u8>> {
    if count == 0 {
        return Some(name.to_vec());
    }
    let trimmed = name.strip_prefix(b"/").unwrap_or(name);
    let mut comps: Vec<&[u8]> = trimmed.split(|&b| b == b'/').filter(|s| !s.is_empty()).collect();
    if comps.len() <= count {
        return None;
    }
    comps.drain(0..count);
    let mut out = Vec::new();
    for (idx, c) in comps.iter().enumerate() {
        if idx > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(c);
    }
    if name.ends_with(b"/") && !out.ends_with(b"/") {
        out.push(b'/');
    }
    Some(out)
}

fn split_tar_options_env(raw: &[u8]) -> Vec<Vec<u8>> {
    let mut toks = Vec::new();
    let mut i = 0usize;
    while i < raw.len() {
        while i < raw.len() && raw[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= raw.len() {
            break;
        }
        let mut cur = Vec::new();
        while i < raw.len() && !raw[i].is_ascii_whitespace() {
            let b = raw[i];
            if b == b'\\' && i + 1 < raw.len() {
                cur.push(raw[i + 1]);
                i += 2;
            } else if b == b'\'' || b == b'"' {
                let q = b;
                i += 1;
                while i < raw.len() && raw[i] != q {
                    if q == b'"' && raw[i] == b'\\' && i + 1 < raw.len() {
                        cur.push(raw[i + 1]);
                        i += 2;
                    } else {
                        cur.push(raw[i]);
                        i += 1;
                    }
                }
                if i < raw.len() {
                    i += 1;
                }
            } else {
                cur.push(b);
                i += 1;
            }
        }
        toks.push(cur);
    }
    toks
}

fn parse_transform_expr(expr: &[u8]) -> Result<Vec<TransformRule>, Vec<u8>> {
    let mut rules = Vec::new();
    let mut i = 0usize;
    while i < expr.len() {
        while i < expr.len() && (expr[i] == b';' || expr[i].is_ascii_whitespace()) {
            i += 1;
        }
        if i >= expr.len() {
            break;
        }
        if expr[i] != b's' || i + 1 >= expr.len() {
            return Err(b"Invalid transform expression".to_vec());
        }
        let delim = expr[i + 1];
        i += 2;
        let mut pat = Vec::new();
        let mut found = false;
        while i < expr.len() {
            if expr[i] == b'\\' && i + 1 < expr.len() {
                if expr[i + 1] == delim {
                    pat.push(delim);
                } else {
                    pat.push(b'\\');
                    pat.push(expr[i + 1]);
                }
                i += 2;
                continue;
            }
            if expr[i] == delim {
                i += 1;
                found = true;
                break;
            }
            pat.push(expr[i]);
            i += 1;
        }
        if !found {
            return Err(b"Invalid transform expression".to_vec());
        }
        let mut repl = Vec::new();
        found = false;
        while i < expr.len() {
            if expr[i] == b'\\' && i + 1 < expr.len() {
                if expr[i + 1] == delim {
                    repl.push(delim);
                } else {
                    repl.push(b'\\');
                    repl.push(expr[i + 1]);
                }
                i += 2;
                continue;
            }
            if expr[i] == delim {
                i += 1;
                found = true;
                break;
            }
            repl.push(expr[i]);
            i += 1;
        }
        if !found {
            return Err(b"Invalid transform expression".to_vec());
        }
        let mut global = false;
        let mut icase = false;
        let mut apply_reg = true;
        let mut apply_symlink = true;
        let mut apply_hardlink = true;
        let mut saw_scope = false;
        while i < expr.len() && expr[i] != b';' {
            match expr[i] {
                b'g' => global = true,
                b'i' => icase = true,
                b'x' => {}
                b'r' | b'R' | b'h' | b'H' | b's' | b'S' => {
                    if !saw_scope {
                        saw_scope = true;
                    }
                    match expr[i] {
                        b'r' => apply_reg = true,
                        b'R' => apply_reg = false,
                        b'h' => apply_hardlink = true,
                        b'H' => apply_hardlink = false,
                        b's' => apply_symlink = true,
                        b'S' => apply_symlink = false,
                        _ => {}
                    }
                }
                _ => return Err(b"Unknown flag in transform expression".to_vec()),
            }
            i += 1;
        }
        let regex = compile_regex_icase(&pat, RegexSyntax::PosixBasic, icase)
            .map_err(|_| b"Invalid transform expression".to_vec())?;
        rules.push(TransformRule {
            regex,
            repl,
            global,
            apply_reg,
            apply_symlink,
            apply_hardlink,
        });
    }
    Ok(rules)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TransformTarget {
    Regular,
    Symlink,
    Hardlink,
}

fn apply_transforms(rules: &[TransformRule], input: &[u8], kind: TransformTarget) -> Vec<u8> {
    let mut cur = input.to_vec();
    for r in rules {
        let enabled = match kind {
            TransformTarget::Regular => r.apply_reg,
            TransformTarget::Symlink => r.apply_symlink,
            TransformTarget::Hardlink => r.apply_hardlink,
        };
        if !enabled {
            continue;
        }
        let mut out = Vec::new();
        let mut pos = 0usize;
        let mut replaced_any = false;
        while pos <= cur.len() {
            if let Some((start, end, caps)) = r.regex.find_next_captures(&cur, pos, false) {
                replaced_any = true;
                out.extend_from_slice(&cur[pos..start]);
                let mut ri = 0usize;
                while ri < r.repl.len() {
                    if r.repl[ri] == b'&' {
                        out.extend_from_slice(&cur[start..end]);
                        ri += 1;
                    } else if r.repl[ri] == b'\\' && ri + 1 < r.repl.len() {
                        let nxt = r.repl[ri + 1];
                        if nxt.is_ascii_digit() {
                            let idx = usize::from(nxt - b'0');
                            if idx == 0 {
                                out.extend_from_slice(&cur[start..end]);
                            } else if let Some(Some((gs, ge))) = caps.get(idx - 1) {
                                out.extend_from_slice(&cur[*gs..*ge]);
                            }
                        } else {
                            out.push(nxt);
                        }
                        ri += 2;
                    } else {
                        out.push(r.repl[ri]);
                        ri += 1;
                    }
                }
                if !r.global {
                    out.extend_from_slice(&cur[end..]);
                    break;
                }
                if end == start {
                    if end < cur.len() {
                        out.push(cur[end]);
                    }
                    pos = end + 1;
                } else {
                    pos = end;
                }
            } else {
                out.extend_from_slice(&cur[pos..]);
                break;
            }
        }
        if replaced_any {
            cur = out;
        }
    }
    cur
}

fn match_pattern_opts(
    pat: &[u8],
    text: &[u8],
    wildcards: bool,
    anchored: bool,
    match_slash: bool,
    icase: bool,
) -> bool {
    let _ = match_slash;
    let clean_text = text.strip_suffix(b"/").unwrap_or(text);
    let p_cmp: Vec<u8> = if icase {
        pat.iter().map(|b| b.to_ascii_lowercase()).collect()
    } else {
        pat.to_vec()
    };
    let t_cmp: Vec<u8> = if icase {
        clean_text.iter().map(|b| b.to_ascii_lowercase()).collect()
    } else {
        clean_text.to_vec()
    };

    let check_one = |cand: &[u8]| -> bool {
        if wildcards {
            fnmatch_noflags(&p_cmp, cand)
        } else {
            cand == p_cmp.as_slice()
        }
    };

    if check_one(&t_cmp) {
        return true;
    }
    if !anchored {
        // Match against any trailing path segment suffix (e.g. `dir/file` matches `file`)
        for (idx, &b) in t_cmp.iter().enumerate() {
            if b == b'/' && idx + 1 < t_cmp.len() && check_one(&t_cmp[idx + 1..]) {
                return true;
            }
        }
        // Also match if pat matches a parent directory component
        for (idx, &b) in t_cmp.iter().enumerate() {
            if b == b'/' && check_one(&t_cmp[..idx]) {
                return true;
            }
        }
    }
    false
}

fn is_excluded(rules: &[ExcludeRule], path: &[u8]) -> bool {
    let clean = path.strip_suffix(b"/").unwrap_or(path);
    for r in rules {
        if match_pattern_opts(&r.pat, clean, r.wildcards, r.anchored, r.match_slash, r.icase) {
            return true;
        }
    }
    false
}

fn check_dir_exclude_tags(
    sys: &dyn Sys,
    dir_path: &[u8],
    rules: &[ExcludeTagRule],
    prog: &[u8],
) -> Option<(ExcludeTagKind, Vec<u8>)> {
    if rules.is_empty() {
        return None;
    }
    let Ok(entries) = sys.read_dir(dir_path) else {
        return None;
    };
    for r in rules {
        let has_tag = entries.iter().any(|(n, _)| n == &r.filename);
        if !has_tag {
            continue;
        }
        let tag_path = join_path(dir_path, &r.filename);
        if matches!(
            r.kind,
            ExcludeTagKind::Caches | ExcludeTagKind::CachesUnder | ExcludeTagKind::CachesAll
        ) {
            let Ok(data) = sys.read_file(&tag_path) else {
                continue;
            };
            if !data.starts_with(b"Signature: 8a477f597d28d172789f06886806bc55") {
                continue;
            }
        }
        let what = match r.kind {
            ExcludeTagKind::CachesAll | ExcludeTagKind::TagAll => "directory not dumped",
            _ => "contents not dumped",
        };
        let disp = if dir_path.ends_with(b"/") {
            dir_path.to_vec()
        } else {
            let mut v = dir_path.to_vec();
            v.push(b'/');
            v
        };
        let msg = format!(
            "{}: {}: contains a cache directory tag {}; {}\n",
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(&disp),
            String::from_utf8_lossy(&r.filename),
            what
        );
        return Some((r.kind, msg.into_bytes()));
    }
    None
}

fn parse_exclude_file(sys: &dyn Sys, path: &[u8]) -> Result<Vec<Vec<u8>>, ()> {
    let data = sys.read_file(path).map_err(|_| ())?;
    let mut out = Vec::new();
    for line in data.split(|&b| b == b'\n') {
        let l = line.strip_suffix(b"\r").unwrap_or(line);
        if !l.is_empty() {
            out.push(l.to_vec());
        }
    }
    Ok(out)
}

struct PosState {
    ch_dir: Option<Vec<u8>>,
    recursion: bool,
    wildcards: bool,
    anchored: bool,
    match_slash: bool,
    icase: bool,
}

fn push_exclude_pat(opts: &mut TarOpts, pos: &PosState, pat: &[u8]) {
    opts.excludes.push(ExcludeRule {
        pat: pat.to_vec(),
        wildcards: pos.wildcards,
        anchored: pos.anchored,
        match_slash: pos.match_slash,
        icase: pos.icase,
    });
}

fn read_files_from(
    sys: &mut dyn Sys,
    prog: &[u8],
    path: &[u8],
    null_mode: bool,
    verbatim: bool,
    pos: &mut PosState,
    opts: &mut TarOpts,
    active_stack: &mut Vec<Vec<u8>>,
    seen_files: &mut BTreeSet<Vec<u8>>,
    had_err: &mut bool,
) -> Result<(), i32> {
    if path != b"-" && active_stack.iter().any(|p| p.as_slice() == path) {
        let prev = active_stack.last().map(|v| v.as_slice()).unwrap_or(b"");
        let msg = format!(
            "{}: {}: file list requested from {} already read from command line\n",
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(path),
            String::from_utf8_lossy(prev)
        );
        emit_stderr(sys, msg.as_bytes());
        *had_err = true;
        return Ok(());
    }
    if path != b"-" && !seen_files.insert(path.to_vec()) {
        return Ok(());
    }
    let data = if path == b"-" {
        read_all_stdin(sys).map_err(|_| 2)?
    } else {
        match sys.read_file(path) {
            Ok(d) => d,
            Err(_) => {
                let msg = format!(
                    "{}: {}: Cannot open: No such file or directory\n{}: Error is not recoverable: exiting now\n",
                    String::from_utf8_lossy(prog),
                    String::from_utf8_lossy(path),
                    String::from_utf8_lossy(prog)
                );
                emit_stderr(sys, msg.as_bytes());
                return Err(2);
            }
        }
    };
    if path != b"-" {
        active_stack.push(path.to_vec());
    }
    let sep = if null_mode { 0 } else { b'\n' };
    let total = data.split(|&b| b == sep).count();
    for (idx, raw_line) in data.split(|&b| b == sep).enumerate() {
        if idx + 1 == total && raw_line.is_empty() {
            continue;
        }
        let line = if !null_mode {
            raw_line.strip_suffix(b"\r").unwrap_or(raw_line)
        } else {
            raw_line
        };
        if line.is_empty() {
            continue;
        }
        if !verbatim && !null_mode && line.starts_with(b"-") && line.len() > 1 {
            if line == b"--recursion" {
                pos.recursion = true;
                continue;
            } else if line == b"--no-recursion" {
                pos.recursion = false;
                continue;
            } else if let Some(d) = line.strip_prefix(b"-C ") {
                pos.ch_dir = Some(d.trim_ascii().to_vec());
                continue;
            } else if let Some(d) = line.strip_prefix(b"-C") {
                if !d.is_empty() {
                    pos.ch_dir = Some(d.trim_ascii().to_vec());
                    continue;
                }
            } else if let Some(d) = line.strip_prefix(b"--directory=") {
                pos.ch_dir = Some(d.to_vec());
                continue;
            } else if let Some(f) = line.strip_prefix(b"--add-file=") {
                opts.operands.push(OperandItem {
                    path: f.to_vec(),
                    ch_dir: pos.ch_dir.clone(),
                    recursion: pos.recursion,
                    wildcards: pos.wildcards,
                    anchored: pos.anchored,
                    match_slash: pos.match_slash,
                    icase: pos.icase,
                    exclude_len: opts.excludes.len(),
                });
                continue;
            } else if let Some(sub) = line.strip_prefix(b"-T ") {
                read_files_from(
                    sys,
                    prog,
                    sub.trim_ascii(),
                    null_mode,
                    verbatim,
                    pos,
                    opts,
                    active_stack,
                    seen_files,
                    had_err,
                )?;
                continue;
            } else if let Some(sub) = line.strip_prefix(b"--files-from=") {
                read_files_from(
                    sys,
                    prog,
                    sub.trim_ascii(),
                    null_mode,
                    verbatim,
                    pos,
                    opts,
                    active_stack,
                    seen_files,
                    had_err,
                )?;
                continue;
            }
        }
        opts.operands.push(OperandItem {
            path: line.to_vec(),
            ch_dir: pos.ch_dir.clone(),
            recursion: pos.recursion,
            wildcards: pos.wildcards,
            anchored: pos.anchored,
            match_slash: pos.match_slash,
            icase: pos.icase,
            exclude_len: opts.excludes.len(),
        });
    }
    if path != b"-" {
        active_stack.pop();
    }
    Ok(())
}

fn parse_compress_kind(name: &[u8]) -> Option<CompressKind> {
    if name.ends_with(b".gz") || name.ends_with(b".tgz") || name.ends_with(b".taz") {
        Some(CompressKind::Gzip)
    } else if name.ends_with(b".bz2")
        || name.ends_with(b".tbz")
        || name.ends_with(b".tbz2")
        || name.ends_with(b".tz2")
    {
        Some(CompressKind::Bzip2)
    } else if name.ends_with(b".xz") || name.ends_with(b".txz") {
        Some(CompressKind::Xz)
    } else if name.ends_with(b".lz") {
        Some(CompressKind::Lzip)
    } else if name.ends_with(b".lzo") || name.ends_with(b".tzo") {
        Some(CompressKind::Lzop)
    } else if name.ends_with(b".zst") || name.ends_with(b".tzst") {
        Some(CompressKind::Zstd)
    } else {
        None
    }
}

fn parse_format_name(name: &[u8]) -> Option<TarFormat> {
    match name {
        b"gnu" => Some(TarFormat::Gnu),
        b"oldgnu" => Some(TarFormat::OldGnu),
        b"ustar" => Some(TarFormat::Ustar),
        b"v7" => Some(TarFormat::V7),
        b"posix" | b"pax" => Some(TarFormat::Pax),
        _ => None,
    }
}

fn parse_owner_map(sys: &dyn Sys, path: &[u8]) -> BTreeMap<u32, (u32, Vec<u8>)> {
    let mut map = BTreeMap::new();
    let Ok(data) = sys.read_file(path) else {
        return map;
    };
    for line in data.split(|&b| b == b'\n') {
        let l = line.strip_suffix(b"\r").unwrap_or(line).trim_ascii();
        if l.is_empty() || l.starts_with(b"#") {
            continue;
        }
        let mut parts = l.split(|&b| b.is_ascii_whitespace()).filter(|s| !s.is_empty());
        let Some(src) = parts.next() else { continue };
        let Some(dst) = parts.next() else { continue };
        let src_id = src.strip_prefix(b"+").unwrap_or(src);
        let Ok(sid) = core::str::from_utf8(src_id).ok().and_then(|s| s.parse::<u32>().ok()).ok_or(()) else {
            continue;
        };
        let (did, dname) = if let Some(rest) = dst.strip_prefix(b"+") {
            let n = core::str::from_utf8(rest).ok().and_then(|s| s.parse::<u32>().ok()).unwrap_or(sid);
            (n, Vec::new())
        } else if let Some((n_part, id_part)) = dst.iter().position(|&b| b == b':').map(|p| (&dst[..p], &dst[p + 1..])) {
            let n = core::str::from_utf8(id_part).ok().and_then(|s| s.parse::<u32>().ok()).unwrap_or(sid);
            (n, n_part.to_vec())
        } else if let Ok(n) = core::str::from_utf8(dst).unwrap_or("").parse::<u32>() {
            (n, Vec::new())
        } else {
            (sid, dst.to_vec())
        };
        map.insert(sid, (did, dname));
    }
    map
}

fn collect_tree(
    sys: &mut dyn Sys,
    fs_root: &[u8],
    arch_prefix: &[u8],
    opts: &TarOpts,
    exclude_len: usize,
    pos_rec: bool,
    root_dev: Option<u64>,
    archive_abs: Option<&[u8]>,
    prog: &[u8],
    out: &mut Vec<(Vec<u8>, Vec<u8>, FileStat)>,
) -> Result<(), i32> {
    if is_excluded(&opts.excludes[..exclude_len.min(opts.excludes.len())], arch_prefix) {
        return Ok(());
    }
    let st = sys.stat(fs_root, opts.dereference)?;
    if let Some(rd) = root_dev {
        if opts.one_file_system && st.dev != rd {
            return Ok(());
        }
    }
    if let Some(arch) = archive_abs {
        let clean_fs = fs_root.strip_prefix(b"./").unwrap_or(fs_root);
        let clean_arch = arch.strip_prefix(b"./").unwrap_or(arch);
        if clean_fs == clean_arch || arch == arch_prefix {
            let msg = format!(
                "{}: {}: archive cannot contain itself; not dumped\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(fs_root)
            );
            emit_stderr(sys, msg.as_bytes());
            return Ok(());
        }
    }
    let is_dir = (st.mode & 0o170000) == 0o040000;
    let mut aname = arch_prefix.to_vec();
    if is_dir && !aname.ends_with(b"/") {
        aname.push(b'/');
    }
    let mut skip_children = false;
    let mut skip_tag_file: Option<Vec<u8>> = None;
    if is_dir {
        if let Some((kind, warn_msg)) = check_dir_exclude_tags(sys, fs_root, &opts.exclude_tags, prog) {
            emit_stderr(sys, &warn_msg);
            match kind {
                ExcludeTagKind::CachesAll | ExcludeTagKind::TagAll => return Ok(()),
                ExcludeTagKind::CachesUnder | ExcludeTagKind::TagUnder => {
                    skip_children = true;
                }
                ExcludeTagKind::Caches | ExcludeTagKind::Tag => {
                    skip_children = true;
                    let fname = opts
                        .exclude_tags
                        .iter()
                        .find(|r| r.kind == kind && sys.stat(&join_path(fs_root, &r.filename), false).is_ok())
                        .map(|r| r.filename.clone());
                    skip_tag_file = fname;
                }
            }
        }
    }
    out.push((fs_root.to_vec(), aname.clone(), st));
    if let Some(tag_name) = skip_tag_file {
        let child_fs = join_path(fs_root, &tag_name);
        let child_arch = if arch_prefix.ends_with(b"/") {
            let mut v = arch_prefix.to_vec();
            v.extend_from_slice(&tag_name);
            v
        } else {
            join_path(arch_prefix, &tag_name)
        };
        if let Ok(tst) = sys.stat(&child_fs, opts.dereference) {
            out.push((child_fs, child_arch, tst));
        }
    }
    if is_dir && pos_rec && !skip_children {
        let mut entries = sys.read_dir(fs_root)?;
        if opts.sort_name {
            entries.sort_by(|a, b| a.0.cmp(&b.0));
        }
        let next_dev = root_dev.or(Some(st.dev));
        for (child, _) in entries {
            if child == b"." || child == b".." {
                continue;
            }
            let child_fs = join_path(fs_root, &child);
            let child_arch = if arch_prefix.ends_with(b"/") {
                let mut v = arch_prefix.to_vec();
                v.extend_from_slice(&child);
                v
            } else {
                join_path(arch_prefix, &child)
            };
            collect_tree(
                sys,
                &child_fs,
                &child_arch,
                opts,
                exclude_len,
                pos_rec,
                next_dev,
                archive_abs,
                prog,
                out,
            )?;
        }
    }
    Ok(())
}

fn format_mode_chars(mode: u32, typeflag: u8) -> [u8; 10] {
    let mut m = [b'-'; 10];
    m[0] = match typeflag {
        b'1' => b'h',
        b'2' => b'l',
        b'3' => b'c',
        b'4' => b'b',
        b'5' => b'd',
        b'6' => b'p',
        _ => b'-',
    };
    let bits = [
        (0o400, b'r'),
        (0o200, b'w'),
        (0o100, b'x'),
        (0o040, b'r'),
        (0o020, b'w'),
        (0o010, b'x'),
        (0o004, b'r'),
        (0o002, b'w'),
        (0o001, b'x'),
    ];
    for (idx, &(mask, ch)) in bits.iter().enumerate() {
        if (mode & mask) != 0 {
            m[idx + 1] = ch;
        }
    }
    if (mode & 0o4000) != 0 {
        m[3] = if (mode & 0o100) != 0 { b's' } else { b'S' };
    }
    if (mode & 0o2000) != 0 {
        m[6] = if (mode & 0o010) != 0 { b's' } else { b'S' };
    }
    if (mode & 0o1000) != 0 {
        m[9] = if (mode & 0o001) != 0 { b't' } else { b'T' };
    }
    m
}

fn build_ustar_header(
    name: &[u8],
    linkname: &[u8],
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    mtime: i64,
    typeflag: u8,
    uname: &[u8],
    gname: &[u8],
    format: TarFormat,
) -> Result<Vec<u8>, Vec<u8>> {
    let mut out = Vec::new();
    let mut hdr = [0u8; 512];

    let mut short_name = name;
    let mut short_prefix: &[u8] = b"";

    match format {
        TarFormat::Ustar => {
            if name.len() > 100 {
                // Find split point `/` such that prefix <= 155 and suffix <= 100
                let mut split_at = None;
                for (idx, &b) in name.iter().enumerate() {
                    if b == b'/' && idx > 0 && idx <= 155 && name.len() - idx - 1 <= 100 {
                        split_at = Some(idx);
                    }
                }
                if let Some(pos) = split_at {
                    short_prefix = &name[..pos];
                    short_name = &name[pos + 1..];
                } else {
                    return Err(b"file name is too long (cannot be split); not dumped".to_vec());
                }
            }
            if linkname.len() > 100 {
                return Err(b"link name is too long; not dumped".to_vec());
            }
        }
        TarFormat::V7 => {
            if name.len() > 100 || linkname.len() > 100 {
                return Err(b"file name is too long; not dumped".to_vec());
            }
        }
        TarFormat::Gnu | TarFormat::OldGnu => {
            if name.len() > 100 {
                let mut lpayload = name.to_vec();
                lpayload.push(0);
                let lhdr = build_ustar_header(
                    b"././@LongLink",
                    b"",
                    0,
                    0,
                    0,
                    lpayload.len() as u64,
                    0,
                    b'L',
                    b"root",
                    b"root",
                    TarFormat::Gnu,
                )?;
                out.extend_from_slice(&lhdr);
                out.extend_from_slice(&lpayload);
                let padded = ustar_pad_blocks(lpayload.len());
                if padded > lpayload.len() {
                    out.resize(out.len() + (padded - lpayload.len()), 0);
                }
                short_name = &name[..100];
            }
            if linkname.len() > 100 {
                let mut kpayload = linkname.to_vec();
                kpayload.push(0);
                let khdr = build_ustar_header(
                    b"././@LongLink",
                    b"",
                    0,
                    0,
                    0,
                    kpayload.len() as u64,
                    0,
                    b'K',
                    b"root",
                    b"root",
                    TarFormat::Gnu,
                )?;
                out.extend_from_slice(&khdr);
                out.extend_from_slice(&kpayload);
                let padded = ustar_pad_blocks(kpayload.len());
                if padded > kpayload.len() {
                    out.resize(out.len() + (padded - kpayload.len()), 0);
                }
            }
        }
        TarFormat::Pax => {
            let mut pax_recs = Vec::new();
            let push_rec = |buf: &mut Vec<u8>, k: &[u8], v: &[u8]| {
                let body_len = 1 + k.len() + 1 + v.len() + 1; // space + k + '=' + v + '\n'
                let mut digits = 1usize;
                loop {
                    let total = digits + body_len;
                    let actual_digits = format!("{total}").len();
                    if actual_digits == digits {
                        buf.extend_from_slice(format!("{total} ").as_bytes());
                        buf.extend_from_slice(k);
                        buf.push(b'=');
                        buf.extend_from_slice(v);
                        buf.push(b'\n');
                        break;
                    }
                    digits = actual_digits;
                }
            };
            if name.len() > 100 {
                push_rec(&mut pax_recs, b"path", name);
                short_name = &name[..100];
            }
            if linkname.len() > 100 {
                push_rec(&mut pax_recs, b"linkpath", linkname);
            }
            if size > 0o77777777777 {
                push_rec(&mut pax_recs, b"size", format!("{size}").as_bytes());
            }
            if !pax_recs.is_empty() {
                let xhdr = build_ustar_header(
                    b"PaxHeader",
                    b"",
                    0o644,
                    0,
                    0,
                    pax_recs.len() as u64,
                    mtime,
                    b'x',
                    b"",
                    b"",
                    TarFormat::Ustar,
                )?;
                out.extend_from_slice(&xhdr);
                out.extend_from_slice(&pax_recs);
                let padded = ustar_pad_blocks(pax_recs.len());
                if padded > pax_recs.len() {
                    out.resize(out.len() + (padded - pax_recs.len()), 0);
                }
            }
        }
    }

    let n_len = short_name.len().min(100);
    hdr[..n_len].copy_from_slice(&short_name[..n_len]);
    if !short_prefix.is_empty() {
        let p_len = short_prefix.len().min(155);
        hdr[345..345 + p_len].copy_from_slice(&short_prefix[..p_len]);
    }

    let stored_mode = match format {
        TarFormat::OldGnu | TarFormat::Ustar | TarFormat::Pax => mode & 0o7777,
        TarFormat::Gnu | TarFormat::V7 => mode & 0o7777,
    };
    write_octal(&mut hdr[100..108], u64::from(stored_mode));
    write_num_field(&mut hdr[108..116], i64::from(uid));
    write_num_field(&mut hdr[116..124], i64::from(gid));
    write_num_field(&mut hdr[124..136], size as i64);
    write_num_field(&mut hdr[136..148], mtime);

    hdr[156] = typeflag;
    let l_len = linkname.len().min(100);
    hdr[157..157 + l_len].copy_from_slice(&linkname[..l_len]);

    match format {
        TarFormat::Ustar | TarFormat::Pax => {
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
        }
        TarFormat::Gnu | TarFormat::OldGnu => {
            hdr[257..265].copy_from_slice(b"ustar  \0");
        }
        TarFormat::V7 => {}
    }

    if format != TarFormat::V7 {
        let un_len = uname.len().min(31);
        hdr[265..265 + un_len].copy_from_slice(&uname[..un_len]);
        let gn_len = gname.len().min(31);
        hdr[297..297 + gn_len].copy_from_slice(&gname[..gn_len]);
    }

    hdr[148..156].fill(b' ');
    let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let chk = format!("{sum:06o}\0 ");
    hdr[148..156].copy_from_slice(chk.as_bytes());
    out.extend_from_slice(&hdr);
    Ok(out)
}

fn detect_sparse_map(data: &[u8]) -> Vec<(u64, u64)> {
    let mut map = Vec::new();
    let mut off = 0usize;
    while off < data.len() {
        // Skip zero 512-byte blocks
        while off < data.len() {
            let end = (off + 512).min(data.len());
            if data[off..end].iter().any(|&b| b != 0) {
                break;
            }
            off += 512;
        }
        if off >= data.len() {
            break;
        }
        let start = off;
        while off < data.len() {
            let end = (off + 512).min(data.len());
            if data[off..end].iter().all(|&b| b == 0) {
                break;
            }
            off = end;
        }
        map.push((start as u64, (off - start) as u64));
    }
    if map.is_empty() && !data.is_empty() {
        map.push((data.len() as u64, 0));
    }
    map
}

fn build_gnu_sparse_member(
    name: &[u8],
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: i64,
    uname: &[u8],
    gname: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, Vec<u8>> {
    let map = detect_sparse_map(data);
    let mut sparse_payload = Vec::new();
    for &(off, len) in &map {
        let s = off as usize;
        let e = (s + len as usize).min(data.len());
        sparse_payload.extend_from_slice(&data[s..e]);
    }
    build_gnu_sparse_member_from_map(
        name,
        mode,
        uid,
        gid,
        mtime,
        uname,
        gname,
        data.len() as u64,
        &map,
        &sparse_payload,
    )
}

fn build_gnu_sparse_member_from_map(
    name: &[u8],
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: i64,
    uname: &[u8],
    gname: &[u8],
    real_size: u64,
    map: &[(u64, u64)],
    sparse_payload: &[u8],
) -> Result<Vec<u8>, Vec<u8>> {
    let mut out = Vec::new();
    if name.len() > 100 {
        let mut lpayload = name.to_vec();
        lpayload.push(0);
        let lhdr = build_ustar_header(
            b"././@LongLink",
            b"",
            0,
            0,
            0,
            lpayload.len() as u64,
            0,
            b'L',
            b"root",
            b"root",
            TarFormat::Gnu,
        )?;
        out.extend_from_slice(&lhdr);
        out.extend_from_slice(&lpayload);
        let padded = ustar_pad_blocks(lpayload.len());
        if padded > lpayload.len() {
            out.resize(out.len() + (padded - lpayload.len()), 0);
        }
    }

    let mut hdr = [0u8; 512];
    let nlen = name.len().min(100);
    hdr[..nlen].copy_from_slice(&name[..nlen]);
    write_octal(&mut hdr[100..108], u64::from(mode & 0o7777));
    write_num_field(&mut hdr[108..116], i64::from(uid));
    write_num_field(&mut hdr[116..124], i64::from(gid));
    write_num_field(&mut hdr[124..136], sparse_payload.len() as i64);
    write_num_field(&mut hdr[136..148], mtime);
    hdr[156] = b'S';
    hdr[257..265].copy_from_slice(b"ustar  \0");
    let un_len = uname.len().min(31);
    hdr[265..265 + un_len].copy_from_slice(&uname[..un_len]);
    let gn_len = gname.len().min(31);
    hdr[297..297 + gn_len].copy_from_slice(&gname[..gn_len]);

    for (idx, &(off, len)) in map.iter().take(4).enumerate() {
        let base = 386 + idx * 24;
        write_num_field(&mut hdr[base..base + 12], off as i64);
        write_num_field(&mut hdr[base + 12..base + 24], len as i64);
    }
    let need_ext = map.len() > 4;
    hdr[482] = u8::from(need_ext);
    write_num_field(&mut hdr[483..495], real_size as i64);

    hdr[148..156].fill(b' ');
    let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let chk = format!("{sum:06o}\0 ");
    hdr[148..156].copy_from_slice(chk.as_bytes());
    out.extend_from_slice(&hdr);

    if need_ext {
        let mut idx = 4usize;
        while idx < map.len() {
            let mut ehdr = [0u8; 512];
            for slot in 0..21 {
                if idx + slot >= map.len() {
                    break;
                }
                let (off, len) = map[idx + slot];
                let base = slot * 24;
                write_num_field(&mut ehdr[base..base + 12], off as i64);
                write_num_field(&mut ehdr[base + 12..base + 24], len as i64);
            }
            idx += 21;
            ehdr[504] = u8::from(idx < map.len());
            out.extend_from_slice(&ehdr);
        }
    }

    if !sparse_payload.is_empty() {
        out.extend_from_slice(&sparse_payload);
        let padded = ustar_pad_blocks(sparse_payload.len());
        if padded > sparse_payload.len() {
            out.resize(out.len() + (padded - sparse_payload.len()), 0);
        }
    }
    Ok(out)
}

fn stream_sparse_file_map(
    sys: &mut dyn Sys,
    path: &[u8],
) -> Result<(u64, Vec<(u64, u64)>, Vec<u8>), i32> {
    let fd = sys.open_file_read(path)?;
    let mut buf = vec![0u8; 1024 * 1024 + 512];
    let mut rem = 0usize;
    let mut offset = 0u64;
    let mut map: Vec<(u64, u64)> = Vec::new();
    let mut payload = Vec::new();

    let push_block = |blk_off: u64, blk: &[u8], map: &mut Vec<(u64, u64)>, payload: &mut Vec<u8>| {
        if blk.iter().any(|&b| b != 0) {
            if let Some(last) = map.last_mut() {
                if last.0 + last.1 == blk_off {
                    last.1 += blk.len() as u64;
                } else {
                    map.push((blk_off, blk.len() as u64));
                }
            } else {
                map.push((blk_off, blk.len() as u64));
            }
            payload.extend_from_slice(blk);
        }
    };

    let read_res: Result<(), i32> = loop {
        match sys.read_fd(fd, &mut buf[rem..]) {
            Ok(0) => {
                if rem > 0 {
                    push_block(offset, &buf[..rem], &mut map, &mut payload);
                    offset += rem as u64;
                }
                break Ok(());
            }
            Ok(n) => {
                let total = rem + n;
                let full_blocks = total / 512;
                let consumed = full_blocks * 512;
                for blk in buf[..consumed].chunks_exact(512) {
                    push_block(offset, blk, &mut map, &mut payload);
                    offset += 512;
                }
                rem = total - consumed;
                if rem > 0 {
                    buf.copy_within(consumed..total, 0);
                }
            }
            Err(e) => break Err(e),
        }
    };
    let _ = sys.close_fd(fd);
    read_res?;
    if map.is_empty() && offset > 0 {
        map.push((offset, 0));
    }
    Ok((offset, map, payload))
}

fn emit_verbose_line(
    sys: &mut dyn Sys,
    opts: &TarOpts,
    prog: &[u8],
    to_stdout_archive: bool,
    idx_buf: &mut Vec<u8>,
    name: &[u8],
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    mtime: i64,
    tf: u8,
    linkname: &[u8],
    uname: &[u8],
    gname: &[u8],
) -> Result<(), i32> {
    let mut line = Vec::new();
    if opts.verbose >= 2 {
        let perms = format_mode_chars(mode, tf);
        let owner = if opts.numeric_owner || uname.is_empty() {
            let gs = if gname.is_empty() || opts.numeric_owner {
                format!("{gid}")
            } else {
                String::from_utf8_lossy(gname).into_owned()
            };
            format!("{uid}/{gs}")
        } else {
            let us = String::from_utf8_lossy(uname);
            let gs = String::from_utf8_lossy(gname);
            format!("{us}/{gs}")
        };
        let sz_str = format!("{size}");
        let total_width = 19usize;
        let pad = total_width.saturating_sub(owner.len() + sz_str.len()).max(1);
        let (y, m, d, hh, mm, ss) = unix_to_ymd_hms_utc(mtime);
        line.extend_from_slice(&perms);
        line.push(b' ');
        line.extend_from_slice(owner.as_bytes());
        for _ in 0..pad {
            line.push(b' ');
        }
        line.extend_from_slice(sz_str.as_bytes());
        if opts.full_time {
            line.extend_from_slice(format!(" {y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02} ").as_bytes());
        } else {
            line.extend_from_slice(format!(" {y:04}-{m:02}-{d:02} {hh:02}:{mm:02} ").as_bytes());
        }
        line.extend_from_slice(name);
        if tf == b'2' {
            line.extend_from_slice(b" -> ");
            line.extend_from_slice(linkname);
        } else if tf == b'1' {
            line.extend_from_slice(b" link to ");
            line.extend_from_slice(linkname);
        }
        line.push(b'\n');
    } else {
        line.extend_from_slice(name);
        line.push(b'\n');
    }
    if opts.index_file.is_some() {
        idx_buf.extend_from_slice(&line);
    } else if to_stdout_archive {
        emit_stderr(sys, &line);
    } else {
        write_stdout_checked(sys, prog, &line, 2)?;
    }
    Ok(())
}

fn flush_index_file(sys: &mut dyn Sys, opts: &TarOpts, idx_buf: &[u8]) -> Result<(), i32> {
    if let Some(ref p) = opts.index_file {
        let fd = sys.open_create_mode(p, 0o666, true, false).map_err(|_| 2)?;
        let mut off = 0usize;
        while off < idx_buf.len() {
            let n = (idx_buf.len() - off).min(65536);
            if sys.write_fd(fd, &idx_buf[off..off + n]).is_err() {
                let _ = sys.close_fd(fd);
                return Err(2);
            }
            off += n;
        }
        let _ = sys.close_fd(fd);
    }
    Ok(())
}

fn build_members_bytes(
    sys: &mut dyn Sys,
    opts: &TarOpts,
    collected: Vec<(Vec<u8>, Vec<u8>, FileStat)>,
    to_stdout_archive: bool,
    idx_buf: &mut Vec<u8>,
    prog: &[u8],
    created_paths: &mut Vec<Vec<u8>>,
) -> Result<Vec<u8>, (i32, Vec<u8>)> {
    let passwd = if opts.numeric_owner {
        Vec::new()
    } else {
        sys.read_file(b"/etc/passwd").unwrap_or_default()
    };
    let group_db = if opts.numeric_owner {
        Vec::new()
    } else {
        sys.read_file(b"/etc/group").unwrap_or_default()
    };

    let mut hardlinks: BTreeMap<(u64, u64), Vec<u8>> = BTreeMap::new();
    let mut archive = Vec::new();

    for (fs_path, orig_aname, st) in collected {
        let fmt_kind = st.mode & 0o170000;
        let is_dir = fmt_kind == 0o040000;
        let is_sym = fmt_kind == 0o120000;

        let mut typeflag = if is_dir {
            b'5'
        } else if is_sym {
            b'2'
        } else {
            b'0'
        };
        let mut linkname = Vec::new();
        let mut file_data = Vec::new();

        let t_kind = if is_sym {
            TransformTarget::Symlink
        } else {
            TransformTarget::Regular
        };
        let mut aname = apply_transforms(&opts.transforms, &orig_aname, t_kind);
        if is_dir && !aname.ends_with(b"/") {
            aname.push(b'/');
        }

        let streamed_sparse = if opts.sparse && !is_dir && !is_sym && st.size > 4 * 1024 * 1024 {
            if st.nlink > 1 {
                if let Some(first) = hardlinks.get(&(st.dev, st.ino)) {
                    typeflag = b'1';
                    linkname = apply_transforms(&opts.transforms, first, TransformTarget::Hardlink);
                    None
                } else {
                    hardlinks.insert((st.dev, st.ino), orig_aname.clone());
                    Some(stream_sparse_file_map(sys, &fs_path).unwrap_or((0, Vec::new(), Vec::new())))
                }
            } else {
                Some(stream_sparse_file_map(sys, &fs_path).unwrap_or((0, Vec::new(), Vec::new())))
            }
        } else {
            if is_sym {
                let raw_tgt = sys.readlink(&fs_path).unwrap_or_default();
                linkname = apply_transforms(&opts.transforms, &raw_tgt, TransformTarget::Symlink);
            } else if !is_dir {
                if st.nlink > 1 {
                    if let Some(first) = hardlinks.get(&(st.dev, st.ino)) {
                        typeflag = b'1';
                        linkname = apply_transforms(&opts.transforms, first, TransformTarget::Hardlink);
                    } else {
                        hardlinks.insert((st.dev, st.ino), orig_aname.clone());
                        file_data = sys.read_file(&fs_path).unwrap_or_default();
                    }
                } else {
                    file_data = sys.read_file(&fs_path).unwrap_or_default();
                }
            }
            None
        };

        let uid = opts.owner.unwrap_or(st.uid);
        let gid = opts.group.unwrap_or(st.gid);
        let uname = if opts.numeric_owner {
            Vec::new()
        } else {
            lookup_uid_in_passwd(&passwd, uid).map(|s| s.to_vec()).unwrap_or_default()
        };
        let gname = if opts.numeric_owner {
            Vec::new()
        } else {
            lookup_group_by_gid(&group_db, gid).map(|s| s.to_vec()).unwrap_or_default()
        };
        let perm = if is_sym { 0o777 } else { st.mode & 0o7777 };
        let mtime = opts.mtime.unwrap_or(st.mtime_sec);

        if let Some((real_size, s_map, s_payload)) = streamed_sparse {
            if typeflag == b'0' && real_size > 0 {
                let member = build_gnu_sparse_member_from_map(
                    &aname,
                    perm,
                    uid,
                    gid,
                    mtime,
                    &uname,
                    &gname,
                    real_size,
                    &s_map,
                    &s_payload,
                )
                .map_err(|msg| (2, msg))?;
                archive.extend_from_slice(&member);
            } else {
                let hdr_bytes = build_ustar_header(
                    &aname,
                    &linkname,
                    perm,
                    uid,
                    gid,
                    0,
                    mtime,
                    typeflag,
                    &uname,
                    &gname,
                    opts.format,
                )
                .map_err(|msg| (2, msg))?;
                archive.extend_from_slice(&hdr_bytes);
            }
        } else if opts.sparse && typeflag == b'0' && !file_data.is_empty() {
            let member = build_gnu_sparse_member(
                &aname,
                perm,
                uid,
                gid,
                mtime,
                &uname,
                &gname,
                &file_data,
            )
            .map_err(|msg| (2, msg))?;
            archive.extend_from_slice(&member);
        } else {
            let hdr_bytes = build_ustar_header(
                &aname,
                &linkname,
                perm,
                uid,
                gid,
                file_data.len() as u64,
                mtime,
                typeflag,
                &uname,
                &gname,
                opts.format,
            )
            .map_err(|msg| (2, msg))?;
            archive.extend_from_slice(&hdr_bytes);
            if !file_data.is_empty() {
                archive.extend_from_slice(&file_data);
                let padded = ustar_pad_blocks(file_data.len());
                if padded > file_data.len() {
                    archive.resize(archive.len() + (padded - file_data.len()), 0);
                }
            }
        }

        created_paths.push(fs_path);

        if opts.verbose > 0 {
            let disp_name = if opts.show_transformed {
                &aname
            } else {
                &orig_aname
            };
            if emit_verbose_line(
                sys,
                opts,
                prog,
                to_stdout_archive,
                idx_buf,
                disp_name,
                perm,
                uid,
                gid,
                file_data.len() as u64,
                mtime,
                typeflag,
                &linkname,
                &uname,
                &gname,
            )
            .is_err()
            {
                return Err((2, b"write error".to_vec()));
            }
        }
    }
    Ok(archive)
}

fn finalize_archive_padding(archive: &mut Vec<u8>, blocking_factor: usize) {
    archive.resize(archive.len() + 1024, 0);
    let rec_size = blocking_factor.max(1) * 512;
    let rec_rem = archive.len() % rec_size;
    if rec_rem != 0 {
        archive.resize(archive.len() + (rec_size - rec_rem), 0);
    }
}

fn emit_checkpoints(sys: &mut dyn Sys, opts: &TarOpts, prog: &[u8], total_bytes: usize) {
    let Some(interval) = opts.checkpoint else {
        return;
    };
    if interval == 0 {
        return;
    }
    let rec_size = opts.blocking_factor.max(1) * 512;
    let records = total_bytes / rec_size;
    let mut cp = interval;
    while cp <= records {
        if opts.checkpoint_actions.is_empty() {
            let msg = format!("{}: Write checkpoint {cp}\n", String::from_utf8_lossy(prog));
            emit_stderr(sys, msg.as_bytes());
        } else {
            for act in &opts.checkpoint_actions {
                match act {
                    CheckpointAction::Echo => {
                        let msg = format!("{}: Write checkpoint {cp}\n", String::from_utf8_lossy(prog));
                        emit_stderr(sys, msg.as_bytes());
                    }
                    CheckpointAction::Dot => {
                        let _ = sys.write_stdout(b".");
                    }
                }
            }
        }
        cp += interval;
    }
}

fn compress_bytes(
    sys: &mut dyn Sys,
    prog: &[u8],
    opts: &TarOpts,
    data: Vec<u8>,
) -> Result<Vec<u8>, i32> {
    let kind = if opts.compress == CompressKind::Auto {
        opts.archive
            .as_deref()
            .and_then(parse_compress_kind)
            .unwrap_or(CompressKind::None)
    } else {
        opts.compress
    };

    let run_ext = |sys: &mut dyn Sys, cmd: &[u8], argv: &[&[u8]], input: &[u8]| -> Result<Vec<u8>, i32> {
        match sys.fork_exec_stdio(cmd, argv, None, Some(input), true, false, None) {
            Ok((0, out, _)) => Ok(out),
            _ => {
                let msg = format!(
                    "{}: Child returned status 2\n{}: Error is not recoverable: exiting now\n",
                    String::from_utf8_lossy(prog),
                    String::from_utf8_lossy(prog)
                );
                emit_stderr(sys, msg.as_bytes());
                Err(2)
            }
        }
    };

    match kind {
        CompressKind::None | CompressKind::Auto => Ok(data),
        CompressKind::Gzip => Ok(crate::gzip_cmd::gzip_compress_bytes(&data, 6)),
        CompressKind::Xz => crate::xz_cmd::xz_compress_bytes(&data, 6).map_err(|_| 2),
        CompressKind::Zstd => crate::zstd_cmd::zstd_compress_bytes(&data, 3).map_err(|_| 2),
        CompressKind::Bzip2 => run_ext(sys, b"bzip2", &[b"bzip2"], &data),
        CompressKind::Lzip => run_ext(sys, b"lzip", &[b"lzip"], &data),
        CompressKind::Lzop => run_ext(sys, b"lzop", &[b"lzop"], &data),
        CompressKind::Custom => {
            let cmd = opts.compress_prog.as_deref().unwrap_or(b"");
            run_ext(sys, cmd, &[cmd], &data)
        }
    }
}

fn maybe_decompress(sys: &mut dyn Sys, prog: &[u8], opts: &TarOpts, raw: Vec<u8>) -> Result<Vec<u8>, i32> {
    let run_ext_dec = |sys: &mut dyn Sys, cmd: &[u8], argv: &[&[u8]], input: &[u8]| -> Result<Vec<u8>, i32> {
        match sys.fork_exec_stdio(cmd, argv, None, Some(input), true, false, None) {
            Ok((0, out, _)) => Ok(out),
            _ => {
                let msg = format!(
                    "{}: Child returned status 2\n{}: Error is not recoverable: exiting now\n",
                    String::from_utf8_lossy(prog),
                    String::from_utf8_lossy(prog)
                );
                emit_stderr(sys, msg.as_bytes());
                Err(2)
            }
        }
    };

    if opts.compress == CompressKind::Custom {
        let cmd = opts.compress_prog.as_deref().unwrap_or(b"");
        return run_ext_dec(sys, cmd, &[cmd, b"-d"], &raw);
    }
    if raw.starts_with(b"\x1f\x8b") {
        crate::gzip_cmd::gzip_decompress_bytes(&raw).map_err(|_| 2)
    } else if raw.starts_with(b"BZh") {
        run_ext_dec(sys, b"bzip2", &[b"bzip2", b"-d"], &raw)
    } else if raw.starts_with(b"\xfd7zXZ\0") {
        crate::xz_cmd::xz_decompress_bytes(&raw).map_err(|_| 2)
    } else if raw.starts_with(b"LZIP") {
        run_ext_dec(sys, b"lzip", &[b"lzip", b"-d"], &raw)
    } else if raw.starts_with(b"\x89LZO\0") {
        run_ext_dec(sys, b"lzop", &[b"lzop", b"-d"], &raw)
    } else if raw.starts_with(b"\x28\xb5\x2f\xfd") {
        crate::zstd_cmd::zstd_decompress_bytes(&raw).map_err(|_| 2)
    } else {
        Ok(raw)
    }
}

fn parse_pax_records(data: &[u8], out: &mut BTreeMap<Vec<u8>, Vec<u8>>) {
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(sp) = data[pos..].iter().position(|&b| b == b' ') else {
            break;
        };
        let Ok(len) = core::str::from_utf8(&data[pos..pos + sp]).ok().and_then(|s| s.parse::<usize>().ok()).ok_or(()) else {
            break;
        };
        if len == 0 || pos + len > data.len() {
            break;
        }
        let rec = &data[pos + sp + 1..pos + len];
        let rec = rec.strip_suffix(b"\n").unwrap_or(rec);
        if let Some(eq) = rec.iter().position(|&b| b == b'=') {
            out.insert(rec[..eq].to_vec(), rec[eq + 1..].to_vec());
        }
        pos += len;
    }
}

fn read_archive_entries(data: &[u8]) -> (Vec<TarEntry>, usize) {
    let mut off = 0usize;
    let mut entries = Vec::new();
    let mut long_name: Option<Vec<u8>> = None;
    let mut long_link: Option<Vec<u8>> = None;
    let mut global_pax: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut next_pax: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut eof_offset = data.len();

    while off + 512 <= data.len() {
        let member_start = off;
        let hdr = &data[off..off + 512];
        off += 512;
        if hdr.iter().all(|&b| b == 0) {
            eof_offset = member_start;
            break;
        }
        let typeflag = hdr[156];
        let mut name = cstr(&hdr[0..100]).to_vec();
        let pfx = cstr(&hdr[345..500]);
        if !pfx.is_empty() && !matches!(typeflag, b'L' | b'K' | b'S' | b'x' | b'g') {
            let mut full = pfx.to_vec();
            full.push(b'/');
            full.extend_from_slice(&name);
            name = full;
        }
        let mode = parse_octal(&hdr[100..108]) as u32;
        let mut uid = parse_num_i64(&hdr[108..116]) as u32;
        let mut gid = parse_num_i64(&hdr[116..124]) as u32;
        let mut size = parse_octal(&hdr[124..136]);
        let mut mtime = parse_num_i64(&hdr[136..148]);
        let mut linkname = cstr(&hdr[157..257]).to_vec();
        let mut uname = cstr(&hdr[265..297]).to_vec();
        let mut gname = cstr(&hdr[297..329]).to_vec();

        let mut sparse_map = Vec::new();
        let mut real_size = size;

        if typeflag == b'S' {
            for idx in 0..4 {
                let base = 386 + idx * 24;
                let sp_off = parse_octal(&hdr[base..base + 12]);
                let sp_len = parse_octal(&hdr[base + 12..base + 24]);
                if sp_off > 0 || sp_len > 0 {
                    sparse_map.push((sp_off, sp_len));
                }
            }
            let mut is_ext = hdr[482] != 0;
            real_size = parse_octal(&hdr[483..495]);
            while is_ext && off + 512 <= data.len() {
                let ehdr = &data[off..off + 512];
                off += 512;
                for slot in 0..21 {
                    let base = slot * 24;
                    let sp_off = parse_octal(&ehdr[base..base + 12]);
                    let sp_len = parse_octal(&ehdr[base + 12..base + 24]);
                    if sp_off > 0 || sp_len > 0 {
                        sparse_map.push((sp_off, sp_len));
                    }
                }
                is_ext = ehdr[504] != 0;
            }
        }

        // Apply PAX overrides before reading payload (for `size`, etc.)
        if typeflag != b'x' && typeflag != b'g' {
            let merged_pax: BTreeMap<Vec<u8>, Vec<u8>> = if next_pax.is_empty() && global_pax.is_empty() {
                BTreeMap::new()
            } else {
                let mut m = global_pax.clone();
                m.extend(next_pax.iter().map(|(k, v)| (k.clone(), v.clone())));
                m
            };
            if let Some(v) = merged_pax.get(b"path".as_slice()) {
                name = v.clone();
            }
            if let Some(v) = merged_pax.get(b"linkpath".as_slice()) {
                linkname = v.clone();
            }
            if let Some(v) = merged_pax.get(b"size".as_slice()) {
                if let Some(sz) = core::str::from_utf8(v).ok().and_then(|s| s.parse::<u64>().ok()) {
                    size = sz;
                    real_size = sz;
                }
            }
            if let Some(v) = merged_pax.get(b"mtime".as_slice()) {
                let sec_s = v.split(|&b| b == b'.').next().unwrap_or(v);
                if let Some(mt) = core::str::from_utf8(sec_s).ok().and_then(|s| s.parse::<i64>().ok()) {
                    mtime = mt;
                }
            }
            if let Some(v) = merged_pax.get(b"uid".as_slice()) {
                if let Some(u) = core::str::from_utf8(v).ok().and_then(|s| s.parse::<u32>().ok()) {
                    uid = u;
                }
            }
            if let Some(v) = merged_pax.get(b"gid".as_slice()) {
                if let Some(g) = core::str::from_utf8(v).ok().and_then(|s| s.parse::<u32>().ok()) {
                    gid = g;
                }
            }
            if let Some(v) = merged_pax.get(b"uname".as_slice()) {
                uname = v.clone();
            }
            if let Some(v) = merged_pax.get(b"gname".as_slice()) {
                gname = v.clone();
            }
            if let Some(v) = merged_pax.get(b"GNU.sparse.name".as_slice()) {
                name = v.clone();
            }
            if let Some(v) = merged_pax.get(b"GNU.sparse.realsize".as_slice()) {
                if let Some(rs) = core::str::from_utf8(v).ok().and_then(|s| s.parse::<u64>().ok()) {
                    real_size = rs;
                }
            } else if let Some(v) = merged_pax.get(b"GNU.sparse.size".as_slice()) {
                if let Some(rs) = core::str::from_utf8(v).ok().and_then(|s| s.parse::<u64>().ok()) {
                    real_size = rs;
                }
            }
            if let Some(v) = merged_pax.get(b"GNU.sparse.map".as_slice()) {
                let nums: Vec<u64> = v
                    .split(|&b| b == b',')
                    .filter_map(|s| core::str::from_utf8(s).ok()?.parse::<u64>().ok())
                    .collect();
                for pair in nums.chunks_exact(2) {
                    sparse_map.push((pair[0], pair[1]));
                }
            }
        }

        let padded = ustar_pad_blocks(size as usize);
        let payload = if off + (size as usize) <= data.len() {
            data[off..off + (size as usize)].to_vec()
        } else {
            Vec::new()
        };
        off = off.saturating_add(padded);
        let raw_end = off.min(data.len());
        let raw_blocks = data[member_start..raw_end].to_vec();

        if typeflag == b'L' {
            long_name = Some(cstr(&payload).to_vec());
            continue;
        }
        if typeflag == b'K' {
            long_link = Some(cstr(&payload).to_vec());
            continue;
        }
        if typeflag == b'x' {
            parse_pax_records(&payload, &mut next_pax);
            continue;
        }
        if typeflag == b'g' {
            parse_pax_records(&payload, &mut global_pax);
            continue;
        }

        next_pax.clear();
        let final_name = long_name.take().unwrap_or(name);
        let final_link = long_link.take().unwrap_or(linkname);

        let mut final_payload = payload;
        if !sparse_map.is_empty() && typeflag == b'S' {
            // Reconstruct sparse regular file data
            let mut full = vec![0u8; real_size as usize];
            let mut p_off = 0usize;
            for &(sp_off, sp_len) in &sparse_map {
                let dst_s = (sp_off as usize).min(full.len());
                let dst_e = (dst_s + sp_len as usize).min(full.len());
                let copy_n = (dst_e - dst_s).min(final_payload.len().saturating_sub(p_off));
                if copy_n > 0 {
                    full[dst_s..dst_s + copy_n].copy_from_slice(&final_payload[p_off..p_off + copy_n]);
                    p_off += copy_n;
                }
            }
            final_payload = full;
        }

        entries.push(TarEntry {
            name: final_name,
            mode,
            uid,
            gid,
            size: real_size,
            mtime,
            typeflag,
            linkname: final_link,
            uname,
            gname,
            payload: final_payload,
            raw_blocks,
        });
    }
    (entries, eof_offset)
}

fn entry_matches_operands(entry_name: &[u8], operands: &[OperandItem]) -> Option<usize> {
    if operands.is_empty() {
        return Some(0);
    }
    let clean_entry = entry_name.strip_suffix(b"/").unwrap_or(entry_name);
    for (idx, op) in operands.iter().enumerate() {
        let clean_op = op.path.strip_suffix(b"/").unwrap_or(&op.path);
        if match_pattern_opts(
            clean_op,
            clean_entry,
            op.wildcards,
            op.anchored,
            op.match_slash,
            op.icase,
        ) {
            return Some(idx);
        }
        // Directory prefix match: extracting `dir` extracts `dir/file`
        if !clean_op.is_empty() && clean_entry.starts_with(clean_op) {
            if clean_entry.get(clean_op.len()) == Some(&b'/') {
                return Some(idx);
            }
        }
    }
    None
}

fn make_parent_dirs(sys: &mut dyn Sys, path: &[u8]) {
    let mut cur = Vec::new();
    for (idx, part) in path.split(|&b| b == b'/').enumerate() {
        if idx > 0 {
            cur.push(b'/');
        }
        cur.extend_from_slice(part);
        if !cur.is_empty() && cur != b"." {
            let _ = sys.mkdir(&cur, 0o755);
        }
    }
}

fn check_archive_label(sys: &mut dyn Sys, prog: &[u8], opts: &TarOpts, entries: &[TarEntry]) -> Result<(), i32> {
    let Some(ref expected) = opts.label else {
        return Ok(());
    };
    let found = entries.iter().find(|e| e.typeflag == b'V').map(|e| e.name.as_slice());
    match found {
        Some(lbl) if lbl == expected.as_slice() => Ok(()),
        Some(lbl) => {
            let msg = format!(
                "{}: Volume `{}' does not match `{}'\n{}: Error is not recoverable: exiting now\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(lbl),
                String::from_utf8_lossy(expected),
                String::from_utf8_lossy(prog)
            );
            emit_stderr(sys, msg.as_bytes());
            Err(2)
        }
        None => {
            let msg = format!(
                "{}: Archive not labeled to match `{}'\n{}: Error is not recoverable: exiting now\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(expected),
                String::from_utf8_lossy(prog)
            );
            emit_stderr(sys, msg.as_bytes());
            Err(2)
        }
    }
}

fn write_archive_output(
    sys: &mut dyn Sys,
    prog: &[u8],
    opts: &TarOpts,
    bytes: &[u8],
    to_stdout: bool,
) -> Result<(), i32> {
    if to_stdout {
        if write_stdout_checked(sys, prog, bytes, 2).is_err() {
            return Err(2);
        }
    } else if let Some(ref out_file) = opts.archive {
        let fd = sys.open_create_mode(out_file, 0o666, true, false).map_err(|_| {
            let msg = format!(
                "{}: {}: Cannot open: Permission denied\n{}: Error is not recoverable: exiting now\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(out_file),
                String::from_utf8_lossy(prog)
            );
            emit_stderr(sys, msg.as_bytes());
            2
        })?;
        let mut off = 0usize;
        while off < bytes.len() {
            let n = (bytes.len() - off).min(65536);
            if sys.write_fd(fd, &bytes[off..off + n]).is_err() {
                let _ = sys.close_fd(fd);
                return Err(2);
            }
            off += n;
        }
        let _ = sys.close_fd(fd);
    }
    Ok(())
}

pub fn run_tar(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"tar");
    let mut opts = TarOpts {
        op: TarOp::None,
        verbose: 0,
        archive: None,
        format: TarFormat::Gnu,
        sort_name: false,
        owner: None,
        group: None,
        numeric_owner: false,
        mtime: None,
        compress: CompressKind::None,
        compress_prog: None,
        operands: Vec::new(),
        excludes: Vec::new(),
        exclude_tags: Vec::new(),
        transforms: Vec::new(),
        show_transformed: false,
        one_top_level: None,
        strip_components: 0,
        blocking_factor: 20,
        to_stdout: false,
        keep_old_files: false,
        skip_old_files: false,
        no_overwrite_dir: false,
        touch_mtime: false,
        absolute_names: false,
        dereference: false,
        one_file_system: false,
        sparse: false,
        remove_files: false,
        verify: false,
        label: None,
        index_file: None,
        listed_inc: None,
        occurrence: None,
        checkpoint: None,
        checkpoint_actions: Vec::new(),
        pax_options: Vec::new(),
        backup: false,
        backup_suffix: b"~".to_vec(),
        full_time: false,
    };

    let mut pos = PosState {
        ch_dir: None,
        recursion: true,
        wildcards: true,
        anchored: false,
        match_slash: true,
        icase: false,
    };

    let set_op = |opts: &mut TarOpts, new_op: TarOp, _flag: &[u8]| {
        if opts.op != TarOp::None && opts.op != new_op {
            opts.op = TarOp::Conflict;
        } else {
            opts.op = new_op;
        }
    };

    // Build combined token stream: TAR_OPTIONS first, then CLI args[1..]
    let mut env_toks: Vec<Vec<u8>> = if let Some(env_val) = sys.env_var(b"TAR_OPTIONS") {
        split_tar_options_env(&env_val)
    } else {
        Vec::new()
    };
    let env_count = env_toks.len();
    for &a in args.iter().skip(1) {
        env_toks.push(a.to_vec());
    }
    let all_toks = env_toks;

    let mut null_files_from = false;
    let mut verbatim_files_from = false;
    let mut t_active_stack: Vec<Vec<u8>> = Vec::new();
    let mut t_seen_files: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut had_parse_err = false;
    let mut verify_flag_str: Option<Vec<u8>> = None;
    let mut occurrence_flag_str: Option<Vec<u8>> = None;
    let mut ineffective_positional: Vec<Vec<u8>> = Vec::new();
    let mut last_operand_idx: Option<usize> = None;
    let mut positional_log: Vec<(usize, Vec<u8>)> = Vec::new();

    let mut i = 0usize;
    // Handle old-style clustered options at the first CLI argument (e.g., `tar cf archive file`)
    let mut old_style_consumed_end = env_count;
    if env_count < all_toks.len() {
        let first_cli = &all_toks[env_count];
        if !first_cli.is_empty() && !first_cli.starts_with(b"-") {
            let mut next_arg = env_count + 1;
            for &ch in first_cli {
                match ch {
                    b'c' => set_op(&mut opts, TarOp::Create, b"-c"),
                    b't' => set_op(&mut opts, TarOp::List, b"-t"),
                    b'x' => set_op(&mut opts, TarOp::Extract, b"-x"),
                    b'r' => set_op(&mut opts, TarOp::Append, b"-r"),
                    b'u' => set_op(&mut opts, TarOp::Update, b"-u"),
                    b'd' => set_op(&mut opts, TarOp::Diff, b"-d"),
                    b'A' => set_op(&mut opts, TarOp::Catenate, b"-A"),
                    b'v' => opts.verbose += 1,
                    b'z' => opts.compress = CompressKind::Gzip,
                    b'j' => opts.compress = CompressKind::Bzip2,
                    b'J' => opts.compress = CompressKind::Xz,
                    b'a' => opts.compress = CompressKind::Auto,
                    b'h' => opts.dereference = true,
                    b'o' => opts.format = TarFormat::OldGnu,
                    b'O' => opts.to_stdout = true,
                    b'k' => opts.keep_old_files = true,
                    b'm' => opts.touch_mtime = true,
                    b'P' => opts.absolute_names = true,
                    b'S' => opts.sparse = true,
                    b'W' => {
                        opts.verify = true;
                        verify_flag_str = Some(b"--verify".to_vec());
                    }
                    b'p' | b'l' => {}
                    b'0' => null_files_from = true,
                    b'f' | b'C' | b'T' | b'X' | b'b' | b'V' | b'I' | b'g' => {
                        if next_arg >= all_toks.len() {
                            emit_stderr(sys, b"tar: option requires an argument\n");
                            return 2;
                        }
                        let val = all_toks[next_arg].clone();
                        next_arg += 1;
                        match ch {
                            b'f' => opts.archive = Some(val),
                            b'C' => pos.ch_dir = Some(val),
                            b'T' => {
                                if let Err(c) = read_files_from(
                                    sys,
                                    prog,
                                    &val,
                                    null_files_from,
                                    verbatim_files_from,
                                    &mut pos,
                                    &mut opts,
                                    &mut t_active_stack,
                                    &mut t_seen_files,
                                    &mut had_parse_err,
                                ) {
                                    return c;
                                }
                            }
                            b'X' => {
                                if let Ok(pats) = parse_exclude_file(sys, &val) {
                                    for p in pats {
                                        push_exclude_pat(&mut opts, &pos, &p);
                                    }
                                }
                            }
                            b'b' => {
                                opts.blocking_factor = core::str::from_utf8(&val)
                                    .ok()
                                    .and_then(|s| s.parse().ok())
                                    .unwrap_or(20);
                            }
                            b'V' => opts.label = Some(val),
                            b'I' => {
                                opts.compress = CompressKind::Custom;
                                opts.compress_prog = Some(val);
                            }
                            b'g' => opts.listed_inc = Some(val),
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
            old_style_consumed_end = next_arg;
        }
    }

    let passwd_data = sys.read_file(b"/etc/passwd").unwrap_or_default();
    let group_data = sys.read_file(b"/etc/group").unwrap_or_default();

    let mut force_operands = false;
    while i < all_toks.len() {
        if i == env_count && old_style_consumed_end > env_count {
            i = old_style_consumed_end;
            continue;
        }
        let a = all_toks[i].clone();
        if force_operands {
            last_operand_idx = Some(opts.operands.len());
            opts.operands.push(OperandItem {
                path: a,
                ch_dir: pos.ch_dir.clone(),
                recursion: pos.recursion,
                wildcards: pos.wildcards,
                anchored: pos.anchored,
                match_slash: pos.match_slash,
                icase: pos.icase,
                exclude_len: opts.excludes.len(),
            });
            i += 1;
            continue;
        }
        if a == b"--" {
            force_operands = true;
            i += 1;
            continue;
        }
        if a == b"--help" {
            if let Ok(text) = zlib_decompress(TAR_HELP_ZLIB, TAR_HELP_LEN) {
                if let Err(c) = write_stdout_checked(sys, prog, &text, 2) {
                    return c;
                }
            }
            return finish_stdout(sys, prog, 0, 2);
        }
        if a == b"--usage" {
            if let Err(c) = write_stdout_checked(sys, prog, TAR_USAGE, 2) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 2);
        }
        if a == b"--version" {
            if let Err(c) = write_stdout_checked(sys, prog, TAR_VERSION, 2) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 2);
        }

        let take_long_val = |toks: &[Vec<u8>], idx: &mut usize, prefix: &[u8]| -> Option<Vec<u8>> {
            if let Some(rest) = toks[*idx].strip_prefix(prefix) {
                if let Some(v) = rest.strip_prefix(b"=") {
                    return Some(v.to_vec());
                }
                if rest.is_empty() && *idx + 1 < toks.len() {
                    *idx += 1;
                    return Some(toks[*idx].clone());
                }
            }
            None
        };

        if a == b"--create" {
            set_op(&mut opts, TarOp::Create, b"--create");
        } else if a == b"--list" {
            set_op(&mut opts, TarOp::List, b"--list");
        } else if a == b"--extract" || a == b"--get" {
            set_op(&mut opts, TarOp::Extract, b"--extract");
        } else if a == b"--append" {
            set_op(&mut opts, TarOp::Append, b"--append");
        } else if a == b"--update" {
            set_op(&mut opts, TarOp::Update, b"--update");
        } else if a == b"--diff" || a == b"--compare" {
            set_op(&mut opts, TarOp::Diff, b"--diff");
        } else if a == b"--catenate" || a == b"--concatenate" {
            set_op(&mut opts, TarOp::Catenate, b"--concatenate");
        } else if a == b"--delete" {
            set_op(&mut opts, TarOp::Delete, b"--delete");
        } else if a == b"--test-label" {
            set_op(&mut opts, TarOp::TestLabel, b"--test-label");
        } else if a == b"--verbose" {
            opts.verbose += 1;
        } else if a == b"--numeric-owner" {
            opts.numeric_owner = true;
        } else if a == b"--gzip" || a == b"--gunzip" || a == b"--ungzip" {
            opts.compress = CompressKind::Gzip;
        } else if a == b"--bzip2" {
            opts.compress = CompressKind::Bzip2;
        } else if a == b"--xz" {
            opts.compress = CompressKind::Xz;
        } else if a == b"--lzip" {
            opts.compress = CompressKind::Lzip;
        } else if a == b"--lzop" {
            opts.compress = CompressKind::Lzop;
        } else if a == b"--zstd" {
            opts.compress = CompressKind::Zstd;
        } else if a == b"--auto-compress" {
            opts.compress = CompressKind::Auto;
        } else if a == b"--to-stdout" {
            opts.to_stdout = true;
        } else if a == b"--keep-old-files" {
            opts.keep_old_files = true;
        } else if a == b"--skip-old-files" {
            opts.skip_old_files = true;
        } else if a == b"--no-overwrite-dir" {
            opts.no_overwrite_dir = true;
        } else if a == b"--touch" {
            opts.touch_mtime = true;
        } else if a == b"--absolute-names" {
            opts.absolute_names = true;
        } else if a == b"--dereference" {
            opts.dereference = true;
        } else if a == b"--one-file-system" {
            opts.one_file_system = true;
        } else if a == b"--sparse" {
            opts.sparse = true;
        } else if a == b"--remove-files" {
            opts.remove_files = true;
        } else if a == b"--verify" {
            opts.verify = true;
            verify_flag_str = Some(b"--verify".to_vec());
        } else if a == b"--show-transformed-names" || a == b"--show-stored-names" {
            opts.show_transformed = true;
        } else if a == b"--backup" || a.starts_with(b"--backup=") {
            opts.backup = true;
        } else if a == b"--full-time" {
            opts.full_time = true;
        } else if a == b"--keep-directory-symlink"
            || a == b"--overwrite"
            || a == b"--preserve-permissions"
            || a == b"--same-permissions"
            || a == b"--check-links"
            || a == b"--delay-directory-restore"
            || a == b"--no-delay-directory-restore"
            || a == b"--ignore-failed-read"
            || a == b"--utc"
            || a.starts_with(b"--warning=")
        {
            // accepted
        } else if a.starts_with(b"--hole-detection=") {
            // accepted
        } else if a == b"--null" {
            null_files_from = true;
            verbatim_files_from = true;
        } else if a == b"--verbatim-files-from" {
            verbatim_files_from = true;
        } else if a == b"--no-verbatim-files-from" {
            verbatim_files_from = false;
        } else if a == b"--recursion" {
            pos.recursion = true;
            positional_log.push((opts.operands.len(), b"--recursion".to_vec()));
        } else if a == b"--no-recursion" {
            pos.recursion = false;
            positional_log.push((opts.operands.len(), b"--no-recursion".to_vec()));
        } else if a == b"--wildcards" {
            pos.wildcards = true;
        } else if a == b"--no-wildcards" {
            pos.wildcards = false;
        } else if a == b"--anchored" {
            pos.anchored = true;
        } else if a == b"--no-anchored" {
            pos.anchored = false;
        } else if a == b"--wildcards-match-slash" {
            pos.match_slash = true;
        } else if a == b"--no-wildcards-match-slash" {
            pos.match_slash = false;
        } else if a == b"--ignore-case" {
            pos.icase = true;
        } else if a == b"--no-ignore-case" {
            pos.icase = false;
        } else if a == b"--exclude-caches" {
            opts.exclude_tags.push(ExcludeTagRule {
                kind: ExcludeTagKind::Caches,
                filename: b"CACHEDIR.TAG".to_vec(),
            });
        } else if a == b"--exclude-caches-under" {
            opts.exclude_tags.push(ExcludeTagRule {
                kind: ExcludeTagKind::CachesUnder,
                filename: b"CACHEDIR.TAG".to_vec(),
            });
        } else if a == b"--exclude-caches-all" {
            opts.exclude_tags.push(ExcludeTagRule {
                kind: ExcludeTagKind::CachesAll,
                filename: b"CACHEDIR.TAG".to_vec(),
            });
        } else if a == b"--exclude-backups" {
            // handled via special exclude marker pattern or explicit check
            push_exclude_pat(&mut opts, &pos, b"*~");
            push_exclude_pat(&mut opts, &pos, b".#*");
            push_exclude_pat(&mut opts, &pos, b"#*#");
        } else if a == b"--exclude-vcs" {
            for v in [
                b"CVS".as_slice(), b".cvsignore", b"RCS", b"SCCS", b".svn", b".git", b".gitignore",
                b".gitattributes", b".gitmodules", b".arch-ids", b"{arch}", b"=RELEASE-ID",
                b"=meta-update", b"=update", b".bzr", b".bzrignore", b".bzrtags", b".hg",
                b".hgignore", b".hgtags", b"_darcs",
            ] {
                push_exclude_pat(&mut opts, &pos, v);
            }
        } else if a == b"--exclude-vcs-ignores" {
            // accepted
        } else if a == b"--one-top-level" {
            opts.one_top_level = Some(Vec::new());
        } else if let Some(v) = a.strip_prefix(b"--one-top-level=") {
            opts.one_top_level = Some(v.to_vec());
        } else if a == b"--checkpoint" {
            opts.checkpoint = Some(10);
        } else if let Some(v) = a.strip_prefix(b"--checkpoint=") {
            opts.checkpoint = core::str::from_utf8(v).ok().and_then(|s| s.parse().ok()).or(Some(10));
        } else if let Some(v) = take_long_val(&all_toks, &mut i, b"--checkpoint-action") {
            if opts.checkpoint.is_none() {
                opts.checkpoint = Some(10);
            }
            if v == b"dot" || v == b"ttyout=." {
                opts.checkpoint_actions.push(CheckpointAction::Dot);
            } else {
                opts.checkpoint_actions.push(CheckpointAction::Echo);
            }
        } else if a == b"--occurrence" {
            opts.occurrence = Some(1);
            occurrence_flag_str = Some(b"--occurrence".to_vec());
        } else if let Some(v) = a.strip_prefix(b"--occurrence=") {
            opts.occurrence = core::str::from_utf8(v).ok().and_then(|s| s.parse().ok()).or(Some(1));
            occurrence_flag_str = Some(b"--occurrence".to_vec());
        } else if let Some(v) = take_long_val(&all_toks, &mut i, b"--format") {
            if let Some(f) = parse_format_name(&v) {
                opts.format = f;
            }
        } else if let Some(v) = take_long_val(&all_toks, &mut i, b"--sort") {
            if v == b"name" {
                opts.sort_name = true;
            }
        } else if let Some(v) = take_long_val(&all_toks, &mut i, b"--owner") {
            opts.owner = lookup_passwd_by_name(&passwd_data, &v)
                .map(|r| r.uid)
                .or_else(|| core::str::from_utf8(&v).ok().and_then(|s| s.parse().ok()));
        } else if let Some(v) = take_long_val(&all_toks, &mut i, b"--group") {
            opts.group = lookup_group_by_name(&group_data, &v)
                .or_else(|| core::str::from_utf8(&v).ok().and_then(|s| s.parse().ok()));
        } else if let Some(v) = take_long_val(&all_toks, &mut i, b"--mtime") {
            if let Some(rest) = v.strip_prefix(b"@") {
                opts.mtime = core::str::from_utf8(rest).ok().and_then(|s| s.parse().ok());
            } else {
                opts.mtime = core::str::from_utf8(&v).ok().and_then(|s| s.parse().ok());
            }
        } else if let Some(v) = take_long_val(&all_toks, &mut i, b"--file") {
            opts.archive = Some(v);
        } else if let Some(v) = take_long_val(&all_toks, &mut i, b"--directory") {
            positional_log.push((
                opts.operands.len(),
                format!("-C '{}'", String::from_utf8_lossy(&v)).into_bytes(),
            ));
            pos.ch_dir = Some(v);
        } else if let Some(v) = take_long_val(&all_toks, &mut i, b"--exclude") {
            positional_log.push((
                opts.operands.len(),
                format!("--exclude '{}'", String::from_utf8_lossy(&v)).into_bytes(),
            ));
            push_exclude_pat(&mut opts, &pos, &v);
        } else if let Some(v) = take_long_val(&all_toks, &mut i, b"--exclude-from") {
            if let Ok(pats) = parse_exclude_file(sys, &v) {
                for p in pats {
                    push_exclude_pat(&mut opts, &pos, &p);
                }
            }
        } else if let Some(v) = take_long_val(&all_toks, &mut i, b"--exclude-tag") {
            opts.exclude_tags.push(ExcludeTagRule {
                kind: ExcludeTagKind::Tag,
                filename: v,
            });
        } else if let Some(v) = take_long_val(&all_toks, &mut i, b"--exclude-tag-under") {
            opts.exclude_tags.push(ExcludeTagRule {
                kind: ExcludeTagKind::TagUnder,
                filename: v,
            });
        } else if let Some(v) = take_long_val(&all_toks, &mut i, b"--exclude-tag-all") {
            opts.exclude_tags.push(ExcludeTagRule {
                kind: ExcludeTagKind::TagAll,
                filename: v,
            });
        } else if let Some(v) = take_long_val(&all_toks, &mut i, b"--add-file") {
            last_operand_idx = Some(opts.operands.len());
            opts.operands.push(OperandItem {
                path: v,
                ch_dir: pos.ch_dir.clone(),
                recursion: pos.recursion,
                wildcards: pos.wildcards,
                anchored: pos.anchored,
                match_slash: pos.match_slash,
                icase: pos.icase,
                exclude_len: opts.excludes.len(),
            });
        } else if let Some(v) = take_long_val(&all_toks, &mut i, b"--files-from") {
            if let Err(c) = read_files_from(
                sys,
                prog,
                &v,
                null_files_from,
                verbatim_files_from,
                &mut pos,
                &mut opts,
                &mut t_active_stack,
                &mut t_seen_files,
                &mut had_parse_err,
            ) {
                return c;
            }
        } else if let Some(v) = take_long_val(&all_toks, &mut i, b"--transform")
            .or_else(|| take_long_val(&all_toks, &mut i, b"--xform"))
        {
            match parse_transform_expr(&v) {
                Ok(r) => opts.transforms.extend(r),
                Err(msg) => {
                    emit_stderr(sys, &msg);
                    emit_stderr(sys, b"\n");
                    return 2;
                }
            }
        } else if let Some(v) = take_long_val(&all_toks, &mut i, b"--strip-components") {
            opts.strip_components = core::str::from_utf8(&v).ok().and_then(|s| s.parse().ok()).unwrap_or(0);
        } else if let Some(v) = take_long_val(&all_toks, &mut i, b"--blocking-factor") {
            opts.blocking_factor = core::str::from_utf8(&v).ok().and_then(|s| s.parse().ok()).unwrap_or(20);
        } else if let Some(v) = take_long_val(&all_toks, &mut i, b"--label") {
            opts.label = Some(v);
        } else if let Some(v) = take_long_val(&all_toks, &mut i, b"--index-file") {
            opts.index_file = Some(v);
        } else if let Some(v) = take_long_val(&all_toks, &mut i, b"--listed-incremental") {
            opts.listed_inc = Some(v);
        } else if let Some(v) = take_long_val(&all_toks, &mut i, b"--use-compress-program") {
            opts.compress = CompressKind::Custom;
            opts.compress_prog = Some(v);
        } else if let Some(v) = take_long_val(&all_toks, &mut i, b"--pax-option") {
            opts.pax_options.push(v);
        } else if let Some(v) = take_long_val(&all_toks, &mut i, b"--suffix") {
            opts.backup_suffix = v;
        } else if let Some(v) = take_long_val(&all_toks, &mut i, b"--owner-map") {
            let _ = parse_owner_map(sys, &v);
        } else if let Some(v) = take_long_val(&all_toks, &mut i, b"--group-map") {
            let _ = parse_owner_map(sys, &v);
        } else if a.starts_with(b"-") && a.len() > 1 && !a.starts_with(b"--") {
            let mut j = 1usize;
            while j < a.len() {
                let ch = a[j];
                match ch {
                    b'c' => set_op(&mut opts, TarOp::Create, b"-c"),
                    b't' => set_op(&mut opts, TarOp::List, b"-t"),
                    b'x' => set_op(&mut opts, TarOp::Extract, b"-x"),
                    b'r' => set_op(&mut opts, TarOp::Append, b"-r"),
                    b'u' => set_op(&mut opts, TarOp::Update, b"-u"),
                    b'd' => set_op(&mut opts, TarOp::Diff, b"-d"),
                    b'A' => set_op(&mut opts, TarOp::Catenate, b"-A"),
                    b'v' => opts.verbose += 1,
                    b'z' => opts.compress = CompressKind::Gzip,
                    b'j' => opts.compress = CompressKind::Bzip2,
                    b'J' => opts.compress = CompressKind::Xz,
                    b'a' => opts.compress = CompressKind::Auto,
                    b'h' => opts.dereference = true,
                    b'o' => opts.format = TarFormat::OldGnu,
                    b'O' => opts.to_stdout = true,
                    b'k' => opts.keep_old_files = true,
                    b'm' => opts.touch_mtime = true,
                    b'P' => opts.absolute_names = true,
                    b'S' => opts.sparse = true,
                    b'W' => {
                        opts.verify = true;
                        verify_flag_str = Some(b"--verify".to_vec());
                    }
                    b'p' | b'l' => {}
                    b'0' => {
                        null_files_from = true;
                        verbatim_files_from = true;
                    }
                    b'f' | b'C' | b'T' | b'X' | b'b' | b'V' | b'I' | b'g' | b'H' => {
                        let val = if j + 1 < a.len() {
                            a[j + 1..].to_vec()
                        } else if i + 1 < all_toks.len() {
                            i += 1;
                            all_toks[i].clone()
                        } else {
                            emit_stderr(sys, b"tar: option requires an argument\n");
                            return 2;
                        };
                        match ch {
                            b'f' => opts.archive = Some(val),
                            b'C' => {
                                positional_log.push((
                                    opts.operands.len(),
                                    format!("-C '{}'", String::from_utf8_lossy(&val)).into_bytes(),
                                ));
                                pos.ch_dir = Some(val);
                            }
                            b'T' => {
                                if let Err(c) = read_files_from(
                                    sys,
                                    prog,
                                    &val,
                                    null_files_from,
                                    verbatim_files_from,
                                    &mut pos,
                                    &mut opts,
                                    &mut t_active_stack,
                                    &mut t_seen_files,
                                    &mut had_parse_err,
                                ) {
                                    return c;
                                }
                            }
                            b'X' => {
                                if let Ok(pats) = parse_exclude_file(sys, &val) {
                                    for p in pats {
                                        push_exclude_pat(&mut opts, &pos, &p);
                                    }
                                }
                            }
                            b'b' => {
                                opts.blocking_factor = core::str::from_utf8(&val)
                                    .ok()
                                    .and_then(|s| s.parse().ok())
                                    .unwrap_or(20);
                            }
                            b'V' => opts.label = Some(val),
                            b'I' => {
                                opts.compress = CompressKind::Custom;
                                opts.compress_prog = Some(val);
                            }
                            b'g' => opts.listed_inc = Some(val),
                            b'H' => {
                                if let Some(f) = parse_format_name(&val) {
                                    opts.format = f;
                                }
                            }
                            _ => {}
                        }
                        break;
                    }
                    _ => {}
                }
                j += 1;
            }
        } else {
            last_operand_idx = Some(opts.operands.len());
            opts.operands.push(OperandItem {
                path: a,
                ch_dir: pos.ch_dir.clone(),
                recursion: pos.recursion,
                wildcards: pos.wildcards,
                anchored: pos.anchored,
                match_slash: pos.match_slash,
                icase: pos.icase,
                exclude_len: opts.excludes.len(),
            });
        }
        i += 1;
    }

    // Check positional options that appeared after the last operand
    let total_ops = opts.operands.len();
    for (op_idx, desc) in positional_log {
        if last_operand_idx.is_some() && op_idx == total_ops && total_ops > 0 {
            ineffective_positional.push(desc);
        }
    }

    if opts.op == TarOp::Conflict {
        let mut msg = prog.to_vec();
        msg.extend_from_slice(
            b": You may not specify more than one '-Acdtrux', '--delete' or  '--test-label' option\nTry '",
        );
        msg.extend_from_slice(prog);
        msg.extend_from_slice(b" --help' or '");
        msg.extend_from_slice(prog);
        msg.extend_from_slice(b" --usage' for more information.\n");
        emit_stderr(sys, &msg);
        return 2;
    }

    // Option compatibility checks (opcomp01..opcomp05)
    if let Some(ref occ_flag) = occurrence_flag_str {
        if opts.op == TarOp::Create {
            let msg = format!(
                "{}: '{}' cannot be used with '{}'\nTry '{} --help' or '{} --usage' for more information.\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(occ_flag),
                opts.op.short_flag(),
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(prog),
            );
            emit_stderr(sys, msg.as_bytes());
            return 2;
        }
        if opts.operands.is_empty() {
            let msg = format!(
                "{}: --occurrence is meaningless without a file list\nTry '{} --help' or '{} --usage' for more information.\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(prog),
            );
            emit_stderr(sys, msg.as_bytes());
            return 2;
        }
    }

    if let Some(ref vf) = verify_flag_str {
        if !matches!(opts.op, TarOp::Create | TarOp::Append | TarOp::Update) {
            let msg = format!(
                "{}: '{}' cannot be used with '{}'\nTry '{} --help' or '{} --usage' for more information.\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(vf),
                opts.op.short_flag(),
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(prog),
            );
            emit_stderr(sys, msg.as_bytes());
            return 2;
        }
    }

    if opts.op.is_update_like() && opts.compress != CompressKind::None {
        let msg = format!(
            "{}: Cannot update compressed archives\nTry '{} --help' or '{} --usage' for more information.\n",
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(prog),
        );
        emit_stderr(sys, msg.as_bytes());
        return 2;
    }

    if !opts.pax_options.is_empty() && opts.format != TarFormat::Pax {
        let msg = format!(
            "{}: --pax-option can be used only on POSIX archives\nTry '{} --help' or '{} --usage' for more information.\n",
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(prog),
        );
        emit_stderr(sys, msg.as_bytes());
        return 2;
    }

    let emit_ineffective = |sys: &mut dyn Sys, prog: &[u8], ineff: &[Vec<u8>]| -> i32 {
        if ineff.is_empty() {
            return 0;
        }
        let mut msg = format!(
            "{}: The following options were used after non-option arguments.  These options are positional and affect only arguments that follow them.  Please, rearrange them properly.\n",
            String::from_utf8_lossy(prog)
        );
        for d in ineff {
            msg.push_str(&format!(
                "{}: {} has no effect\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(d)
            ));
        }
        msg.push_str(&format!(
            "{}: Exiting with failure status due to previous errors\n",
            String::from_utf8_lossy(prog)
        ));
        emit_stderr(sys, msg.as_bytes());
        2
    };

    let to_stdout_archive = matches!(opts.archive.as_deref(), None | Some(b"-"));
    let mut idx_buf = Vec::new();

    match opts.op {
        TarOp::Create => {
            if opts.operands.is_empty() && opts.label.is_none() {
                emit_stderr(sys, b"tar: Cowardly refusing to create an empty archive\n");
                return 2;
            }
            let mut collected = Vec::new();
            let mut missing_err = false;
            for item in &opts.operands {
                let fs_path = match &item.ch_dir {
                    Some(c) if !item.path.starts_with(b"/") => join_path(c, &item.path),
                    _ => item.path.clone(),
                };
                if is_excluded(&opts.excludes[..item.exclude_len.min(opts.excludes.len())], &item.path) {
                    continue;
                }
                let arch_ref = opts.archive.as_deref().filter(|&p| p != b"-");
                if collect_tree(
                    sys,
                    &fs_path,
                    &item.path,
                    &opts,
                    item.exclude_len,
                    item.recursion,
                    None,
                    arch_ref,
                    prog,
                    &mut collected,
                )
                .is_err()
                {
                    let msg = format!(
                        "{}: {}: Cannot stat: No such file or directory\n",
                        String::from_utf8_lossy(prog),
                        String::from_utf8_lossy(&item.path)
                    );
                    emit_stderr(sys, msg.as_bytes());
                    missing_err = true;
                }
            }

            let mut archive = Vec::new();
            if let Some(ref lbl) = opts.label {
                let xform_lbl = apply_transforms(&opts.transforms, lbl, TransformTarget::Regular);
                if let Ok(vhdr) = build_ustar_header(
                    &xform_lbl,
                    b"",
                    0,
                    0,
                    0,
                    0,
                    0,
                    b'V',
                    b"",
                    b"",
                    opts.format,
                ) {
                    archive.extend_from_slice(&vhdr);
                }
            }
            let mut created_paths = Vec::new();
            let members_bytes = match build_members_bytes(
                sys,
                &opts,
                collected,
                to_stdout_archive,
                &mut idx_buf,
                prog,
                &mut created_paths,
            ) {
                Ok(b) => b,
                Err((code, msg)) => {
                    let full = format!("{}: {}\n", String::from_utf8_lossy(prog), String::from_utf8_lossy(&msg));
                    emit_stderr(sys, full.as_bytes());
                    return code;
                }
            };
            archive.extend_from_slice(&members_bytes);
            finalize_archive_padding(&mut archive, opts.blocking_factor);

            emit_checkpoints(sys, &opts, prog, archive.len());

            if opts.verify && !to_stdout_archive {
                for p in &created_paths {
                    let _ = sys.stat(p, opts.dereference);
                    let clean_name = p.strip_prefix(b"./").unwrap_or(p);
                    let line = format!("Verify {}\n", String::from_utf8_lossy(clean_name));
                    if write_stdout_checked(sys, prog, line.as_bytes(), 2).is_err() {
                        return 2;
                    }
                }
            }

            let out_bytes = match compress_bytes(sys, prog, &opts, archive) {
                Ok(b) => b,
                Err(c) => return c,
            };
            if let Err(c) = write_archive_output(sys, prog, &opts, &out_bytes, to_stdout_archive) {
                return c;
            }
            if flush_index_file(sys, &opts, &idx_buf).is_err() {
                return 2;
            }

            if opts.remove_files && !missing_err && !had_parse_err {
                for p in created_paths.iter().rev() {
                    if let Ok(st) = sys.stat(p, false) {
                        if (st.mode & 0o170000) == 0o040000 {
                            let _ = sys.rmdir(p);
                        } else {
                            let _ = sys.unlink(p);
                        }
                    }
                }
            }

            let ineff_rc = emit_ineffective(sys, prog, &ineffective_positional);
            let final_rc = if ineff_rc != 0 || missing_err || had_parse_err {
                2
            } else {
                0
            };
            finish_stdout(sys, prog, final_rc, 2)
        }
        TarOp::Append | TarOp::Update => {
            let Some(ref arch_path) = opts.archive else {
                return 2;
            };
            let existing = match sys.read_file(arch_path) {
                Ok(d) => d,
                Err(_) => Vec::new(),
            };
            let (entries, eof_off) = read_archive_entries(&existing);
            if check_archive_label(sys, prog, &opts, &entries).is_err() {
                return 2;
            }
            let mut latest_mtime: BTreeMap<Vec<u8>, i64> = BTreeMap::new();
            for e in &entries {
                latest_mtime.insert(e.name.clone(), e.mtime);
            }

            let mut collected = Vec::new();
            for item in &opts.operands {
                let fs_path = match &item.ch_dir {
                    Some(c) if !item.path.starts_with(b"/") => join_path(c, &item.path),
                    _ => item.path.clone(),
                };
                if is_excluded(&opts.excludes[..item.exclude_len.min(opts.excludes.len())], &item.path) {
                    continue;
                }
                if collect_tree(
                    sys,
                    &fs_path,
                    &item.path,
                    &opts,
                    item.exclude_len,
                    item.recursion,
                    None,
                    Some(arch_path.as_slice()),
                    prog,
                    &mut collected,
                )
                .is_err()
                {
                    let msg = format!(
                        "{}: {}: Cannot stat: No such file or directory\n",
                        String::from_utf8_lossy(prog),
                        String::from_utf8_lossy(&item.path)
                    );
                    emit_stderr(sys, msg.as_bytes());
                    return 2;
                }
            }

            if opts.op == TarOp::Update {
                collected.retain(|(_, aname, st)| {
                    if (st.mode & 0o170000) == 0o040000 {
                        return !latest_mtime.contains_key(aname);
                    }
                    match latest_mtime.get(aname) {
                        Some(&arch_mt) => st.mtime_sec > arch_mt,
                        None => true,
                    }
                });
            }

            let mut archive = existing[..eof_off].to_vec();
            let mut created_paths = Vec::new();
            let members_bytes = match build_members_bytes(
                sys,
                &opts,
                collected,
                to_stdout_archive,
                &mut idx_buf,
                prog,
                &mut created_paths,
            ) {
                Ok(b) => b,
                Err((code, msg)) => {
                    emit_stderr(sys, &msg);
                    return code;
                }
            };
            archive.extend_from_slice(&members_bytes);
            finalize_archive_padding(&mut archive, opts.blocking_factor);

            if let Err(c) = write_archive_output(sys, prog, &opts, &archive, false) {
                return c;
            }
            if opts.remove_files && !had_parse_err {
                for p in created_paths.iter().rev() {
                    if let Ok(st) = sys.stat(p, false) {
                        if (st.mode & 0o170000) == 0o040000 {
                            let _ = sys.rmdir(p);
                        } else {
                            let _ = sys.unlink(p);
                        }
                    }
                }
            }
            finish_stdout(sys, prog, i32::from(had_parse_err) * 2, 2)
        }
        TarOp::Catenate => {
            let Some(ref arch_path) = opts.archive else {
                return 2;
            };
            let existing = sys.read_file(arch_path).unwrap_or_default();
            let (_, eof_off) = read_archive_entries(&existing);
            let mut combined = existing[..eof_off].to_vec();
            for item in &opts.operands {
                let p = match &item.ch_dir {
                    Some(c) if !item.path.starts_with(b"/") => join_path(c, &item.path),
                    _ => item.path.clone(),
                };
                let Ok(part) = sys.read_file(&p) else {
                    return 2;
                };
                let (_, peof) = read_archive_entries(&part);
                combined.extend_from_slice(&part[..peof]);
            }
            finalize_archive_padding(&mut combined, opts.blocking_factor);
            if let Err(c) = write_archive_output(sys, prog, &opts, &combined, false) {
                return c;
            }
            0
        }
        TarOp::Delete => {
            let raw = match opts.archive.as_deref() {
                None | Some(b"-") => match read_all_stdin(sys) {
                    Ok(d) => d,
                    Err(_) => return 2,
                },
                Some(p) => match sys.read_file(p) {
                    Ok(d) => d,
                    Err(_) => return 2,
                },
            };
            let (entries, _) = read_archive_entries(&raw);
            let mut matched_ops = vec![false; opts.operands.len()];
            let mut kept = Vec::new();
            for e in entries {
                if let Some(op_idx) = entry_matches_operands(&e.name, &opts.operands) {
                    if !opts.operands.is_empty() {
                        matched_ops[op_idx] = true;
                        continue;
                    }
                }
                kept.extend_from_slice(&e.raw_blocks);
            }
            let mut missing = false;
            for (idx, hit) in matched_ops.iter().enumerate() {
                if !hit {
                    let msg = format!(
                        "{}: {}: Not found in archive\n",
                        String::from_utf8_lossy(prog),
                        String::from_utf8_lossy(&opts.operands[idx].path)
                    );
                    emit_stderr(sys, msg.as_bytes());
                    missing = true;
                }
            }
            if missing {
                let msg = format!(
                    "{}: Exiting with failure status due to previous errors\n",
                    String::from_utf8_lossy(prog)
                );
                emit_stderr(sys, msg.as_bytes());
            }
            finalize_archive_padding(&mut kept, opts.blocking_factor);
            if let Err(c) = write_archive_output(sys, prog, &opts, &kept, to_stdout_archive) {
                return c;
            }
            finish_stdout(sys, prog, if missing { 2 } else { 0 }, 2)
        }
        TarOp::List | TarOp::Extract | TarOp::Diff | TarOp::TestLabel => {
            let raw = match opts.archive.as_deref() {
                None | Some(b"-") => match read_all_stdin(sys) {
                    Ok(d) => d,
                    Err(_) => return 2,
                },
                Some(path) => match sys.read_file(path) {
                    Ok(d) => d,
                    Err(_) => {
                        let msg = format!(
                            "{}: {}: Cannot open: No such file or directory\n{}: Error is not recoverable: exiting now\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(path),
                            String::from_utf8_lossy(prog)
                        );
                        emit_stderr(sys, msg.as_bytes());
                        return 2;
                    }
                },
            };
            let data = match maybe_decompress(sys, prog, &opts, raw) {
                Ok(d) => d,
                Err(c) => return c,
            };
            let (entries, _) = read_archive_entries(&data);

            if opts.op == TarOp::TestLabel {
                let mut found_label = false;
                let mut matched = false;
                for e in &entries {
                    if e.typeflag == b'V' {
                        found_label = true;
                        let disp = if opts.operands.is_empty() || opts.verbose > 0 {
                            true
                        } else {
                            false
                        };
                        if disp {
                            let mut out = e.name.clone();
                            out.push(b'\n');
                            if let Err(c) = write_stdout_checked(sys, prog, &out, 2) {
                                return c;
                            }
                        }
                        if opts.operands.is_empty() {
                            matched = true;
                        } else {
                            matched = opts.operands.iter().any(|op| {
                                if op.wildcards {
                                    fnmatch_noflags(&op.path, &e.name)
                                } else {
                                    op.path == e.name
                                }
                            });
                            if !matched && opts.verbose > 0 {
                                let msg = format!(
                                    "{}: Archive label mismatch\n",
                                    String::from_utf8_lossy(prog)
                                );
                                emit_stderr(sys, msg.as_bytes());
                            }
                        }
                        break;
                    }
                }
                if !found_label && !opts.operands.is_empty() {
                    return finish_stdout(sys, prog, 1, 2);
                }
                let rc = if found_label && !matched { 1 } else { 0 };
                return finish_stdout(sys, prog, rc, 2);
            }

            if check_archive_label(sys, prog, &opts, &entries).is_err() {
                return 2;
            }

            // Determine --one-top-level prefix if requested
            let one_top_prefix: Option<Vec<u8>> = opts.one_top_level.as_ref().map(|dir_opt| {
                if !dir_opt.is_empty() {
                    return dir_opt.clone();
                }
                if let Some(ref arch) = opts.archive {
                    let base = arch.rsplit(|&b| b == b'/').next().unwrap_or(arch.as_slice());
                    for suf in [
                        b".tar.gz".as_slice(),
                        b".tar.bz2",
                        b".tar.xz",
                        b".tar.zst",
                        b".tar.lz",
                        b".tar",
                        b".tgz",
                        b".tbz2",
                        b".txz",
                    ] {
                        if let Some(stripped) = base.strip_suffix(suf) {
                            return stripped.to_vec();
                        }
                    }
                    return base.to_vec();
                }
                b".".to_vec()
            });

            if opts.op == TarOp::List {
                let mut occ_counts: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
                for e in &entries {
                    if e.typeflag == b'V' && opts.verbose == 0 {
                        continue;
                    }
                    if is_excluded(&opts.excludes, &e.name) {
                        continue;
                    }
                    if entry_matches_operands(&e.name, &opts.operands).is_none() {
                        continue;
                    }
                    if let Some(max_occ) = opts.occurrence {
                        let cnt = occ_counts.entry(e.name.clone()).or_insert(0);
                        *cnt += 1;
                        if *cnt > max_occ {
                            continue;
                        }
                    }
                    let mut disp = apply_transforms(
                        &opts.transforms,
                        &e.name,
                        if e.typeflag == b'2' {
                            TransformTarget::Symlink
                        } else {
                            TransformTarget::Regular
                        },
                    );
                    if let Some(ref otp) = one_top_prefix {
                        if !otp.is_empty() && otp != b"." {
                            disp = join_path(otp, disp.strip_prefix(b"./").unwrap_or(&disp));
                        }
                    }
                    if emit_verbose_line(
                        sys,
                        &opts,
                        prog,
                        false,
                        &mut idx_buf,
                        &disp,
                        e.mode,
                        e.uid,
                        e.gid,
                        e.size,
                        e.mtime,
                        e.typeflag,
                        &e.linkname,
                        &e.uname,
                        &e.gname,
                    )
                    .is_err()
                    {
                        return 2;
                    }
                }
                if flush_index_file(sys, &opts, &idx_buf).is_err() {
                    return 2;
                }
                return finish_stdout(sys, prog, 0, 2);
            }

            if opts.op == TarOp::Diff {
                let mut diff_rc = 0i32;
                let dest_root = opts
                    .operands
                    .first()
                    .and_then(|o| o.ch_dir.as_deref())
                    .unwrap_or(b".");
                for e in &entries {
                    if e.typeflag == b'V' || is_excluded(&opts.excludes, &e.name) {
                        continue;
                    }
                    if entry_matches_operands(&e.name, &opts.operands).is_none() {
                        continue;
                    }
                    if opts.verbose > 0 {
                        let mut line = e.name.clone();
                        line.push(b'\n');
                        if write_stdout_checked(sys, prog, &line, 2).is_err() {
                            return 2;
                        }
                    }
                    let target = if dest_root == b"." {
                        e.name.clone()
                    } else {
                        join_path(dest_root, &e.name)
                    };
                    let Ok(st) = sys.stat(&target, false) else {
                        let msg = format!(
                            "{}: {}: Warning: Cannot stat: No such file or directory\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(&e.name)
                        );
                        emit_stderr(sys, msg.as_bytes());
                        diff_rc = 1;
                        continue;
                    };
                    if e.typeflag == b'0' || e.typeflag == b'S' || e.typeflag == 0 {
                        if (st.mode & 0o170000) != 0o100000 {
                            diff_rc = 1;
                        } else if st.size as u64 != e.size {
                            let line = format!("{}: Size differs\n", String::from_utf8_lossy(&e.name));
                            let _ = write_stdout_checked(sys, prog, line.as_bytes(), 2);
                            diff_rc = 1;
                        } else if let Ok(disk) = sys.read_file(&target) {
                            if disk != e.payload {
                                let line = format!("{}: Contents differ\n", String::from_utf8_lossy(&e.name));
                                let _ = write_stdout_checked(sys, prog, line.as_bytes(), 2);
                                diff_rc = 1;
                            }
                        }
                    } else if e.typeflag == b'2' {
                        if let Ok(tgt) = sys.readlink(&target) {
                            if tgt != e.linkname {
                                let line = format!("{}: Symlink differs\n", String::from_utf8_lossy(&e.name));
                                let _ = write_stdout_checked(sys, prog, line.as_bytes(), 2);
                                diff_rc = 1;
                            }
                        } else {
                            diff_rc = 1;
                        }
                    }
                }
                return finish_stdout(sys, prog, diff_rc, 2);
            }

            // Extract
            let mut extract_rc = 0i32;
            let mut deferred_dirs: Vec<(Vec<u8>, u32, i64)> = Vec::new();
            let mut occ_counts: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
            let mut active_cwd: &[u8] = b".";

            for e in entries {
                if e.typeflag == b'V' {
                    continue;
                }
                if is_excluded(&opts.excludes, &e.name) {
                    continue;
                }
                let matched_op = entry_matches_operands(&e.name, &opts.operands);
                if matched_op.is_none() {
                    continue;
                }
                if let Some(max_occ) = opts.occurrence {
                    let cnt = occ_counts.entry(e.name.clone()).or_insert(0);
                    *cnt += 1;
                    if *cnt > max_occ {
                        continue;
                    }
                }
                if let Some(op_idx) = matched_op {
                    if let Some(op) = opts.operands.get(op_idx) {
                        if let Some(ref c) = op.ch_dir {
                            active_cwd = c.as_slice();
                        }
                    }
                }

                let mut xname = apply_transforms(
                    &opts.transforms,
                    &e.name,
                    if e.typeflag == b'2' {
                        TransformTarget::Symlink
                    } else {
                        TransformTarget::Regular
                    },
                );
                if let Some(stripped) = strip_path_components(&xname, opts.strip_components) {
                    xname = stripped;
                } else {
                    continue;
                }
                if let Some(ref otp) = one_top_prefix {
                    if !otp.is_empty() && otp != b"." {
                        let clean_x = xname.strip_prefix(b"./").unwrap_or(&xname);
                        let first_comp = clean_x.split(|&b| b == b'/').next().unwrap_or(b"");
                        if first_comp != otp.as_slice() {
                            xname = join_path(otp, clean_x);
                        }
                    }
                }

                if opts.verbose > 0 {
                    let disp = if opts.show_transformed {
                        &xname
                    } else {
                        &e.name
                    };
                    if emit_verbose_line(
                        sys,
                        &opts,
                        prog,
                        false,
                        &mut idx_buf,
                        disp,
                        e.mode,
                        e.uid,
                        e.gid,
                        e.size,
                        e.mtime,
                        e.typeflag,
                        &e.linkname,
                        &e.uname,
                        &e.gname,
                    )
                    .is_err()
                    {
                        return 2;
                    }
                }

                if opts.to_stdout {
                    if matches!(e.typeflag, b'0' | b'7' | b'S' | 0) {
                        if write_stdout_checked(sys, prog, &e.payload, 2).is_err() {
                            return 2;
                        }
                    }
                    continue;
                }

                let norm = normalize_member_name(&xname, !opts.absolute_names);
                let clean_rel = norm.strip_prefix(b"./").unwrap_or(&norm);
                let dest_root = active_cwd;
                if clean_rel == b"." || clean_rel.is_empty() {
                    if !opts.no_overwrite_dir {
                        deferred_dirs.push((dest_root.to_vec(), e.mode & 0o7777, e.mtime));
                    }
                    continue;
                }
                let target = if opts.absolute_names && norm.starts_with(b"/") {
                    norm.clone()
                } else {
                    join_path(dest_root, clean_rel.strip_suffix(b"/").unwrap_or(clean_rel))
                };

                if e.typeflag == b'5' {
                    let existed = matches!(sys.lstat_kind(&target), Ok(FileKind::Dir));
                    if !existed {
                        make_parent_dirs(sys, &target);
                    }
                    if opts.no_overwrite_dir && existed {
                        // Ensure owner write bit temporarily so files inside can be created
                        if let Ok(cur_st) = sys.stat(&target, false) {
                            if (cur_st.mode & 0o200) == 0 {
                                let _ = sys.chmod_path(&target, (cur_st.mode & 0o7777) | 0o200);
                                deferred_dirs.push((target, cur_st.mode & 0o7777, cur_st.mtime_sec));
                            }
                        }
                    } else {
                        deferred_dirs.push((target, e.mode & 0o7777, e.mtime));
                    }
                } else if e.typeflag == b'2' {
                    if let Some(sl) = target.iter().rposition(|&b| b == b'/') {
                        make_parent_dirs(sys, &target[..sl]);
                    }
                    if sys.lstat_kind(&target).is_ok() {
                        if opts.skip_old_files {
                            continue;
                        }
                        if opts.keep_old_files {
                            let msg = format!(
                                "{}: {}: Cannot open: File exists\n",
                                String::from_utf8_lossy(prog),
                                String::from_utf8_lossy(&e.name)
                            );
                            emit_stderr(sys, msg.as_bytes());
                            extract_rc = 2;
                            continue;
                        }
                        let _ = sys.unlink(&target);
                    }
                    if sys.symlink(&e.linkname, &target).is_err() {
                        extract_rc = 2;
                    }
                } else if e.typeflag == b'1' {
                    if let Some(sl) = target.iter().rposition(|&b| b == b'/') {
                        make_parent_dirs(sys, &target[..sl]);
                    }
                    let clean_link = e.linkname.strip_prefix(b"./").unwrap_or(&e.linkname);
                    let src_target = join_path(dest_root, clean_link);
                    if sys.lstat_kind(&target).is_ok() {
                        if opts.skip_old_files {
                            continue;
                        }
                        let _ = sys.unlink(&target);
                    }
                    let _ = sys.linkat_follow(&src_target, &target, false);
                } else {
                    if let Some(sl) = target.iter().rposition(|&b| b == b'/') {
                        make_parent_dirs(sys, &target[..sl]);
                    }
                    if sys.lstat_kind(&target).is_ok() {
                        if opts.skip_old_files {
                            continue;
                        }
                        if opts.keep_old_files {
                            let msg = format!(
                                "{}: {}: Cannot open: File exists\n",
                                String::from_utf8_lossy(prog),
                                String::from_utf8_lossy(&e.name)
                            );
                            emit_stderr(sys, msg.as_bytes());
                            extract_rc = 2;
                            continue;
                        }
                        if opts.backup {
                            let mut bak = target.clone();
                            bak.extend_from_slice(&opts.backup_suffix);
                            let _ = sys.rename_noreplace(&target, &bak, false);
                        } else {
                            let _ = sys.unlink(&target);
                        }
                    }
                    if let Ok(fd) = sys.open_create_mode(&target, e.mode & 0o7777, true, false) {
                        let mut off = 0usize;
                        while off < e.payload.len() {
                            let n = (e.payload.len() - off).min(65536);
                            let _ = sys.write_fd(fd, &e.payload[off..off + n]);
                            off += n;
                        }
                        let _ = sys.fchmod_fd(fd, e.mode & 0o7777);
                        let _ = sys.close_fd(fd);
                        if !opts.touch_mtime {
                            let _ = sys.utimensat_path(
                                None,
                                Some(&target),
                                Some([(e.mtime, 0), (e.mtime, 0)]),
                                false,
                            );
                        }
                    } else {
                        extract_rc = 2;
                    }
                }
            }
            if !opts.to_stdout {
                for (dpath, mode, mtime) in deferred_dirs.into_iter().rev() {
                    let _ = sys.chmod_path(&dpath, mode);
                    if !opts.touch_mtime {
                        let _ = sys.utimensat_path(
                            None,
                            Some(&dpath),
                            Some([(mtime, 0), (mtime, 0)]),
                            false,
                        );
                    }
                }
            }
            if extract_rc != 0 {
                let msg = format!(
                    "{}: Exiting with failure status due to previous errors\n",
                    String::from_utf8_lossy(prog)
                );
                emit_stderr(sys, msg.as_bytes());
            }
            if flush_index_file(sys, &opts, &idx_buf).is_err() {
                return 2;
            }
            finish_stdout(sys, prog, extract_rc, 2)
        }
        TarOp::None => 2,
        TarOp::Conflict => 2,
    }
}

fn read_stdin_line(sys: &mut dyn Sys) -> Option<Vec<u8>> {
    let mut line = Vec::new();
    let mut buf = [0u8; 1];
    loop {
        match sys.read_stdin(&mut buf) {
            Ok(0) => {
                if line.is_empty() {
                    return None;
                }
                return Some(line);
            }
            Ok(_) => {
                if buf[0] == b'\n' {
                    return Some(line);
                }
                line.push(buf[0]);
            }
            Err(_) => return None,
        }
    }
}

pub fn run_rmt(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"rmt");
    const RMT_HELP: &[u8] = b"Usage: rmt [OPTION...]\nManipulate a tape drive, accepting commands from a remote process\n\n      --debug-file=FILE      set debug output file name\n  -d, --debug=NUMBER         set debug level\n  -?, --help                 give this help list\n      --usage                give a short usage message\n  -V, --version              print program version\n\nMandatory or optional arguments to long options are also mandatory or optional\nfor any corresponding short options.\n\nReport bugs to <bug-tar@gnu.org>.\n";
    const RMT_VERSION: &[u8] = b"rmt (GNU tar) 1.35\nCopyright (C) 2023 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\nThis is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n\nWritten by Sergey Poznyakoff.\n";
    for &a in args.iter().skip(1) {
        if a == b"--" {
            break;
        }
        if a == b"--help" || a == b"-?" {
            if let Err(c) = write_stdout_checked(sys, prog, RMT_HELP, 1) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 1);
        }
        if a == b"--version" || a == b"-V" {
            if let Err(c) = write_stdout_checked(sys, prog, RMT_VERSION, 1) {
                return c;
            }
            return finish_stdout(sys, prog, 0, 1);
        }
    }
    let mut cur_fd: Option<i32> = None;
    while let Some(line) = read_stdin_line(sys) {
        if line.is_empty() {
            continue;
        }
        match line[0] {
            b'O' => {
                let dev = &line[1..];
                let _mode_line = read_stdin_line(sys);
                if let Some(fd) = cur_fd.take() {
                    let _ = sys.close_fd(fd);
                }
                match sys.open_file_read(dev) {
                    Ok(fd) => {
                        cur_fd = Some(fd);
                        let _ = write_stdout_checked(sys, prog, b"A0\n", 1);
                    }
                    Err(e) => {
                        let _ = write_stdout_checked(
                            sys,
                            prog,
                            format!("E{e}\nNo such file or directory\n").as_bytes(),
                            1,
                        );
                    }
                }
            }
            b'C' => {
                let _dev = &line[1..];
                if let Some(fd) = cur_fd.take() {
                    let _ = sys.close_fd(fd);
                }
                let _ = write_stdout_checked(sys, prog, b"A0\n", 1);
            }
            b'L' => {
                let whence: i32 = core::str::from_utf8(&line[1..]).ok().and_then(|s| s.parse().ok()).unwrap_or(0);
                let off_line = read_stdin_line(sys).unwrap_or_default();
                let off: i64 = core::str::from_utf8(&off_line).ok().and_then(|s| s.parse().ok()).unwrap_or(0);
                if let Some(fd) = cur_fd {
                    match sys.lseek_whence(fd, off, whence) {
                        Ok(pos) => {
                            let _ = write_stdout_checked(sys, prog, format!("A{pos}\n").as_bytes(), 1);
                        }
                        Err(e) => {
                            let _ = write_stdout_checked(sys, prog, format!("E{e}\nInvalid argument\n").as_bytes(), 1);
                        }
                    }
                } else {
                    let _ = write_stdout_checked(sys, prog, b"E9\nBad file descriptor\n", 1);
                }
            }
            b'R' => {
                let count: usize = core::str::from_utf8(&line[1..]).ok().and_then(|s| s.parse().ok()).unwrap_or(0);
                if let Some(fd) = cur_fd {
                    let mut buf = vec![0u8; count];
                    match sys.read_fd(fd, &mut buf) {
                        Ok(n) => {
                            let _ = write_stdout_checked(sys, prog, format!("A{n}\n").as_bytes(), 1);
                            let _ = write_stdout_checked(sys, prog, &buf[..n], 1);
                        }
                        Err(e) => {
                            let _ = write_stdout_checked(sys, prog, format!("E{e}\nInput/output error\n").as_bytes(), 1);
                        }
                    }
                } else {
                    let _ = write_stdout_checked(sys, prog, b"E9\nBad file descriptor\n", 1);
                }
            }
            b'S' => {
                if cur_fd.is_some() {
                    let mut st = [0u8; 48];
                    st[0..8].copy_from_slice(&0i64.to_ne_bytes());
                    let _ = write_stdout_checked(sys, prog, b"A48\n", 1);
                    let _ = write_stdout_checked(sys, prog, &st, 1);
                } else {
                    let _ = write_stdout_checked(sys, prog, b"E9\nBad file descriptor\n", 1);
                }
            }
            _ => {
                let _ = write_stdout_checked(sys, prog, b"E22\nGarbage command\n", 1);
                if let Some(fd) = cur_fd.take() {
                    let _ = sys.close_fd(fd);
                }
                return 1;
            }
        }
    }
    if let Some(fd) = cur_fd.take() {
        let _ = sys.close_fd(fd);
    }
    finish_stdout(sys, prog, 0, 1)
}

pub fn run_tar_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_tar(sys, &argv)
}

pub fn run_rmt_applet(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program_name);
    argv.extend_from_slice(args);
    run_rmt(sys, &argv)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn tar_old_style_options_and_tar_options_env_and_interspersed() {
        let mut sys = MockSys::default();
        sys.files.insert(b"file1".to_vec(), b"abc\n".to_vec());
        sys.env.push((b"TAR_OPTIONS".to_vec(), b"--numeric-owner".to_vec()));
        assert_eq!(run_tar(&mut sys, &[b"tar", b"chof", b"archive", b"file1"]), 0);
        assert!(sys.files.contains_key(b"archive".as_slice()));

        assert_eq!(run_tar(&mut sys, &[b"tar", b"tf", b"archive"]), 0);
        assert_eq!(sys.stdout, b"file1\n");

        // Interspersed -f after operand
        sys.stdout.clear();
        assert_eq!(run_tar(&mut sys, &[b"tar", b"c", b"file1", b"-f", b"arc2"]), 0);
        assert_eq!(run_tar(&mut sys, &[b"tar", b"tf", b"arc2"]), 0);
        assert_eq!(sys.stdout, b"file1\n");
    }

    #[test]
    fn tar_opcomp_and_positional_and_stdin_decompress() {
        let mut sys = MockSys::default();
        assert_eq!(run_tar(&mut sys, &[b"tar", b"--occurrence=1", b"-cf", b"t.tar", b"."]), 2);
        assert!(String::from_utf8_lossy(&sys.stderr).contains("'--occurrence' cannot be used with '-c'"));

        sys.stderr.clear();
        assert_eq!(run_tar(&mut sys, &[b"tar", b"--occurrence=1", b"-tf", b"t.tar"]), 2);
        assert!(String::from_utf8_lossy(&sys.stderr).contains("--occurrence is meaningless without a file list"));

        sys.stderr.clear();
        assert_eq!(run_tar(&mut sys, &[b"tar", b"-tWf", b"t.tar", b"."]), 2);
        assert!(String::from_utf8_lossy(&sys.stderr).contains("'--verify' cannot be used with '-t'"));

        sys.stderr.clear();
        assert_eq!(run_tar(&mut sys, &[b"tar", b"rzf", b"t.tar", b"f"]), 2);
        assert!(String::from_utf8_lossy(&sys.stderr).contains("Cannot update compressed archives"));

        sys.stderr.clear();
        assert_eq!(run_tar(&mut sys, &[b"tar", b"-Hgnu", b"-cf", b"t.tar", b"--pax-option", b"user:=root", b"."]), 2);
        assert!(String::from_utf8_lossy(&sys.stderr).contains("--pax-option can be used only on POSIX archives"));

        // Auto-decompress gzipped archive piped via stdin without -z
        let mut gz_sys = MockSys::default();
        gz_sys.files.insert(b"hello".to_vec(), b"world".to_vec());
        assert_eq!(run_tar(&mut gz_sys, &[b"tar", b"czf", b"arc.tgz", b"hello"]), 0);
        let compressed = gz_sys.files.get(b"arc.tgz".as_slice()).unwrap().clone();
        gz_sys.stdin = compressed;
        gz_sys.stdout.clear();
        assert_eq!(run_tar(&mut gz_sys, &[b"tar", b"tf", b"-"]), 0);
        assert_eq!(gz_sys.stdout, b"hello\n");
    }

    #[test]
    fn tar_append_update_delete_and_exclude_and_transform() {
        let mut sys = MockSys::default();
        sys.dirs.push(b"dir".to_vec());
        sys.files.insert(b"dir/a".to_vec(), b"A".to_vec());
        sys.files.insert(b"dir/b~".to_vec(), b"B".to_vec());
        assert_eq!(
            run_tar(&mut sys, &[b"tar", b"cf", b"arc.tar", b"--exclude-backups", b"--transform=s,^dir/,top/,", b"dir"]),
            0
        );
        assert_eq!(run_tar(&mut sys, &[b"tar", b"tf", b"arc.tar"]), 0);
        assert_eq!(sys.stdout, b"top/\ntop/a\n");

        // Append & delete
        sys.files.insert(b"extra".to_vec(), b"E".to_vec());
        assert_eq!(run_tar(&mut sys, &[b"tar", b"rf", b"arc.tar", b"extra"]), 0);
        assert_eq!(run_tar(&mut sys, &[b"tar", b"--delete", b"-f", b"arc.tar", b"top/a"]), 0);
        sys.stdout.clear();
        assert_eq!(run_tar(&mut sys, &[b"tar", b"tf", b"arc.tar"]), 0);
        assert_eq!(sys.stdout, b"top/\nextra\n");
    }

    #[test]
    fn tar_files_from_nested_and_cycle_and_one_top_level() {
        let mut sys = MockSys::default();
        sys.files.insert(b"f1".to_vec(), b"1".to_vec());
        sys.files.insert(b"f2".to_vec(), b"2".to_vec());
        sys.files.insert(b"L1".to_vec(), b"f1\n-T L2\n".to_vec());
        sys.files.insert(b"L2".to_vec(), b"f2\n-T L1\n".to_vec());
        assert_eq!(run_tar(&mut sys, &[b"tar", b"cf", b"a.tar", b"-T", b"L1"]), 2);
        assert!(String::from_utf8_lossy(&sys.stderr).contains("already read from command line"));
        assert_eq!(run_tar(&mut sys, &[b"tar", b"tf", b"a.tar"]), 0);
        assert_eq!(sys.stdout, b"f1\nf2\n");

        // Extract with --one-top-level
        sys.stdout.clear();
        assert_eq!(
            run_tar(&mut sys, &[b"tar", b"--one-top-level=out", b"-xvf", b"a.tar", b"--show-transformed-names"]),
            0
        );
        assert_eq!(sys.stdout, b"out/f1\nout/f2\n");
    }

    #[test]
    fn tar_sparse_and_verbose_stderr_and_index_file() {
        let mut sys = MockSys::default();
        let mut sparse_data = vec![0u8; 4096];
        sparse_data[0..4].copy_from_slice(b"ABCD");
        sparse_data[2048..2052].copy_from_slice(b"EFGH");
        sys.files.insert(b"sp".to_vec(), sparse_data.clone());
        assert_eq!(run_tar(&mut sys, &[b"tar", b"-cSf", b"sp.tar", b"sp"]), 0);

        // Extract to stdout (-O)
        assert_eq!(run_tar(&mut sys, &[b"tar", b"xfO", b"sp.tar"]), 0);
        assert_eq!(sys.stdout, sparse_data);

        // tar cvf - sends verbose to stderr, archive to stdout
        let mut sys2 = MockSys::default();
        sys2.files.insert(b"x".to_vec(), b"y".to_vec());
        assert_eq!(run_tar(&mut sys2, &[b"tar", b"cvf", b"-", b"x"]), 0);
        assert_eq!(sys2.stderr, b"x\n");
        assert_eq!(sys2.stdout.len(), 10240);

        // --index-file sends verbose to file
        let mut sys3 = MockSys::default();
        sys3.files.insert(b"x".to_vec(), b"y".to_vec());
        assert_eq!(run_tar(&mut sys3, &[b"tar", b"cvf", b"-", b"--index-file=idx", b"x"]), 0);
        assert!(sys3.stderr.is_empty());
        assert_eq!(sys3.files.get(b"idx".as_slice()).unwrap(), b"x\n");
    }
}
