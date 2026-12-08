// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::acl_xattr::{
    decode_posix_acl_xattr, encode_posix_acl_xattr, format_acl_any_text, is_minimal_acl,
    mode_with_acl, parse_acl_from_text,
};
use rustbox_core::archive_net_awk::ustar_pad_blocks;
use rustbox_core::diag::append_strerror;
use rustbox_core::fnmatch_glob::{fnmatch_noflags, fnmatch_opts};
use rustbox_core::mode::{ModeChange, mode_adjust, mode_compile};
use rustbox_core::passwd::{
    lookup_group_by_gid, lookup_group_by_name, lookup_passwd_by_name, lookup_uid_in_passwd,
};
use rustbox_core::quote::{QuotingStyle, parse_quoting_style, quote_with_style};
use rustbox_core::regex_bre::{CompiledRegex, RegexSyntax, compile_regex_icase};
use rustbox_core::tz_datetime::{TzRule, parse_gnu_datetime};
use rustbox_core::utmp::unix_to_ymd_hms_utc;
use rustbox_core::zlib_cramfs::zlib_decompress;
use rustbox_sys::{FileKind, FileStat, Sys};

use crate::common::{current_locale, emit_stderr, read_all_stdin};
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
        matches!(
            self,
            TarOp::Append | TarOp::Update | TarOp::Catenate | TarOp::Delete
        )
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
enum HoleDetection {
    Default,
    Raw,
    Seek,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExcludeTagKind {
    Caches,
    CachesUnder,
    CachesAll,
    Tag,
    TagUnder,
    TagAll,
}

#[derive(Clone)]
pub(crate) struct ExcludeRule {
    pat: Vec<u8>,
    wildcards: bool,
    anchored: bool,
    match_slash: bool,
    icase: bool,
}

#[derive(Clone)]
pub(crate) struct ExcludeTagRule {
    pub(crate) kind: ExcludeTagKind,
    pub(crate) filename: Vec<u8>,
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
pub(crate) struct OperandItem {
    pub(crate) path: Vec<u8>,
    pub(crate) ch_dir: Option<Vec<u8>>,
    pub(crate) recursion: bool,
    wildcards: bool,
    anchored: bool,
    match_slash: bool,
    icase: bool,
    pub(crate) exclude_len: usize,
}

#[derive(Clone)]
enum CheckpointAction {
    Echo(Option<Vec<u8>>),
    Dot,
    Ttyout(Vec<u8>),
    Sleep(u64),
    WaitSigUsr1,
    Exec(Vec<u8>),
}

#[derive(Clone, Default)]
struct OwnerSpec {
    id: Option<u32>,
    name: Option<Vec<u8>>,
}

pub(crate) struct TarOpts {
    op: TarOp,
    pub(crate) verbose: usize,
    archive: Option<Vec<u8>>,
    archives: Vec<Vec<u8>>,
    format: TarFormat,
    sort_name: bool,
    owner: Option<OwnerSpec>,
    group: Option<OwnerSpec>,
    owner_map: Option<BTreeMap<u32, OwnerSpec>>,
    group_map: Option<BTreeMap<u32, OwnerSpec>>,
    numeric_owner: bool,
    mtime: Option<i64>,
    clamp_mtime: bool,
    mode_changes: Option<Vec<ModeChange>>,
    compress: CompressKind,
    compress_prog: Option<Vec<u8>>,
    pub(crate) operands: Vec<OperandItem>,
    pub(crate) excludes: Vec<ExcludeRule>,
    pub(crate) exclude_tags: Vec<ExcludeTagRule>,
    transforms: Vec<TransformRule>,
    show_transformed: bool,
    one_top_level: Option<Vec<u8>>,
    strip_components: usize,
    blocking_factor: usize,
    to_stdout: bool,
    keep_old_files: bool,
    skip_old_files: bool,
    overwrite: bool,
    no_overwrite_dir: bool,
    keep_directory_symlink: bool,
    same_permissions: Option<bool>,
    same_owner: Option<bool>,
    touch_mtime: bool,
    pub(crate) absolute_names: bool,
    pub(crate) dereference: bool,
    pub(crate) one_file_system: bool,
    sparse: bool,
    sparse_version: (u32, u32),
    hole_detection: HoleDetection,
    remove_files: bool,
    verify: bool,
    pub(crate) ignore_failed_read: bool,
    check_links: bool,
    label: Option<Vec<u8>>,
    index_file: Option<Vec<u8>>,
    pub(crate) listed_inc: Option<Vec<u8>>,
    pub(crate) incremental: bool,
    dump_level: Option<usize>,
    pub(crate) check_device: bool,
    block_number: bool,
    multi_volume: bool,
    tape_length: Option<u64>,
    occurrence: Option<usize>,
    checkpoint: Option<usize>,
    checkpoint_actions: Vec<CheckpointAction>,
    pax_options: Vec<Vec<u8>>,
    backup: bool,
    backup_suffix: Vec<u8>,
    full_time: bool,
    quoting_style: QuotingStyle,
    xattrs: bool,
    xattrs_include: Vec<Vec<u8>>,
    xattrs_exclude: Vec<Vec<u8>>,
    acls: bool,
    selinux: bool,
    warn_record_size: bool,
    pub(crate) warn_file_changed: bool,
    pub(crate) warn_file_removed: bool,
    pub(crate) warn_file_shrank: bool,
    pub(crate) warn_new_dir: bool,
    pub(crate) warn_rename_dir: bool,
    pub(crate) warn_xdev: bool,
    warn_existing_file: bool,
    read_full_records: bool,
}

#[derive(Clone)]
struct PaxSettings {
    delete_keys: Vec<Vec<u8>>,
}

impl PaxSettings {
    fn from_options(pax_options: &[Vec<u8>]) -> Self {
        let mut delete_keys = Vec::new();
        for opt in pax_options {
            for part in opt.split(|&b| b == b',') {
                if let Some(pat) = part.strip_prefix(b"delete=") {
                    delete_keys.push(pat.to_vec());
                }
            }
        }
        Self { delete_keys }
    }

    fn is_deleted(&self, key: &[u8]) -> bool {
        self.delete_keys.iter().any(|p| fnmatch_noflags(p, key))
    }
}

pub(crate) struct ExcludeSet {
    plain_anchored: BTreeSet<Vec<u8>>,
    plain_unanchored: BTreeSet<Vec<u8>>,
    complex: Vec<ExcludeRule>,
}

impl ExcludeSet {
    pub(crate) fn build(rules: &[ExcludeRule]) -> Self {
        let mut plain_anchored = BTreeSet::new();
        let mut plain_unanchored = BTreeSet::new();
        let mut complex = Vec::new();
        for r in rules {
            let pat = r.pat.strip_suffix(b"/").unwrap_or(&r.pat);
            let has_glob = r.wildcards
                && pat
                    .iter()
                    .any(|&b| matches!(b, b'*' | b'?' | b'[' | b'\\'));
            if !r.icase && !has_glob {
                if r.anchored {
                    plain_anchored.insert(pat.to_vec());
                } else {
                    plain_unanchored.insert(pat.to_vec());
                }
            } else {
                complex.push(r.clone());
            }
        }
        Self {
            plain_anchored,
            plain_unanchored,
            complex,
        }
    }

    pub(crate) fn matches(&self, path: &[u8]) -> bool {
        let clean = path.strip_suffix(b"/").unwrap_or(path);
        if !self.plain_anchored.is_empty() && matches_plain_leading_dir(&self.plain_anchored, clean)
        {
            return true;
        }
        if !self.plain_unanchored.is_empty() {
            if matches_plain_leading_dir(&self.plain_unanchored, clean) {
                return true;
            }
            for (idx, &b) in clean.iter().enumerate() {
                if b == b'/'
                    && idx + 1 < clean.len()
                    && matches_plain_leading_dir(&self.plain_unanchored, &clean[idx + 1..])
                {
                    return true;
                }
            }
        }
        for r in &self.complex {
            if match_exclude_rule(r, clean) {
                return true;
            }
        }
        false
    }
}

fn matches_plain_leading_dir(set: &BTreeSet<Vec<u8>>, cand: &[u8]) -> bool {
    if set.contains(cand) {
        return true;
    }
    for (idx, &b) in cand.iter().enumerate() {
        if b == b'/' && set.contains(&cand[..idx]) {
            return true;
        }
    }
    false
}

pub(crate) fn tar_write_stdout(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> Result<(), i32> {
    if let Err(errno) = sys.write_stdout(data) {
        if errno == 32 {
            return Err(0);
        }
        let mut msg = prog.to_vec();
        msg.extend_from_slice(b": write error: ");
        append_strerror(&mut msg, errno);
        msg.push(b'\n');
        emit_stderr(sys, &msg);
        return Err(2);
    }
    if let Err(errno) = sys.flush_stdout() {
        if errno == 32 {
            return Err(0);
        }
        let mut msg = prog.to_vec();
        msg.extend_from_slice(b": write error: ");
        append_strerror(&mut msg, errno);
        msg.push(b'\n');
        emit_stderr(sys, &msg);
        return Err(2);
    }
    Ok(())
}

fn tar_finish_stdout(sys: &mut dyn Sys, prog: &[u8], ok_code: i32) -> i32 {
    if let Err(errno) = sys.flush_stdout() {
        if errno == 32 {
            return ok_code;
        }
        let mut msg = prog.to_vec();
        msg.extend_from_slice(b": write error: ");
        append_strerror(&mut msg, errno);
        msg.push(b'\n');
        emit_stderr(sys, &msg);
        return 2;
    }
    ok_code
}

fn errno_text(errno: i32) -> Vec<u8> {
    let mut out = Vec::new();
    append_strerror(&mut out, errno);
    out
}

pub(crate) fn format_prog_errno(prog: &[u8], subject: &[u8], action: &[u8], errno: i32) -> Vec<u8> {
    let err = errno_text(errno);
    let mut out = Vec::with_capacity(prog.len() + subject.len() + action.len() + err.len() + 10);
    out.extend_from_slice(prog);
    out.extend_from_slice(b": ");
    out.extend_from_slice(subject);
    out.extend_from_slice(b": ");
    out.extend_from_slice(action);
    out.extend_from_slice(b": ");
    out.extend_from_slice(&err);
    out.push(b'\n');
    out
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
    if !src.is_empty() && (src[0] & 0x80) != 0 {
        return parse_num_i64(src) as u64;
    }
    let mut v = 0u64;
    let mut seen_digit = false;
    for &b in src {
        if b == 0 || b == b' ' {
            if seen_digit {
                break;
            }
            continue;
        }
        if matches!(b, b'0'..=b'7') {
            seen_digit = true;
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
    if (src[0] & 0x80) != 0 {
        let neg = (src[0] & 0x40) != 0;
        let first_bits = src[0] & 0x3f;
        let mut acc: u64 = if neg { u64::MAX ^ 0x3f } else { 0 };
        acc |= u64::from(first_bits);
        for &b in &src[1..] {
            acc = (acc << 8) | u64::from(b);
        }
        return acc as i64;
    }
    parse_octal(src) as i64
}

fn verify_tar_header_checksum(hdr: &[u8; 512]) -> bool {
    let stored = parse_octal(&hdr[148..156]);
    let mut unsigned_sum = 0u32;
    let mut signed_sum = 0i32;
    for (idx, &b) in hdr.iter().enumerate() {
        if (148..156).contains(&idx) {
            unsigned_sum += u32::from(b' ');
            signed_sum += i32::from(b' ');
        } else {
            unsigned_sum += u32::from(b);
            signed_sum += i32::from(b as i8);
        }
    }
    stored == u64::from(unsigned_sum) || stored == (signed_sum as i64 as u64)
}

fn ustar_pad_blocks_u64(sz: u64) -> u64 {
    if sz == 0 {
        0
    } else {
        sz.div_ceil(512).saturating_mul(512)
    }
}

fn cstr(src: &[u8]) -> &[u8] {
    let len = src.iter().position(|&b| b == 0).unwrap_or(src.len());
    &src[..len]
}

pub(crate) fn join_path(dir: &[u8], child: &[u8]) -> Vec<u8> {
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

fn chain_ch_dir(cur: &Option<Vec<u8>>, next: &[u8]) -> Option<Vec<u8>> {
    if next.starts_with(b"/") {
        Some(next.to_vec())
    } else if let Some(prev) = cur {
        Some(join_path(prev, next))
    } else {
        Some(next.to_vec())
    }
}

fn strip_leading_slashes(path: &[u8]) -> (Vec<u8>, bool) {
    if !path.starts_with(b"/") {
        return (path.to_vec(), false);
    }
    let mut idx = 0usize;
    while idx < path.len() && path[idx] == b'/' {
        idx += 1;
    }
    if idx >= path.len() {
        (b".".to_vec(), true)
    } else {
        (path[idx..].to_vec(), true)
    }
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
        while i < expr.len() && expr[i] != b';' {
            match expr[i] {
                b'g' => global = true,
                b'i' => icase = true,
                b'x' => {}
                b'r' => apply_reg = true,
                b'R' => apply_reg = false,
                b'h' => apply_hardlink = true,
                b'H' => apply_hardlink = false,
                b's' => apply_symlink = true,
                b'S' => apply_symlink = false,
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

fn check_single_pat(
    pat: &[u8],
    cand: &[u8],
    wildcards: bool,
    match_slash: bool,
    icase: bool,
) -> bool {
    if !icase {
        if wildcards {
            fnmatch_opts(pat, cand, match_slash)
        } else {
            cand == pat
        }
    } else {
        let p_low: Vec<u8> = pat.iter().map(|b| b.to_ascii_lowercase()).collect();
        let c_low: Vec<u8> = cand.iter().map(|b| b.to_ascii_lowercase()).collect();
        if wildcards {
            fnmatch_opts(&p_low, &c_low, match_slash)
        } else {
            c_low == p_low
        }
    }
}

fn check_leading_dir(
    pat: &[u8],
    cand: &[u8],
    wildcards: bool,
    match_slash: bool,
    icase: bool,
) -> bool {
    if check_single_pat(pat, cand, wildcards, match_slash, icase) {
        return true;
    }
    for (idx, &b) in cand.iter().enumerate() {
        if b == b'/' && check_single_pat(pat, &cand[..idx], wildcards, match_slash, icase) {
            return true;
        }
    }
    false
}

fn match_exclude_rule(r: &ExcludeRule, clean_text: &[u8]) -> bool {
    let pat = r.pat.strip_suffix(b"/").unwrap_or(&r.pat);
    if check_leading_dir(pat, clean_text, r.wildcards, r.match_slash, r.icase) {
        return true;
    }
    if !r.anchored {
        for (idx, &b) in clean_text.iter().enumerate() {
            if b == b'/'
                && idx + 1 < clean_text.len()
                && check_leading_dir(
                    pat,
                    &clean_text[idx + 1..],
                    r.wildcards,
                    r.match_slash,
                    r.icase,
                )
            {
                return true;
            }
        }
    }
    false
}

fn match_operand_pattern(op: &OperandItem, clean_entry: &[u8]) -> bool {
    let pat = op.path.strip_suffix(b"/").unwrap_or(&op.path);
    let matches_cand = |cand: &[u8]| -> bool {
        if op.recursion {
            check_leading_dir(pat, cand, op.wildcards, op.match_slash, op.icase)
        } else {
            check_single_pat(pat, cand, op.wildcards, op.match_slash, op.icase)
        }
    };
    if matches_cand(clean_entry) {
        return true;
    }
    if !op.anchored {
        for (idx, &b) in clean_entry.iter().enumerate() {
            if b == b'/' && idx + 1 < clean_entry.len() && matches_cand(&clean_entry[idx + 1..]) {
                return true;
            }
        }
    }
    false
}

pub(crate) fn check_dir_exclude_tags(
    sys: &dyn Sys,
    dir_path: &[u8],
    disp_dir: &[u8],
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
        let msg = format!(
            "{}: {}: contains a cache directory tag {}; {}\n",
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(disp_dir),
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
    wildcards: Option<bool>,
    anchored: Option<bool>,
    match_slash: bool,
    icase: bool,
}

fn push_exclude_pat(opts: &mut TarOpts, pos: &PosState, pat: &[u8]) {
    opts.excludes.push(ExcludeRule {
        pat: pat.to_vec(),
        wildcards: pos.wildcards.unwrap_or(true),
        anchored: pos.anchored.unwrap_or(false),
        match_slash: pos.match_slash,
        icase: pos.icase,
    });
}

fn push_operand(opts: &mut TarOpts, pos: &PosState, path: Vec<u8>) {
    opts.operands.push(OperandItem {
        path,
        ch_dir: pos.ch_dir.clone(),
        recursion: pos.recursion,
        wildcards: pos.wildcards.unwrap_or(false),
        anchored: pos.anchored.unwrap_or(true),
        match_slash: pos.match_slash,
        icase: pos.icase,
        exclude_len: opts.excludes.len(),
    });
}

fn read_files_from(
    sys: &mut dyn Sys,
    prog: &[u8],
    path: &[u8],
    mut null_mode: bool,
    verbatim: bool,
    pos: &mut PosState,
    opts: &mut TarOpts,
    active_stack: &mut Vec<Vec<u8>>,
    seen_files: &mut BTreeSet<Vec<u8>>,
    had_err: &mut bool,
    saw_files_from: &mut bool,
) -> Result<(), i32> {
    *saw_files_from = true;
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
            Err(errno) => {
                emit_stderr(sys, &format_prog_errno(prog, path, b"Cannot open", errno));
                let mut fatal = prog.to_vec();
                fatal.extend_from_slice(b": Error is not recoverable: exiting now\n");
                emit_stderr(sys, &fatal);
                return Err(2);
            }
        }
    };
    if !null_mode && data.contains(&0) {
        let msg = format!(
            "{}: {}: file name read contains nul character\n",
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(path)
        );
        emit_stderr(sys, msg.as_bytes());
        null_mode = true;
    }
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
                pos.ch_dir = chain_ch_dir(&pos.ch_dir, d.trim_ascii());
                continue;
            } else if let Some(d) = line.strip_prefix(b"-C") {
                if !d.is_empty() {
                    pos.ch_dir = chain_ch_dir(&pos.ch_dir, d.trim_ascii());
                    continue;
                }
            } else if let Some(d) = line.strip_prefix(b"--directory=") {
                pos.ch_dir = chain_ch_dir(&pos.ch_dir, d);
                continue;
            } else if let Some(f) = line.strip_prefix(b"--add-file=") {
                push_operand(opts, pos, f.to_vec());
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
                    saw_files_from,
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
                    saw_files_from,
                )?;
                continue;
            }
        }
        push_operand(opts, pos, line.to_vec());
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

fn parse_u32_ascii(s: &[u8]) -> Option<u32> {
    core::str::from_utf8(s).ok()?.parse::<u32>().ok()
}

fn strip_map_quotes(s: &[u8]) -> &[u8] {
    let t = s.trim_ascii();
    if t.len() >= 2 && ((t[0] == b'"' && t[t.len() - 1] == b'"') || (t[0] == b'\'' && t[t.len() - 1] == b'\'')) {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

fn parse_owner_spec(spec: &[u8], db: &[u8], is_group: bool) -> OwnerSpec {
    let clean = strip_map_quotes(spec);
    if let Some(colon) = clean.iter().position(|&b| b == b':') {
        let name_part = &clean[..colon];
        let id_part = &clean[colon + 1..];
        let id = parse_u32_ascii(id_part).or_else(|| {
            if !name_part.is_empty() {
                if is_group {
                    lookup_group_by_name(db, name_part)
                } else {
                    lookup_passwd_by_name(db, name_part).map(|r| r.uid)
                }
            } else {
                None
            }
        });
        let name = if name_part.is_empty() {
            id.and_then(|v| {
                if is_group {
                    lookup_group_by_gid(db, v).map(|s| s.to_vec())
                } else {
                    lookup_uid_in_passwd(db, v).map(|s| s.to_vec())
                }
            })
        } else {
            Some(name_part.to_vec())
        };
        return OwnerSpec { id, name };
    }
    if let Some(rest) = clean.strip_prefix(b"+") {
        let id = parse_u32_ascii(rest);
        let name = id.and_then(|v| {
            if is_group {
                lookup_group_by_gid(db, v).map(|s| s.to_vec())
            } else {
                lookup_uid_in_passwd(db, v).map(|s| s.to_vec())
            }
        });
        return OwnerSpec { id, name };
    }
    if is_group {
        if let Some(gid) = lookup_group_by_name(db, clean) {
            return OwnerSpec {
                id: Some(gid),
                name: Some(clean.to_vec()),
            };
        }
    } else if let Some(rec) = lookup_passwd_by_name(db, clean) {
        return OwnerSpec {
            id: Some(rec.uid),
            name: Some(clean.to_vec()),
        };
    }
    if let Some(id) = parse_u32_ascii(clean) {
        let name = if is_group {
            lookup_group_by_gid(db, id).map(|s| s.to_vec())
        } else {
            lookup_uid_in_passwd(db, id).map(|s| s.to_vec())
        };
        return OwnerSpec {
            id: Some(id),
            name,
        };
    }
    OwnerSpec {
        id: None,
        name: Some(clean.to_vec()),
    }
}

fn parse_owner_map(sys: &dyn Sys, path: &[u8], db: &[u8], is_group: bool) -> BTreeMap<u32, OwnerSpec> {
    let mut map = BTreeMap::new();
    let Ok(data) = sys.read_file(path) else {
        return map;
    };
    for line in data.split(|&b| b == b'\n') {
        let l = line.strip_suffix(b"\r").unwrap_or(line).trim_ascii();
        if l.is_empty() || l.starts_with(b"#") {
            continue;
        }
        let Some(ws) = l.iter().position(|&b| b.is_ascii_whitespace()) else {
            continue;
        };
        let src_tok = &l[..ws];
        let dst_rest = l[ws..].trim_ascii();
        if dst_rest.is_empty() {
            continue;
        }
        let sid = if let Some(num_s) = src_tok.strip_prefix(b"+") {
            let Some(n) = parse_u32_ascii(num_s) else {
                continue;
            };
            n
        } else if is_group {
            match lookup_group_by_name(db, src_tok).or_else(|| parse_u32_ascii(src_tok)) {
                Some(n) => n,
                None => continue,
            }
        } else {
            match lookup_passwd_by_name(db, src_tok)
                .map(|r| r.uid)
                .or_else(|| parse_u32_ascii(src_tok))
            {
                Some(n) => n,
                None => continue,
            }
        };
        let spec = parse_owner_spec(dst_rest, db, is_group);
        map.insert(sid, spec);
    }
    map
}

#[derive(Clone)]
struct CollectedItem {
    fs_path: Vec<u8>,
    fs_remove_path: Vec<u8>,
    orig_aname: Vec<u8>,
    st: FileStat,
}

#[allow(clippy::too_many_arguments)]
fn collect_tree(
    sys: &mut dyn Sys,
    fs_root: &[u8],
    fs_remove: &[u8],
    arch_prefix: &[u8],
    opts: &TarOpts,
    excl_set: &ExcludeSet,
    pos_rec: bool,
    root_dev: Option<u64>,
    archive_abs: Option<&[u8]>,
    prog: &[u8],
    delayed_err: &mut bool,
    out: &mut Vec<CollectedItem>,
) {
    if excl_set.matches(arch_prefix) {
        return;
    }
    let st = match sys.stat(fs_root, opts.dereference) {
        Ok(s) => s,
        Err(errno) => {
            let clean_disp = arch_prefix.strip_suffix(b"/").unwrap_or(arch_prefix);
            let action = if opts.ignore_failed_read {
                b"Warning: Cannot stat".as_slice()
            } else {
                b"Cannot stat".as_slice()
            };
            emit_stderr(sys, &format_prog_errno(prog, clean_disp, action, errno));
            if !opts.ignore_failed_read {
                *delayed_err = true;
            }
            return;
        }
    };
    if let Some(rd) = root_dev {
        if opts.one_file_system && st.dev != rd {
            return;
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
            return;
        }
    }
    let is_dir = (st.mode & 0o170000) == 0o040000;
    let is_reg = (st.mode & 0o170000) == 0o100000;

    if is_reg {
        // Verify readability early so `--ignore-failed-read` / `ignfail` behave like GNU tar.
        match sys.open_file_read(fs_root) {
            Ok(fd) => {
                let _ = sys.close_fd(fd);
            }
            Err(errno) => {
                let clean_disp = arch_prefix.strip_suffix(b"/").unwrap_or(arch_prefix);
                let action = if opts.ignore_failed_read {
                    b"Warning: Cannot open".as_slice()
                } else {
                    b"Cannot open".as_slice()
                };
                emit_stderr(sys, &format_prog_errno(prog, clean_disp, action, errno));
                if !opts.ignore_failed_read {
                    *delayed_err = true;
                }
                return;
            }
        }
    }

    let mut aname = arch_prefix.to_vec();
    if is_dir && !aname.ends_with(b"/") {
        aname.push(b'/');
    }
    let mut skip_children = false;
    let mut skip_tag_file: Option<Vec<u8>> = None;
    if is_dir {
        if let Some((kind, warn_msg)) =
            check_dir_exclude_tags(sys, fs_root, &aname, &opts.exclude_tags, prog)
        {
            emit_stderr(sys, &warn_msg);
            match kind {
                ExcludeTagKind::CachesAll | ExcludeTagKind::TagAll => return,
                ExcludeTagKind::CachesUnder | ExcludeTagKind::TagUnder => {
                    skip_children = true;
                }
                ExcludeTagKind::Caches | ExcludeTagKind::Tag => {
                    skip_children = true;
                    let fname = opts
                        .exclude_tags
                        .iter()
                        .find(|r| {
                            r.kind == kind && sys.stat(&join_path(fs_root, &r.filename), false).is_ok()
                        })
                        .map(|r| r.filename.clone());
                    skip_tag_file = fname;
                }
            }
        }
    }
    out.push(CollectedItem {
        fs_path: fs_root.to_vec(),
        fs_remove_path: fs_remove.to_vec(),
        orig_aname: aname.clone(),
        st,
    });
    if let Some(tag_name) = skip_tag_file {
        let child_fs = join_path(fs_root, &tag_name);
        let child_rm = join_path(fs_remove, &tag_name);
        let child_arch = if arch_prefix.ends_with(b"/") {
            let mut v = arch_prefix.to_vec();
            v.extend_from_slice(&tag_name);
            v
        } else {
            join_path(arch_prefix, &tag_name)
        };
        if let Ok(tst) = sys.stat(&child_fs, opts.dereference) {
            out.push(CollectedItem {
                fs_path: child_fs,
                fs_remove_path: child_rm,
                orig_aname: child_arch,
                st: tst,
            });
        }
    }
    if is_dir && pos_rec && !skip_children {
        let mut entries = match sys.read_dir(fs_root) {
            Ok(e) => e,
            Err(errno) => {
                let clean_disp = arch_prefix.strip_suffix(b"/").unwrap_or(arch_prefix);
                let action = if opts.ignore_failed_read {
                    b"Warning: Cannot open".as_slice()
                } else {
                    b"Cannot open".as_slice()
                };
                emit_stderr(sys, &format_prog_errno(prog, clean_disp, action, errno));
                if !opts.ignore_failed_read {
                    *delayed_err = true;
                }
                return;
            }
        };
        if opts.sort_name {
            entries.sort_by(|a, b| a.0.cmp(&b.0));
        }
        let next_dev = root_dev.or(Some(st.dev));
        for (child, _) in entries {
            if child == b"." || child == b".." {
                continue;
            }
            let child_fs = join_path(fs_root, &child);
            let child_rm = join_path(fs_remove, &child);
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
                &child_rm,
                &child_arch,
                opts,
                excl_set,
                pos_rec,
                next_dev,
                archive_abs,
                prog,
                delayed_err,
                out,
            );
        }
    }
}

fn format_mode_chars(mode: u32, typeflag: u8) -> [u8; 10] {
    let mut m = [b'-'; 10];
    m[0] = match typeflag {
        b'V' => b'V',
        b'M' => b'M',
        b'1' => b'h',
        b'2' => b'l',
        b'3' => b'c',
        b'4' => b'b',
        b'5' | b'D' => b'd',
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

fn push_pax_record(buf: &mut Vec<u8>, k: &[u8], v: &[u8]) {
    let body_len = 1 + k.len() + 1 + v.len() + 1;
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
}

fn encode_xattr_key(raw: &[u8]) -> Vec<u8> {
    let mut out = b"SCHILY.xattr.".to_vec();
    for &b in raw {
        if b == b'%' {
            out.extend_from_slice(b"%25");
        } else if b == b'=' {
            out.extend_from_slice(b"%3D");
        } else {
            out.push(b);
        }
    }
    out
}

fn decode_xattr_key(kw: &[u8]) -> Option<Vec<u8>> {
    let rest = kw.strip_prefix(b"SCHILY.xattr.")?;
    let mut out = Vec::with_capacity(rest.len());
    let mut i = 0usize;
    while i < rest.len() {
        if rest[i] == b'%' && i + 2 < rest.len() {
            if &rest[i + 1..i + 3] == b"3D" {
                out.push(b'=');
                i += 3;
                continue;
            }
            if &rest[i + 1..i + 3] == b"25" {
                out.push(b'%');
                i += 3;
                continue;
            }
        }
        out.push(rest[i]);
        i += 1;
    }
    Some(out)
}

#[allow(clippy::too_many_arguments)]
fn build_ustar_header_with_pax(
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
    extra_pax: &[(Vec<u8>, Vec<u8>)],
    pax_cfg: &PaxSettings,
) -> Result<Vec<u8>, Vec<u8>> {
    let mut out = Vec::new();
    let mut hdr = [0u8; 512];

    let mut short_name = name;
    let mut short_prefix: &[u8] = b"";

    match format {
        TarFormat::Ustar => {
            if name.len() > 100 {
                let mut split_at = None;
                for (idx, &b) in name.iter().enumerate() {
                    if b == b'/'
                        && idx > 0
                        && idx <= 155
                        && name.len() - idx - 1 > 0
                        && name.len() - idx - 1 <= 100
                        && !name[idx + 1..].iter().all(|&c| c == b'/')
                    {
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
            let trimmed = name.strip_suffix(b"/").unwrap_or(name);
            if trimmed.len() > 99 || linkname.len() > 99 {
                return Err(b"file name is too long (max 99); not dumped".to_vec());
            }
        }
        TarFormat::Gnu | TarFormat::OldGnu => {
            let max_short = if format == TarFormat::OldGnu { 99 } else { 100 };
            if name.len() > max_short {
                let mut lpayload = name.to_vec();
                lpayload.push(0);
                let lhdr = build_ustar_header_with_pax(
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
                    &[],
                    pax_cfg,
                )?;
                out.extend_from_slice(&lhdr);
                out.extend_from_slice(&lpayload);
                let padded = ustar_pad_blocks(lpayload.len());
                if padded > lpayload.len() {
                    out.resize(out.len() + (padded - lpayload.len()), 0);
                }
                short_name = &name[..max_short];
            }
            if linkname.len() > 100 {
                let mut kpayload = linkname.to_vec();
                kpayload.push(0);
                let khdr = build_ustar_header_with_pax(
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
                    &[],
                    pax_cfg,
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
            let has_explicit_path = extra_pax.iter().any(|(k, _)| k == b"GNU.sparse.major");
            if name.len() > 100 && !has_explicit_path && !pax_cfg.is_deleted(b"path") {
                push_pax_record(&mut pax_recs, b"path", name);
                short_name = &name[..100];
            }
            if linkname.len() > 100 && !pax_cfg.is_deleted(b"linkpath") {
                push_pax_record(&mut pax_recs, b"linkpath", linkname);
            }
            if size > 0o77777777777 && !pax_cfg.is_deleted(b"size") {
                push_pax_record(&mut pax_recs, b"size", format!("{size}").as_bytes());
            }
            if !(0..=0o7777777).contains(&uid) && !pax_cfg.is_deleted(b"uid") {
                push_pax_record(&mut pax_recs, b"uid", format!("{uid}").as_bytes());
            }
            if !(0..=0o7777777).contains(&gid) && !pax_cfg.is_deleted(b"gid") {
                push_pax_record(&mut pax_recs, b"gid", format!("{gid}").as_bytes());
            }
            if !(0..=0o77777777777).contains(&mtime) && !pax_cfg.is_deleted(b"mtime") {
                push_pax_record(&mut pax_recs, b"mtime", format!("{mtime}").as_bytes());
            }
            for (k, v) in extra_pax {
                if !pax_cfg.is_deleted(k) {
                    push_pax_record(&mut pax_recs, k, v);
                }
            }
            if !pax_recs.is_empty() {
                let xhdr = build_ustar_header_with_pax(
                    b"PaxHeader",
                    b"",
                    0o644,
                    0,
                    0,
                    pax_recs.len() as u64,
                    mtime.max(0),
                    b'x',
                    b"",
                    b"",
                    TarFormat::Ustar,
                    &[],
                    pax_cfg,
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

    let n_len = if format == TarFormat::OldGnu {
        short_name.len().min(99)
    } else {
        short_name.len().min(100)
    };
    hdr[..n_len].copy_from_slice(&short_name[..n_len]);
    if !short_prefix.is_empty() {
        let p_len = short_prefix.len().min(155);
        hdr[345..345 + p_len].copy_from_slice(&short_prefix[..p_len]);
    }

    let stored_mode = match format {
        TarFormat::OldGnu => mode,
        _ => mode & 0o7777,
    };
    write_octal(&mut hdr[100..108], u64::from(stored_mode));
    if format == TarFormat::Pax {
        write_octal(&mut hdr[108..116], u64::from(uid) & 0o7777777);
        write_octal(&mut hdr[116..124], u64::from(gid) & 0o7777777);
        write_octal(&mut hdr[124..136], size.min(0o77777777777));
        write_octal(&mut hdr[136..148], mtime.clamp(0, 0o77777777777) as u64);
    } else {
        write_num_field(&mut hdr[108..116], i64::from(uid));
        write_num_field(&mut hdr[116..124], i64::from(gid));
        write_num_field(&mut hdr[124..136], size as i64);
        write_num_field(&mut hdr[136..148], mtime);
    }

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

fn push_sparse_extent(map: &mut Vec<(u64, u64)>, off: u64, len: u64) {
    if len == 0 {
        return;
    }
    if let Some(last) = map.last_mut() {
        if last.0 + last.1 == off {
            last.1 += len;
            return;
        }
    }
    map.push((off, len));
}

fn scan_sparse_file_seek(
    sys: &mut dyn Sys,
    path: &[u8],
    real_size: u64,
    hole_detection: HoleDetection,
) -> Result<(u64, Vec<(u64, u64)>), i32> {
    let fd = sys.open_file_read(path)?;
    let mut map = Vec::new();
    let res = match if hole_detection == HoleDetection::Raw {
        Err(38)
    } else {
        sys.lseek_whence(fd, 0, 3 /* SEEK_DATA */)
    } {
        Ok(first_data) => {
            let mut pos = (first_data as u64).min(real_size);
            let mut scan_buf = vec![0u8; 64 * 1024];
            let mut loop_res: Result<(), i32> = Ok(());
            let mut first_iter = true;
            while pos < real_size {
                let hole_off = match sys.lseek_whence(fd, pos as i64, 4 /* SEEK_HOLE */) {
                    Ok(h) => (h as u64).min(real_size),
                    Err(_) => real_size,
                };
                if first_iter
                    && hole_detection == HoleDetection::Default
                    && pos == 0
                    && hole_off == real_size
                {
                    let _ = sys.lseek_set(fd, 0);
                    let mut offset = 0u64;
                    let mut carry = Vec::new();
                    loop {
                        match sys.read_fd(fd, &mut scan_buf) {
                            Ok(0) => {
                                if !carry.is_empty() {
                                    if carry.iter().any(|&b| b != 0) {
                                        push_sparse_extent(&mut map, offset, carry.len() as u64);
                                    }
                                }
                                break;
                            }
                            Ok(n) => {
                                let mut slice_start = 0usize;
                                if !carry.is_empty() {
                                    let need = (512 - carry.len()).min(n);
                                    carry.extend_from_slice(&scan_buf[..need]);
                                    if carry.len() == 512 {
                                        if carry.iter().any(|&b| b != 0) {
                                            push_sparse_extent(&mut map, offset, 512);
                                        }
                                        offset += 512;
                                        carry.clear();
                                        slice_start = need;
                                    } else {
                                        continue;
                                    }
                                }
                                let rest = &scan_buf[slice_start..n];
                                let full = rest.len() / 512 * 512;
                                for blk in rest[..full].chunks_exact(512) {
                                    if blk.iter().any(|&b| b != 0) {
                                        push_sparse_extent(&mut map, offset, 512);
                                    }
                                    offset += 512;
                                }
                                if full < rest.len() {
                                    carry.extend_from_slice(&rest[full..]);
                                }
                            }
                            Err(e) => {
                                loop_res = Err(e);
                                break;
                            }
                        }
                    }
                    break;
                }
                first_iter = false;
                if hole_off > pos {
                    push_sparse_extent(&mut map, pos, hole_off - pos);
                }
                match sys.lseek_whence(fd, hole_off as i64, 3 /* SEEK_DATA */) {
                    Ok(nxt) if (nxt as u64) < real_size && (nxt as u64) > hole_off => {
                        pos = nxt as u64;
                    }
                    Ok(nxt) if (nxt as u64) <= hole_off && (nxt as u64) > pos => {
                        pos = hole_off.max(pos + 512);
                    }
                    _ => break,
                }
            }
            loop_res
        }
        Err(6 /* ENXIO */) => Ok(()), // entire file is a hole
        Err(_) => {
            // SEEK_DATA unsupported or Raw mode: fallback to sequential 512B block scan
            let mut scan_buf = vec![0u8; 64 * 1024];
            let mut offset = 0u64;
            let mut carry = Vec::new();
            let mut loop_res = Ok(());
            loop {
                match sys.read_fd(fd, &mut scan_buf) {
                    Ok(0) => {
                        if !carry.is_empty() {
                            if carry.iter().any(|&b| b != 0) {
                                push_sparse_extent(&mut map, offset, carry.len() as u64);
                            }
                            offset += carry.len() as u64;
                        }
                        break;
                    }
                    Ok(n) => {
                        let mut slice_start = 0usize;
                        if !carry.is_empty() {
                            let need = (512 - carry.len()).min(n);
                            carry.extend_from_slice(&scan_buf[..need]);
                            if carry.len() == 512 {
                                if carry.iter().any(|&b| b != 0) {
                                    push_sparse_extent(&mut map, offset, 512);
                                }
                                offset += 512;
                                carry.clear();
                                slice_start = need;
                            } else {
                                continue;
                            }
                        }
                        let rest = &scan_buf[slice_start..n];
                        let full = rest.len() / 512 * 512;
                        for blk in rest[..full].chunks_exact(512) {
                            if blk.iter().any(|&b| b != 0) {
                                push_sparse_extent(&mut map, offset, 512);
                            }
                            offset += 512;
                        }
                        if full < rest.len() {
                            carry.extend_from_slice(&rest[full..]);
                        }
                    }
                    Err(e) => {
                        loop_res = Err(e);
                        break;
                    }
                }
            }
            let _ = sys.close_fd(fd);
            return loop_res.map(|()| (offset, map));
        }
    };
    let _ = sys.close_fd(fd);
    res.map(|()| (real_size, map))
}

fn build_gnu_sparse_headers_only(
    name: &[u8],
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: i64,
    uname: &[u8],
    gname: &[u8],
    real_size: u64,
    map: &[(u64, u64)],
    stored_payload_len: u64,
    pax_cfg: &PaxSettings,
) -> Result<Vec<u8>, Vec<u8>> {
    let mut out = Vec::new();
    if name.len() > 100 {
        let mut lpayload = name.to_vec();
        lpayload.push(0);
        let lhdr = build_ustar_header_with_pax(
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
            &[],
            pax_cfg,
        )?;
        out.extend_from_slice(&lhdr);
        out.extend_from_slice(&lpayload);
        let padded = ustar_pad_blocks(lpayload.len());
        if padded > lpayload.len() {
            out.resize(out.len() + (padded - lpayload.len()), 0);
        }
    }

    let mut effective_map: Vec<(u64, u64)> = map.to_vec();
    if effective_map.is_empty() && real_size > 0 {
        effective_map.push((real_size, 0));
    }

    let mut hdr = [0u8; 512];
    let nlen = name.len().min(100);
    hdr[..nlen].copy_from_slice(&name[..nlen]);
    write_octal(&mut hdr[100..108], u64::from(mode & 0o7777));
    write_num_field(&mut hdr[108..116], i64::from(uid));
    write_num_field(&mut hdr[116..124], i64::from(gid));
    write_num_field(&mut hdr[124..136], stored_payload_len as i64);
    write_num_field(&mut hdr[136..148], mtime);
    hdr[156] = b'S';
    hdr[257..265].copy_from_slice(b"ustar  \0");
    let un_len = uname.len().min(31);
    hdr[265..265 + un_len].copy_from_slice(&uname[..un_len]);
    let gn_len = gname.len().min(31);
    hdr[297..297 + gn_len].copy_from_slice(&gname[..gn_len]);

    for (idx, &(off, len)) in effective_map.iter().take(4).enumerate() {
        let base = 386 + idx * 24;
        write_num_field(&mut hdr[base..base + 12], off as i64);
        write_num_field(&mut hdr[base + 12..base + 24], len as i64);
    }
    let need_ext = effective_map.len() > 4;
    hdr[482] = u8::from(need_ext);
    write_num_field(&mut hdr[483..495], real_size as i64);

    hdr[148..156].fill(b' ');
    let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let chk = format!("{sum:06o}\0 ");
    hdr[148..156].copy_from_slice(chk.as_bytes());
    out.extend_from_slice(&hdr);

    if need_ext {
        let mut idx = 4usize;
        while idx < effective_map.len() {
            let mut ehdr = [0u8; 512];
            for slot in 0..21 {
                if idx + slot >= effective_map.len() {
                    break;
                }
                let (off, len) = effective_map[idx + slot];
                let base = slot * 24;
                write_num_field(&mut ehdr[base..base + 12], off as i64);
                write_num_field(&mut ehdr[base + 12..base + 24], len as i64);
            }
            idx += 21;
            ehdr[504] = u8::from(idx < effective_map.len());
            out.extend_from_slice(&ehdr);
        }
    }
    Ok(out)
}

fn format_gnu_sparse_short_name(aname: &[u8], pid: i32) -> Vec<u8> {
    let clean = aname.strip_suffix(b"/").unwrap_or(aname);
    let (dir, base) = match clean.iter().rposition(|&b| b == b'/') {
        Some(pos) => (&clean[..pos], &clean[pos + 1..]),
        None => (b".".as_slice(), clean),
    };
    let mut out = Vec::new();
    out.extend_from_slice(dir);
    out.extend_from_slice(format!("/GNUSparseFile.{pid}/").as_bytes());
    out.extend_from_slice(base);
    if out.len() > 100 {
        out.truncate(100);
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn build_pax_sparse_v1_prefix(
    aname: &[u8],
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: i64,
    uname: &[u8],
    gname: &[u8],
    real_size: u64,
    map: &[(u64, u64)],
    sparse_data_len: u64,
    pid: i32,
    mut extra_pax: Vec<(Vec<u8>, Vec<u8>)>,
    pax_cfg: &PaxSettings,
) -> Result<(Vec<u8>, Vec<u8>, u64), Vec<u8>> {
    let mut map_bytes = format!("{}\n", map.len()).into_bytes();
    for &(off, len) in map {
        map_bytes.extend_from_slice(format!("{off}\n{len}\n").as_bytes());
    }
    let padded_map_len = ustar_pad_blocks(map_bytes.len());
    map_bytes.resize(padded_map_len, 0);

    let stored_size = (map_bytes.len() as u64) + sparse_data_len;
    extra_pax.push((b"GNU.sparse.major".to_vec(), b"1".to_vec()));
    extra_pax.push((b"GNU.sparse.minor".to_vec(), b"0".to_vec()));
    extra_pax.push((b"GNU.sparse.name".to_vec(), aname.to_vec()));
    extra_pax.push((b"GNU.sparse.realsize".to_vec(), format!("{real_size}").into_bytes()));

    let short_name = format_gnu_sparse_short_name(aname, pid);
    let hdr = build_ustar_header_with_pax(
        &short_name,
        b"",
        mode,
        uid,
        gid,
        stored_size,
        mtime,
        b'0',
        uname,
        gname,
        TarFormat::Pax,
        &extra_pax,
        pax_cfg,
    )?;
    Ok((hdr, map_bytes, stored_size))
}

#[allow(clippy::too_many_arguments)]
fn emit_verbose_line(
    sys: &mut dyn Sys,
    opts: &TarOpts,
    prog: &[u8],
    to_stdout_archive: bool,
    idx_buf: &mut Vec<u8>,
    ugswidth: &mut usize,
    block_ordinal: Option<u64>,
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
    is_v7: bool,
) -> Result<(), i32> {
    let loc = current_locale(sys);
    let mut line = Vec::new();
    if opts.block_number {
        if let Some(ord) = block_ordinal {
            line.extend_from_slice(format!("block {ord}: ").as_bytes());
        }
    }
    let long_fmt = if opts.op == TarOp::List {
        opts.verbose >= 1
    } else {
        opts.verbose >= 2
    };
    let quoted_name = quote_with_style(name, opts.quoting_style, loc);
    if long_fmt {
        let perms = format_mode_chars(mode, tf);
        let owner = if opts.numeric_owner || is_v7 || uname.is_empty() {
            let gs = if gname.is_empty() || opts.numeric_owner || is_v7 {
                format!("{gid}")
            } else {
                String::from_utf8_lossy(gname).into_owned()
            };
            format!("{uid}/{gs}")
        } else {
            let gs = if gname.is_empty() {
                format!("{gid}")
            } else {
                String::from_utf8_lossy(gname).into_owned()
            };
            let us = String::from_utf8_lossy(uname);
            format!("{us}/{gs}")
        };
        let sz_str = format!("{size}");
        let needed = owner.len() + 1 + sz_str.len();
        if needed > *ugswidth {
            *ugswidth = needed;
        }
        let pad = (*ugswidth).saturating_sub(owner.len() + sz_str.len()).max(1);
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
        line.extend_from_slice(&quoted_name);
        if tf == b'V' {
            line.extend_from_slice(b"--Volume Header--");
        } else if tf == b'2' {
            line.extend_from_slice(b" -> ");
            line.extend_from_slice(&quote_with_style(linkname, opts.quoting_style, loc));
        } else if tf == b'1' {
            line.extend_from_slice(b" link to ");
            line.extend_from_slice(&quote_with_style(linkname, opts.quoting_style, loc));
        }
        line.push(b'\n');
    } else {
        line.extend_from_slice(&quoted_name);
        line.push(b'\n');
    }
    if opts.index_file.is_some() {
        idx_buf.extend_from_slice(&line);
    } else if to_stdout_archive {
        emit_stderr(sys, &line);
    } else {
        tar_write_stdout(sys, prog, &line)?;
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

fn unquote_c_escapes(raw: &[u8]) -> Vec<u8> {
    let stripped = if raw.len() >= 2
        && ((raw[0] == b'"' && raw[raw.len() - 1] == b'"')
            || (raw[0] == b'\'' && raw[raw.len() - 1] == b'\''))
    {
        &raw[1..raw.len() - 1]
    } else {
        raw
    };
    let mut out = Vec::with_capacity(stripped.len());
    let mut i = 0usize;
    while i < stripped.len() {
        if stripped[i] == b'\\' && i + 1 < stripped.len() {
            match stripped[i + 1] {
                b'a' => {
                    out.push(0x07);
                    i += 2;
                }
                b'b' => {
                    out.push(0x08);
                    i += 2;
                }
                b'f' => {
                    out.push(0x0c);
                    i += 2;
                }
                b'n' => {
                    out.push(b'\n');
                    i += 2;
                }
                b'r' => {
                    out.push(b'\r');
                    i += 2;
                }
                b't' => {
                    out.push(b'\t');
                    i += 2;
                }
                b'v' => {
                    out.push(0x0b);
                    i += 2;
                }
                b'\\' => {
                    out.push(b'\\');
                    i += 2;
                }
                b'0'..=b'7' => {
                    let mut val = 0u8;
                    let mut j = i + 1;
                    let mut cnt = 0;
                    while j < stripped.len() && cnt < 3 && matches!(stripped[j], b'0'..=b'7') {
                        val = (val << 3) | (stripped[j] - b'0');
                        j += 1;
                        cnt += 1;
                    }
                    out.push(val);
                    i = j;
                }
                other => {
                    out.push(other);
                    i += 2;
                }
            }
        } else {
            out.push(stripped[i]);
            i += 1;
        }
    }
    out
}

fn expand_checkpoint_fmt(fmt: Option<&[u8]>, do_write: bool, cp: usize, elapsed_sec: i64) -> Vec<u8> {
    let default_fmt = if do_write {
        b"Write checkpoint %u".as_slice()
    } else {
        b"Read checkpoint %u".as_slice()
    };
    let pat = fmt.unwrap_or(default_fmt);
    let mut out = Vec::with_capacity(pat.len() + 16);
    let mut i = 0usize;
    while i < pat.len() {
        if pat[i] == b'%' && i + 1 < pat.len() {
            match pat[i + 1] {
                b'u' => {
                    out.extend_from_slice(format!("{cp}").as_bytes());
                    i += 2;
                    continue;
                }
                b's' => {
                    out.extend_from_slice(if do_write { b"write" } else { b"read" });
                    i += 2;
                    continue;
                }
                b'd' => {
                    out.extend_from_slice(format!("{}", elapsed_sec.max(0)).as_bytes());
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        out.push(pat[i]);
        i += 1;
    }
    out
}

fn execute_checkpoint_actions(
    sys: &mut dyn Sys,
    prog: &[u8],
    actions: &[CheckpointAction],
    do_write: bool,
    cp: usize,
    start_sec: i64,
    archive_name: &[u8],
) {
    let now_sec = sys.clock_realtime_timespec().map(|t| t.0).unwrap_or(start_sec);
    let elapsed = now_sec - start_sec;
    if actions.is_empty() {
        let mut msg = prog.to_vec();
        msg.extend_from_slice(b": ");
        msg.extend_from_slice(&expand_checkpoint_fmt(None, do_write, cp, elapsed));
        msg.push(b'\n');
        emit_stderr(sys, &msg);
        return;
    }
    for act in actions {
        match act {
            CheckpointAction::Echo(fmt) => {
                let mut msg = prog.to_vec();
                msg.extend_from_slice(b": ");
                msg.extend_from_slice(&expand_checkpoint_fmt(fmt.as_deref(), do_write, cp, elapsed));
                msg.push(b'\n');
                emit_stderr(sys, &msg);
            }
            CheckpointAction::Dot => {
                let _ = sys.write_stdout(b".");
                let _ = sys.flush_stdout();
            }
            CheckpointAction::Ttyout(fmt) => {
                let expanded = expand_checkpoint_fmt(Some(fmt), do_write, cp, elapsed);
                emit_stderr(sys, &expanded);
            }
            CheckpointAction::Sleep(secs) => {
                if *secs > 0 {
                    let _ = sys.nanosleep(*secs, 0);
                }
            }
            CheckpointAction::WaitSigUsr1 => {
                while sys.dd_take_sigusr1() == 0 {
                    let _ = sys.nanosleep(0, 1_000_000);
                }
            }
            CheckpointAction::Exec(cmd) => {
                let mut sh_cmd = Vec::new();
                sh_cmd.extend_from_slice(b"TAR_CHECKPOINT=");
                sh_cmd.extend_from_slice(format!("{cp}").as_bytes());
                if !archive_name.is_empty() {
                    sh_cmd.extend_from_slice(b" TAR_ARCHIVE=");
                    sh_cmd.push(b'\'');
                    for &b in archive_name {
                        if b == b'\'' {
                            sh_cmd.extend_from_slice(b"'\\''");
                        } else {
                            sh_cmd.push(b);
                        }
                    }
                    sh_cmd.push(b'\'');
                }
                sh_cmd.extend_from_slice(b" ; export TAR_CHECKPOINT TAR_ARCHIVE; ");
                sh_cmd.extend_from_slice(cmd);
                let _ = sys.fork_exec_stdio(
                    b"/bin/sh",
                    &[b"/bin/sh", b"-c", &sh_cmd],
                    None,
                    None,
                    false,
                    false,
                    None,
                );
            }
        }
    }
}

#[derive(Clone)]
struct BufMapEntry {
    start_blk: usize,
    file_name: Vec<u8>,
    sizetotal: u64,
    sizeleft: u64,
}

enum SinkDest {
    Fd(i32),
    Stdout,
    Buffer(Vec<u8>),
}

struct ArchiveSink {
    dest: SinkDest,
    rec_buf: Vec<u8>,
    flush_scratch: Vec<u8>,
    rec_size: usize,
    rec_offset: usize,
    total_written_records: usize,
    checkpoint: Option<usize>,
    checkpoint_actions: Vec<CheckpointAction>,
    start_sec: i64,
    archives: Vec<Vec<u8>>,
    arch_cursor: usize,
    multi_volume: bool,
    tape_length: Option<u64>,
    bytes_written_in_vol: u64,
    volno: usize,
    format: TarFormat,
    label: Option<Vec<u8>>,
    bufmap: VecDeque<BufMapEntry>,
    inhibit_map: bool,
    prog: Vec<u8>,
}

impl ArchiveSink {
    fn new(dest: SinkDest, opts: &TarOpts, prog: &[u8], start_sec: i64) -> Self {
        Self::new_at(dest, opts, prog, 0, start_sec)
    }

    fn new_at(
        dest: SinkDest,
        opts: &TarOpts,
        prog: &[u8],
        existing_prefix_len: u64,
        start_sec: i64,
    ) -> Self {
        let rec_size = opts.blocking_factor.max(1) * 512;
        let rec_offset = (existing_prefix_len as usize) % rec_size;
        Self {
            dest,
            rec_buf: Vec::with_capacity(rec_size),
            flush_scratch: Vec::with_capacity(rec_size),
            rec_size,
            rec_offset,
            total_written_records: 0,
            checkpoint: opts.checkpoint,
            checkpoint_actions: opts.checkpoint_actions.clone(),
            start_sec,
            archives: opts.archives.clone(),
            arch_cursor: 0,
            multi_volume: opts.multi_volume,
            tape_length: opts.tape_length,
            bytes_written_in_vol: 0,
            volno: 1,
            format: opts.format,
            label: opts.label.clone(),
            bufmap: VecDeque::new(),
            inhibit_map: false,
            prog: prog.to_vec(),
        }
    }

    fn mv_begin_write(&mut self, file_name: &[u8], sizetotal: u64, sizeleft: u64) {
        if self.multi_volume {
            let start_blk = (self.rec_offset + self.rec_buf.len()) / 512;
            self.bufmap.push_back(BufMapEntry {
                start_blk,
                file_name: file_name.to_vec(),
                sizetotal,
                sizeleft,
            });
        }
    }

    fn mv_end(&mut self) {
        // Keep buffered write entries until `flush_one_record` drains them from `self.bufmap`.
    }

    fn current_archive_name(&self) -> &[u8] {
        self.archives
            .get(self.arch_cursor)
            .map(|v| v.as_slice())
            .unwrap_or(b"-")
    }

    fn run_write_checkpoint(&mut self, sys: &mut dyn Sys) {
        if let Some(interval) = self.checkpoint {
            self.total_written_records += 1;
            if interval > 0 && self.total_written_records % interval == 0 {
                let cp = self.total_written_records;
                let acts = self.checkpoint_actions.clone();
                let prog = self.prog.clone();
                let start_sec = self.start_sec;
                let arch_nm = self.current_archive_name().to_vec();
                execute_checkpoint_actions(sys, &prog, &acts, true, cp, start_sec, &arch_nm);
            }
        }
    }

    fn switch_output_volume(
        &mut self,
        sys: &mut dyn Sys,
        cont_map: Option<BufMapEntry>,
        pending_copy: Vec<u8>,
    ) -> Result<(), i32> {
        if let SinkDest::Fd(fd) = self.dest {
            let _ = sys.close_fd(fd);
        }
        if self.archives.is_empty() {
            return Err(2);
        }
        self.arch_cursor += 1;
        if self.arch_cursor >= self.archives.len() {
            self.arch_cursor = 0;
            // Without an interactive tty/script when archives wrap, tar aborts on EOF.
            let msg = format!(
                "{}: EOF where user reply was expected\n{}: WARNING: Archive is incomplete\n",
                String::from_utf8_lossy(&self.prog),
                String::from_utf8_lossy(&self.prog)
            );
            emit_stderr(sys, msg.as_bytes());
            return Err(2);
        }
        let next_path = self.archives[self.arch_cursor].clone();
        let next_fd = match sys.open_create_mode(&next_path, 0o666, true, false) {
            Ok(f) => f,
            Err(errno) => {
                emit_stderr(sys, &format_prog_errno(&self.prog, &next_path, b"Cannot open", errno));
                return Err(2);
            }
        };
        self.dest = SinkDest::Fd(next_fd);
        self.volno += 1;
        self.bytes_written_in_vol = 0;
        self.rec_buf.clear();
        self.rec_offset = 0;

        self.inhibit_map = true;
        let pax_cfg = PaxSettings {
            delete_keys: Vec::new(),
        };
        let uid = sys.geteuid();
        let gid = sys.getegid();

        if self.format == TarFormat::Pax {
            let mut global_recs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            if let Some(ref lbl) = self.label {
                let full_lbl = format!("{} Volume {}", String::from_utf8_lossy(lbl), self.volno);
                global_recs.push((b"GNU.volume.label".to_vec(), full_lbl.into_bytes()));
            }
            if let Some(ref m) = cont_map {
                let offset = m.sizetotal.saturating_sub(m.sizeleft);
                global_recs.push((b"GNU.volume.filename".to_vec(), m.file_name.clone()));
                global_recs.push((b"GNU.volume.size".to_vec(), format!("{}", m.sizeleft).into_bytes()));
                global_recs.push((b"GNU.volume.offset".to_vec(), format!("{offset}").into_bytes()));
            }
            if !global_recs.is_empty() {
                let mut pay = Vec::new();
                for (k, v) in &global_recs {
                    push_pax_record(&mut pay, k, v);
                }
                if let Ok(ghdr) = build_ustar_header_with_pax(
                    b"GlobalHead",
                    b"",
                    0o644,
                    0,
                    0,
                    pay.len() as u64,
                    0,
                    b'g',
                    b"",
                    b"",
                    TarFormat::Ustar,
                    &[],
                    &pax_cfg,
                ) {
                    self.write_bytes(sys, &ghdr)?;
                    self.write_bytes(sys, &pay)?;
                    let padded = ustar_pad_blocks(pay.len());
                    if padded > pay.len() {
                        self.write_zeros(sys, padded - pay.len())?;
                    }
                }
            }
            if let Some(ref m) = cont_map {
                let clean = m.file_name.strip_suffix(b"/").unwrap_or(&m.file_name);
                let (dir_p, base_p) = match clean.iter().rposition(|&b| b == b'/') {
                    Some(pos) => (&clean[..pos], &clean[pos + 1..]),
                    None => (b".".as_slice(), clean),
                };
                let mut part_name = dir_p.to_vec();
                part_name.extend_from_slice(b"/GNUFileParts/");
                part_name.extend_from_slice(base_p);
                part_name.extend_from_slice(format!(".{}", self.volno).as_bytes());
                if let Ok(chdr) = build_ustar_header_with_pax(
                    &part_name,
                    b"",
                    0o644,
                    uid,
                    gid,
                    m.sizeleft,
                    0,
                    b'0',
                    b"",
                    b"",
                    TarFormat::Pax,
                    &[],
                    &pax_cfg,
                ) {
                    self.write_bytes(sys, &chdr)?;
                }
            }
        } else {
            if let Some(ref lbl) = self.label {
                let full_lbl = format!("{} Volume {}", String::from_utf8_lossy(lbl), self.volno);
                if let Ok(vhdr) = build_ustar_header_with_pax(
                    full_lbl.as_bytes(),
                    b"",
                    0,
                    0,
                    0,
                    0,
                    0,
                    b'V',
                    b"",
                    b"",
                    self.format,
                    &[],
                    &pax_cfg,
                ) {
                    self.write_bytes(sys, &vhdr)?;
                }
            }
            if let Some(ref m) = cont_map {
                let mut hdr = [0u8; 512];
                let mut fn_bytes = m.file_name.as_slice();
                if fn_bytes.len() > 100 {
                    let msg = format!(
                        "{}: {}: file name too long to be stored in a GNU multivolume header, truncated\n",
                        String::from_utf8_lossy(&self.prog),
                        String::from_utf8_lossy(fn_bytes)
                    );
                    emit_stderr(sys, msg.as_bytes());
                    fn_bytes = &fn_bytes[..100];
                }
                hdr[..fn_bytes.len()].copy_from_slice(fn_bytes);
                write_num_field(&mut hdr[124..136], m.sizeleft as i64);
                hdr[156] = b'M';
                hdr[257..265].copy_from_slice(b"ustar  \0");
                let offset = m.sizetotal.saturating_sub(m.sizeleft);
                write_num_field(&mut hdr[369..381], offset as i64);
                hdr[148..156].fill(b' ');
                let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
                let chk = format!("{sum:06o}\0 ");
                hdr[148..156].copy_from_slice(chk.as_bytes());
                self.write_bytes(sys, &hdr)?;
            }
        }

        for m in self.bufmap.iter_mut() {
            m.start_blk += (self.rec_offset + self.rec_buf.len()) / 512;
        }
        self.inhibit_map = false;
        self.write_bytes(sys, &pending_copy)
    }

    fn flush_one_record(&mut self, sys: &mut dyn Sys, bytes: &[u8]) -> Result<(), i32> {
        self.run_write_checkpoint(sys);

        let can_switch = self.multi_volume && !self.inhibit_map && !self.archives.is_empty();
        if can_switch {
            if let Some(limit) = self.tape_length {
                if self.bytes_written_in_vol >= limit {
                    while self.bufmap.len() >= 2 && self.bufmap[1].start_blk == 0 {
                        self.bufmap.pop_front();
                    }
                    let cont = self.bufmap.front().cloned();
                    return self.switch_output_volume(sys, cont, bytes.to_vec());
                }
            }
        }

        match &mut self.dest {
            SinkDest::Fd(fd) => {
                let mut off = 0usize;
                while off < bytes.len() {
                    let n = (bytes.len() - off).min(65536);
                    sys.write_fd(*fd, &bytes[off..off + n]).map_err(|_| 2)?;
                    off += n;
                }
            }
            SinkDest::Stdout => {
                tar_write_stdout(sys, &self.prog, bytes)?;
            }
            SinkDest::Buffer(buf) => {
                buf.extend_from_slice(bytes);
            }
        }
        self.bytes_written_in_vol += bytes.len() as u64;
        if self.multi_volume && !self.inhibit_map && !self.bufmap.is_empty() {
            while self.bufmap.len() >= 2 && self.bufmap[1].start_blk * 512 <= bytes.len() {
                self.bufmap.pop_front();
            }
            let flushed_blks = bytes.len() / 512;
            if let Some(front) = self.bufmap.front_mut() {
                let start_b = front.start_blk * 512;
                if bytes.len() > start_b {
                    let delta = ((bytes.len() - start_b) as u64).min(front.sizeleft);
                    front.sizeleft -= delta;
                    if front.sizeleft == 0 {
                        self.bufmap.pop_front();
                        for m in self.bufmap.iter_mut() {
                            m.start_blk = m.start_blk.saturating_sub(flushed_blks);
                        }
                    } else {
                        front.start_blk = 0;
                        for m in self.bufmap.iter_mut().skip(1) {
                            m.start_blk = m.start_blk.saturating_sub(flushed_blks);
                        }
                    }
                }
            }
        }
        self.rec_offset = (self.rec_offset + bytes.len()) % self.rec_size;
        Ok(())
    }

    fn write_bytes(&mut self, sys: &mut dyn Sys, mut data: &[u8]) -> Result<(), i32> {
        while !data.is_empty() {
            let need = self.rec_size - ((self.rec_offset + self.rec_buf.len()) % self.rec_size);
            let take = need.min(data.len());
            self.rec_buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if ((self.rec_offset + self.rec_buf.len()) % self.rec_size) == 0 {
                self.flush_scratch.clear();
                core::mem::swap(&mut self.flush_scratch, &mut self.rec_buf);
                let bytes = core::mem::take(&mut self.flush_scratch);
                let r = self.flush_one_record(sys, &bytes);
                self.flush_scratch = bytes;
                r?;
            }
        }
        Ok(())
    }

    fn write_zeros(&mut self, sys: &mut dyn Sys, mut count: usize) -> Result<(), i32> {
        let z = [0u8; 4096];
        while count > 0 {
            let n = count.min(z.len());
            self.write_bytes(sys, &z[..n])?;
            count -= n;
        }
        Ok(())
    }

    fn finish(mut self, sys: &mut dyn Sys) -> Result<Option<Vec<u8>>, i32> {
        self.write_zeros(sys, 1024)?;
        let phase = (self.rec_offset + self.rec_buf.len()) % self.rec_size;
        if phase != 0 || !self.rec_buf.is_empty() {
            if phase != 0 {
                let rem = self.rec_size - phase;
                self.rec_buf.resize(self.rec_buf.len() + rem, 0);
            }
            let full = core::mem::take(&mut self.rec_buf);
            self.flush_one_record(sys, &full)?;
        }
        match self.dest {
            SinkDest::Fd(fd) => {
                let _ = sys.close_fd(fd);
                Ok(None)
            }
            SinkDest::Stdout => Ok(None),
            SinkDest::Buffer(buf) => Ok(Some(buf)),
        }
    }
}

fn collect_member_pax_xattrs(
    sys: &mut dyn Sys,
    opts: &TarOpts,
    fs_path: &[u8],
    is_dir: bool,
    is_sym: bool,
    passwd: &[u8],
    group_db: &[u8],
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut recs = Vec::new();
    if opts.selinux {
        if let Ok(mut ctx) = sys.xattr_get(fs_path, b"security.selinux", opts.dereference) {
            if ctx.ends_with(b"\0") {
                ctx.pop();
            }
            if !ctx.is_empty() {
                recs.push((b"RHT.security.selinux".to_vec(), ctx));
            }
        }
    }
    if opts.acls && !is_sym {
        if let Ok(raw_acl) = sys.xattr_get(fs_path, b"system.posix_acl_access", true) {
            if let Some(entries) = decode_posix_acl_xattr(&raw_acl) {
                if !is_minimal_acl(&entries) {
                    let txt = format_acl_any_text(
                        &entries,
                        None,
                        b'\n',
                        Some(b"\n"),
                        0,
                        passwd,
                        group_db,
                    );
                    if !txt.is_empty() {
                        recs.push((b"SCHILY.acl.access".to_vec(), txt));
                    }
                }
            }
        }
        if is_dir {
            if let Ok(raw_def) = sys.xattr_get(fs_path, b"system.posix_acl_default", true) {
                if let Some(entries) = decode_posix_acl_xattr(&raw_def) {
                    if !entries.is_empty() {
                        let txt = format_acl_any_text(
                            &entries,
                            None,
                            b'\n',
                            Some(b"\n"),
                            0,
                            passwd,
                            group_db,
                        );
                        if !txt.is_empty() {
                            recs.push((b"SCHILY.acl.default".to_vec(), txt));
                        }
                    }
                }
            }
        }
    }
    if opts.xattrs {
        if let Ok(names) = sys.xattr_list(fs_path, opts.dereference) {
            for attr in names {
                if !opts.xattrs_include.is_empty()
                    && !opts
                        .xattrs_include
                        .iter()
                        .any(|m| fnmatch_noflags(m, &attr))
                {
                    continue;
                }
                if opts
                    .xattrs_exclude
                    .iter()
                    .any(|m| fnmatch_noflags(m, &attr))
                {
                    continue;
                }
                if let Ok(val) = sys.xattr_get(fs_path, &attr, opts.dereference) {
                    recs.push((encode_xattr_key(&attr), val));
                }
            }
        }
    }
    recs
}

struct SingleDumpInput<'a> {
    fs_path: &'a [u8],
    fs_remove_path: &'a [u8],
    orig_aname: &'a [u8],
    st: &'a FileStat,
    override_typeflag: Option<u8>,
    override_payload: Option<&'a [u8]>,
}

#[allow(clippy::too_many_arguments)]
fn stream_one_member(
    sys: &mut dyn Sys,
    opts: &TarOpts,
    input: &SingleDumpInput<'_>,
    sink: &mut ArchiveSink,
    to_stdout_archive: bool,
    idx_buf: &mut Vec<u8>,
    ugswidth: &mut usize,
    prog: &[u8],
    passwd: &[u8],
    group_db: &[u8],
    created_paths: &mut Vec<Vec<u8>>,
    exit_status: &mut i32,
    hardlinks: &mut BTreeMap<(u64, u64), (Vec<u8>, u64, u64)>,
    pax_cfg: &PaxSettings,
    pid: i32,
    chunk_buf: &mut [u8],
) -> Result<bool, i32> {
    let st = *input.st;
    let fmt_kind = st.mode & 0o170000;
    let is_dir = fmt_kind == 0o040000;
    let is_sym = fmt_kind == 0o120000;
    let is_reg = fmt_kind == 0o100000 && input.override_typeflag.is_none();

    let mut typeflag = if let Some(tf) = input.override_typeflag {
        tf
    } else if is_dir {
        b'5'
    } else if is_sym {
        b'2'
    } else {
        b'0'
    };
    let mut linkname = Vec::new();
    let t_kind = if is_sym {
        TransformTarget::Symlink
    } else {
        TransformTarget::Regular
    };
    let clean_base = if opts.absolute_names {
        input.orig_aname.to_vec()
    } else {
        strip_leading_slashes(input.orig_aname).0
    };
    let mut aname = apply_transforms(&opts.transforms, &clean_base, t_kind);
    if (is_dir || typeflag == b'D') && !aname.ends_with(b"/") {
        aname.push(b'/');
    }

    let mut is_hardlink_dup = false;
    if !is_dir && input.override_typeflag.is_none() {
        if let Some((first_name, _, cnt)) = hardlinks.get_mut(&(st.dev, st.ino)) {
            typeflag = b'1';
            linkname = apply_transforms(&opts.transforms, first_name, TransformTarget::Hardlink);
            *cnt += 1;
            is_hardlink_dup = true;
        } else {
            hardlinks.insert(
                (st.dev, st.ino),
                (clean_base.clone(), st.nlink, 1),
            );
        }
    }
    if is_sym && !is_hardlink_dup {
        let raw_tgt = sys.readlink(input.fs_path).unwrap_or_default();
        linkname = apply_transforms(&opts.transforms, &raw_tgt, TransformTarget::Symlink);
    }

    // Resolve UID/GID/uname/gname with --owner/--group/--owner-map/--group-map
    let mut eff_uid = st.uid;
    let mut eff_uname: Option<Vec<u8>> = None;
    if let Some(ref omap) = opts.owner_map {
        if let Some(sp) = omap.get(&st.uid) {
            eff_uid = sp.id.unwrap_or(eff_uid);
            eff_uname = sp.name.clone();
        } else if let Some(ref sp) = opts.owner {
            eff_uid = sp.id.unwrap_or(eff_uid);
            eff_uname = sp.name.clone();
        }
    } else if let Some(ref sp) = opts.owner {
        eff_uid = sp.id.unwrap_or(eff_uid);
        eff_uname = sp.name.clone();
    }
    let mut eff_gid = st.gid;
    let mut eff_gname: Option<Vec<u8>> = None;
    if let Some(ref gmap) = opts.group_map {
        if let Some(sp) = gmap.get(&st.gid) {
            eff_gid = sp.id.unwrap_or(eff_gid);
            eff_gname = sp.name.clone();
        } else if let Some(ref sp) = opts.group {
            eff_gid = sp.id.unwrap_or(eff_gid);
            eff_gname = sp.name.clone();
        }
    } else if let Some(ref sp) = opts.group {
        eff_gid = sp.id.unwrap_or(eff_gid);
        eff_gname = sp.name.clone();
    }
    let uname = if opts.numeric_owner {
        Vec::new()
    } else if let Some(n) = eff_uname {
        n
    } else {
        lookup_uid_in_passwd(passwd, eff_uid)
            .map(|s| s.to_vec())
            .unwrap_or_default()
    };
    let gname = if opts.numeric_owner {
        Vec::new()
    } else if let Some(n) = eff_gname {
        n
    } else {
        lookup_group_by_gid(group_db, eff_gid)
            .map(|s| s.to_vec())
            .unwrap_or_default()
    };

    let raw_perm = st.mode & 0o7777;
    let adj_perm = if is_sym {
        0o777
    } else if let Some(ref mc) = opts.mode_changes {
        mode_adjust(raw_perm, is_dir || typeflag == b'D', 0, mc) & 0o7777
    } else {
        raw_perm
    };
    let mtime = match opts.mtime {
        Some(m) if opts.clamp_mtime => st.mtime_sec.min(m),
        Some(m) => m,
        None => st.mtime_sec,
    };

    let mut extra_pax =
        if opts.format == TarFormat::Pax && (opts.xattrs || opts.acls || opts.selinux) {
            collect_member_pax_xattrs(sys, opts, input.fs_path, is_dir, is_sym, passwd, group_db)
        } else {
            Vec::new()
        };
    if opts.format == TarFormat::Pax {
        if let Some(dump_pay) = input.override_payload {
            extra_pax.push((b"GNU.dumpdir".to_vec(), dump_pay.to_vec()));
        }
    }

    let real_size: u64 = if let Some(pay) = input.override_payload {
        if typeflag == b'D' {
            pay.len() as u64
        } else {
            0
        }
    } else if is_reg && !is_hardlink_dup {
        st.size.max(0) as u64
    } else {
        0
    };

    let clean_disp = input.orig_aname.strip_suffix(b"/").unwrap_or(input.orig_aname);
    let mut disp_size = 0u64;
    let mut emitted = false;
    let mut dump_ok = true;

    if opts.sparse && is_reg && !is_hardlink_dup {
        let (scanned_real, s_map) =
            match scan_sparse_file_seek(sys, input.fs_path, real_size, opts.hole_detection) {
                Ok(res) => res,
                Err(errno) => {
                    let act = if opts.ignore_failed_read {
                        b"Warning: Cannot open".as_slice()
                    } else {
                        b"Cannot open".as_slice()
                    };
                    emit_stderr(sys, &format_prog_errno(prog, clean_disp, act, errno));
                    if !opts.ignore_failed_read {
                        *exit_status = 2;
                    }
                    return Ok(false);
                }
            };
        let sparse_data_len: u64 = s_map.iter().map(|p| p.1).sum();
        disp_size = scanned_real;

        let mut mv_name = aname.clone();
        let header_res = if opts.format == TarFormat::Pax && opts.sparse_version.0 >= 1 {
            match build_pax_sparse_v1_prefix(
                &aname,
                adj_perm,
                eff_uid,
                eff_gid,
                mtime,
                &uname,
                &gname,
                scanned_real,
                &s_map,
                sparse_data_len,
                pid,
                core::mem::take(&mut extra_pax),
                pax_cfg,
            ) {
                Ok((hdr, map_bytes, stored_sz)) => Ok((hdr, Some(map_bytes), stored_sz)),
                Err(e) => Err(e),
            }
        } else if opts.format == TarFormat::Pax {
            extra_pax.push((b"GNU.sparse.size".to_vec(), format!("{scanned_real}").into_bytes()));
            extra_pax.push((
                b"GNU.sparse.numblocks".to_vec(),
                format!("{}", s_map.len()).into_bytes(),
            ));
            if opts.sparse_version == (0, 0) || pax_cfg.is_deleted(b"GNU.sparse.map") {
                for &(o, l) in &s_map {
                    extra_pax.push((b"GNU.sparse.offset".to_vec(), format!("{o}").into_bytes()));
                    extra_pax.push((b"GNU.sparse.numbytes".to_vec(), format!("{l}").into_bytes()));
                }
                build_ustar_header_with_pax(
                    &aname,
                    b"",
                    adj_perm,
                    eff_uid,
                    eff_gid,
                    sparse_data_len,
                    mtime,
                    b'0',
                    &uname,
                    &gname,
                    TarFormat::Pax,
                    &extra_pax,
                    pax_cfg,
                )
                .map(|hdr| (hdr, None, sparse_data_len))
            } else {
                let mut mstr = Vec::new();
                for (idx, &(o, l)) in s_map.iter().enumerate() {
                    if idx > 0 {
                        mstr.push(b',');
                    }
                    mstr.extend_from_slice(format!("{o},{l}").as_bytes());
                }
                extra_pax.push((b"GNU.sparse.map".to_vec(), mstr));
                extra_pax.push((b"GNU.sparse.name".to_vec(), aname.clone()));
                let short_name = format_gnu_sparse_short_name(&aname, pid);
                mv_name = aname.clone();
                build_ustar_header_with_pax(
                    &short_name,
                    b"",
                    adj_perm,
                    eff_uid,
                    eff_gid,
                    sparse_data_len,
                    mtime,
                    b'0',
                    &uname,
                    &gname,
                    TarFormat::Pax,
                    &extra_pax,
                    pax_cfg,
                )
                .map(|hdr| (hdr, None, sparse_data_len))
            }
        } else {
            build_gnu_sparse_headers_only(
                &aname,
                adj_perm,
                eff_uid,
                eff_gid,
                mtime,
                &uname,
                &gname,
                scanned_real,
                &s_map,
                sparse_data_len,
                pax_cfg,
            )
            .map(|hdr| (hdr, None, sparse_data_len))
        };

        match header_res {
            Ok((hdr_bytes, map_bytes_opt, stored_sz)) => {
                sink.write_bytes(sys, &hdr_bytes)?;
                if let Some(ref map_bytes) = map_bytes_opt {
                    sink.write_bytes(sys, map_bytes)?;
                }
                sink.mv_begin_write(&mv_name, scanned_real, sparse_data_len);
                let mut shrank_emitted = false;
                if sparse_data_len > 0 {
                    let fd = match sys.open_file_read(input.fs_path) {
                        Ok(f) => f,
                        Err(errno) => {
                            emit_stderr(sys, &format_prog_errno(prog, clean_disp, b"Cannot open", errno));
                            *exit_status = 2;
                            return Err(2);
                        }
                    };
                    for &(sp_off, sp_len) in &s_map {
                        if sp_len == 0 {
                            continue;
                        }
                        if shrank_emitted {
                            sink.write_zeros(sys, sp_len as usize)?;
                            continue;
                        }
                        let _ = sys.lseek_set(fd, sp_off as i64);
                        let mut rem = sp_len;
                        while rem > 0 {
                            let to_read = (rem as usize).min(chunk_buf.len());
                            match sys.read_fd(fd, &mut chunk_buf[..to_read]) {
                                Ok(0) => {
                                    let shrank = sys
                                        .fstat_fd(fd)
                                        .map(|cst| scanned_real.saturating_sub(cst.size.max(0) as u64))
                                        .unwrap_or_else(|_| {
                                            scanned_real.saturating_sub(sp_off + (sp_len - rem))
                                        });
                                    if opts.warn_file_shrank {
                                        let noun = if shrank == 1 { "byte" } else { "bytes" };
                                        let msg = format!(
                                            "{}: {}: File shrank by {shrank} {noun}; padding with zeros\n",
                                            String::from_utf8_lossy(prog),
                                            String::from_utf8_lossy(clean_disp)
                                        );
                                        emit_stderr(sys, msg.as_bytes());
                                    }
                                    if !opts.ignore_failed_read && *exit_status == 0 {
                                        *exit_status = 1;
                                    }
                                    shrank_emitted = true;
                                    sink.write_zeros(sys, rem as usize)?;
                                    rem = 0;
                                }
                                Ok(n) => {
                                    sink.write_bytes(sys, &chunk_buf[..n])?;
                                    rem -= n as u64;
                                }
                                Err(_) => {
                                    let _ = sys.close_fd(fd);
                                    return Err(2);
                                }
                            }
                        }
                    }
                    let _ = sys.close_fd(fd);
                }
                let padded = ustar_pad_blocks_u64(stored_sz);
                if padded > stored_sz {
                    sink.write_zeros(sys, (padded - stored_sz) as usize)?;
                }
                sink.mv_end();
                emitted = true;
            }
            Err(msg) => {
                let full = format!(
                    "{}: {}: {}\n",
                    String::from_utf8_lossy(prog),
                    String::from_utf8_lossy(&aname),
                    String::from_utf8_lossy(&msg)
                );
                emit_stderr(sys, full.as_bytes());
                *exit_status = 2;
                dump_ok = false;
            }
        }
    } else {
        let hdr_res = build_ustar_header_with_pax(
            &aname,
            &linkname,
            adj_perm,
            eff_uid,
            eff_gid,
            real_size,
            mtime,
            typeflag,
            &uname,
            &gname,
            opts.format,
            &extra_pax,
            pax_cfg,
        );
        match hdr_res {
            Ok(hdr_bytes) => {
                sink.write_bytes(sys, &hdr_bytes)?;
                disp_size = real_size;
                if let Some(pay) = input.override_payload {
                    if typeflag == b'D' && !pay.is_empty() {
                        sink.mv_begin_write(&aname, real_size, real_size);
                        sink.write_bytes(sys, pay)?;
                        let padded = ustar_pad_blocks_u64(real_size);
                        if padded > real_size {
                            sink.write_zeros(sys, (padded - real_size) as usize)?;
                        }
                        sink.mv_end();
                    }
                } else if real_size > 0 {
                    sink.mv_begin_write(&aname, real_size, real_size);
                    let fd = match sys.open_file_read(input.fs_path) {
                        Ok(f) => f,
                        Err(errno) => {
                            emit_stderr(sys, &format_prog_errno(prog, clean_disp, b"Cannot open", errno));
                            *exit_status = 2;
                            return Err(2);
                        }
                    };
                    let mut rem = real_size;
                    let mut shrank_emitted = false;
                    while rem > 0 {
                        let to_read = (rem as usize).min(chunk_buf.len());
                        match sys.read_fd(fd, &mut chunk_buf[..to_read]) {
                            Ok(0) => {
                                let shrank = sys
                                    .fstat_fd(fd)
                                    .map(|cst| real_size.saturating_sub(cst.size.max(0) as u64))
                                    .unwrap_or(rem);
                                if opts.warn_file_shrank {
                                    let noun = if shrank == 1 { "byte" } else { "bytes" };
                                    let msg = format!(
                                        "{}: {}: File shrank by {shrank} {noun}; padding with zeros\n",
                                        String::from_utf8_lossy(prog),
                                        String::from_utf8_lossy(clean_disp)
                                    );
                                    emit_stderr(sys, msg.as_bytes());
                                }
                                if !opts.ignore_failed_read && *exit_status == 0 {
                                    *exit_status = 1;
                                }
                                shrank_emitted = true;
                                sink.write_zeros(sys, rem as usize)?;
                                rem = 0;
                            }
                            Ok(n) => {
                                sink.write_bytes(sys, &chunk_buf[..n])?;
                                rem -= n as u64;
                            }
                            Err(_) => {
                                let _ = sys.close_fd(fd);
                                return Err(2);
                            }
                        }
                    }
                    if !shrank_emitted {
                        if let Ok(post_st) = sys.fstat_fd(fd) {
                            if (post_st.size.max(0) as u64 != real_size)
                                || (post_st.ctime_sec, post_st.ctime_nsec)
                                    != (st.ctime_sec, st.ctime_nsec)
                            {
                                if opts.warn_file_changed {
                                    let msg = format!(
                                        "{}: {}: file changed as we read it\n",
                                        String::from_utf8_lossy(prog),
                                        String::from_utf8_lossy(clean_disp)
                                    );
                                    emit_stderr(sys, msg.as_bytes());
                                }
                                if !opts.ignore_failed_read && *exit_status == 0 {
                                    *exit_status = 1;
                                }
                            }
                        }
                    }
                    let _ = sys.close_fd(fd);
                    let padded = ustar_pad_blocks_u64(real_size);
                    if padded > real_size {
                        sink.write_zeros(sys, (padded - real_size) as usize)?;
                    }
                    sink.mv_end();
                }
                emitted = true;
            }
            Err(msg) => {
                let full = format!(
                    "{}: {}: {}\n",
                    String::from_utf8_lossy(prog),
                    String::from_utf8_lossy(&aname),
                    String::from_utf8_lossy(&msg)
                );
                emit_stderr(sys, full.as_bytes());
                *exit_status = 2;
                dump_ok = false;
            }
        }
    }

    if emitted {
        created_paths.push(input.fs_remove_path.to_vec());
        if opts.verbose > 0 {
            let mut disp_name = if opts.show_transformed {
                aname
            } else {
                input.orig_aname.to_vec()
            };
            if (is_dir || typeflag == b'D') && !disp_name.ends_with(b"/") {
                disp_name.push(b'/');
            }
            if emit_verbose_line(
                sys,
                opts,
                prog,
                to_stdout_archive,
                idx_buf,
                ugswidth,
                None,
                &disp_name,
                adj_perm,
                eff_uid,
                eff_gid,
                disp_size,
                mtime,
                typeflag,
                &linkname,
                &uname,
                &gname,
                opts.format == TarFormat::V7,
            )
            .is_err()
            {
                return Err(2);
            }
        }
    }
    Ok(dump_ok)
}

#[allow(clippy::too_many_arguments)]
fn stream_create_lazy_rec(
    sys: &mut dyn Sys,
    fs_root: &[u8],
    fs_remove: &[u8],
    orig_aname: &[u8],
    top_level: bool,
    opts: &TarOpts,
    excl_set: &ExcludeSet,
    pos_rec: bool,
    root_dev: Option<u64>,
    archive_abs: Option<&[u8]>,
    stripped_leading: &mut bool,
    sink: &mut ArchiveSink,
    to_stdout_archive: bool,
    idx_buf: &mut Vec<u8>,
    ugswidth: &mut usize,
    prog: &[u8],
    passwd: &[u8],
    group_db: &[u8],
    created_paths: &mut Vec<Vec<u8>>,
    exit_status: &mut i32,
    hardlinks: &mut BTreeMap<(u64, u64), (Vec<u8>, u64, u64)>,
    pax_cfg: &PaxSettings,
    pid: i32,
    chunk_buf: &mut [u8],
) -> Result<(), i32> {
    let clean_check = if opts.absolute_names {
        orig_aname.to_vec()
    } else {
        let (s, did_strip) = strip_leading_slashes(orig_aname);
        if did_strip && !*stripped_leading {
            *stripped_leading = true;
            let msg = format!(
                "{}: Removing leading `/' from member names\n",
                String::from_utf8_lossy(prog)
            );
            emit_stderr(sys, msg.as_bytes());
        }
        s
    };
    if excl_set.matches(&clean_check) {
        return Ok(());
    }
    let clean_disp = orig_aname.strip_suffix(b"/").unwrap_or(orig_aname);
    let st = match sys.stat(fs_root, opts.dereference) {
        Ok(s) => s,
        Err(errno) => {
            if !top_level && errno == 2 {
                if opts.warn_file_removed {
                    let msg = format!(
                        "{}: {}: File removed before we read it\n",
                        String::from_utf8_lossy(prog),
                        String::from_utf8_lossy(clean_disp)
                    );
                    emit_stderr(sys, msg.as_bytes());
                }
                if !opts.ignore_failed_read && *exit_status == 0 {
                    *exit_status = 1;
                }
            } else {
                let action = if opts.ignore_failed_read {
                    b"Warning: Cannot stat".as_slice()
                } else {
                    b"Cannot stat".as_slice()
                };
                emit_stderr(sys, &format_prog_errno(prog, clean_disp, action, errno));
                if !opts.ignore_failed_read {
                    *exit_status = 2;
                }
            }
            return Ok(());
        }
    };
    if let Some(rd) = root_dev {
        if opts.one_file_system && st.dev != rd {
            return Ok(());
        }
    }
    if let Some(arch) = archive_abs {
        let clean_fs = fs_root.strip_prefix(b"./").unwrap_or(fs_root);
        let clean_arch = arch.strip_prefix(b"./").unwrap_or(arch);
        if clean_fs == clean_arch || arch == clean_check {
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
    let is_reg = (st.mode & 0o170000) == 0o100000;
    if is_reg {
        match sys.open_file_read(fs_root) {
            Ok(fd) => {
                let _ = sys.close_fd(fd);
            }
            Err(errno) => {
                if !top_level && errno == 2 {
                    if opts.warn_file_removed {
                        let msg = format!(
                            "{}: {}: File removed before we read it\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(clean_disp)
                        );
                        emit_stderr(sys, msg.as_bytes());
                    }
                    if !opts.ignore_failed_read && *exit_status == 0 {
                        *exit_status = 1;
                    }
                } else {
                    let action = if opts.ignore_failed_read {
                        b"Warning: Cannot open".as_slice()
                    } else {
                        b"Cannot open".as_slice()
                    };
                    emit_stderr(sys, &format_prog_errno(prog, clean_disp, action, errno));
                    if !opts.ignore_failed_read {
                        *exit_status = 2;
                    }
                }
                return Ok(());
            }
        }
    }

    let mut aname = orig_aname.to_vec();
    if is_dir && !aname.ends_with(b"/") {
        aname.push(b'/');
    }
    let mut skip_children = false;
    let mut skip_tag_file: Option<Vec<u8>> = None;
    if is_dir {
        if let Some((kind, warn_msg)) =
            check_dir_exclude_tags(sys, fs_root, &aname, &opts.exclude_tags, prog)
        {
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
                        .find(|r| {
                            r.kind == kind && sys.stat(&join_path(fs_root, &r.filename), false).is_ok()
                        })
                        .map(|r| r.filename.clone());
                    skip_tag_file = fname;
                }
            }
        }
    }

    let dump_ok = stream_one_member(
        sys,
        opts,
        &SingleDumpInput {
            fs_path: fs_root,
            fs_remove_path: fs_remove,
            orig_aname: &aname,
            st: &st,
            override_typeflag: None,
            override_payload: None,
        },
        sink,
        to_stdout_archive,
        idx_buf,
        ugswidth,
        prog,
        passwd,
        group_db,
        created_paths,
        exit_status,
        hardlinks,
        pax_cfg,
        pid,
        chunk_buf,
    )?;

    if !dump_ok && is_dir {
        return Ok(());
    }

    if let Some(tag_name) = skip_tag_file {
        let child_fs = join_path(fs_root, &tag_name);
        let child_rm = join_path(fs_remove, &tag_name);
        let child_arch = if aname.ends_with(b"/") {
            let mut v = aname.clone();
            v.extend_from_slice(&tag_name);
            v
        } else {
            join_path(&aname, &tag_name)
        };
        if let Ok(tst) = sys.stat(&child_fs, opts.dereference) {
            let _ = stream_one_member(
                sys,
                opts,
                &SingleDumpInput {
                    fs_path: &child_fs,
                    fs_remove_path: &child_rm,
                    orig_aname: &child_arch,
                    st: &tst,
                    override_typeflag: None,
                    override_payload: None,
                },
                sink,
                to_stdout_archive,
                idx_buf,
                ugswidth,
                prog,
                passwd,
                group_db,
                created_paths,
                exit_status,
                hardlinks,
                pax_cfg,
                pid,
                chunk_buf,
            )?;
        }
    }

    if is_dir && pos_rec && !skip_children {
        let mut entries = match sys.read_dir(fs_root) {
            Ok(e) => e,
            Err(errno) => {
                let action = if opts.ignore_failed_read {
                    b"Warning: Cannot open".as_slice()
                } else {
                    b"Cannot open".as_slice()
                };
                emit_stderr(sys, &format_prog_errno(prog, clean_disp, action, errno));
                if !opts.ignore_failed_read {
                    *exit_status = 2;
                }
                return Ok(());
            }
        };
        if opts.sort_name {
            entries.sort_by(|a, b| a.0.cmp(&b.0));
        }
        let next_dev = root_dev.or(Some(st.dev));
        for (child, _) in entries {
            if child == b"." || child == b".." {
                continue;
            }
            let child_fs = join_path(fs_root, &child);
            let child_rm = join_path(fs_remove, &child);
            let child_arch = if orig_aname.ends_with(b"/") {
                let mut v = orig_aname.to_vec();
                v.extend_from_slice(&child);
                v
            } else {
                join_path(orig_aname, &child)
            };
            stream_create_lazy_rec(
                sys,
                &child_fs,
                &child_rm,
                &child_arch,
                false,
                opts,
                excl_set,
                pos_rec,
                next_dev,
                archive_abs,
                stripped_leading,
                sink,
                to_stdout_archive,
                idx_buf,
                ugswidth,
                prog,
                passwd,
                group_db,
                created_paths,
                exit_status,
                hardlinks,
                pax_cfg,
                pid,
                chunk_buf,
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn stream_members_to_sink(
    sys: &mut dyn Sys,
    opts: &TarOpts,
    collected: Vec<CollectedItem>,
    sink: &mut ArchiveSink,
    to_stdout_archive: bool,
    idx_buf: &mut Vec<u8>,
    ugswidth: &mut usize,
    prog: &[u8],
    passwd: &[u8],
    group_db: &[u8],
    created_paths: &mut Vec<Vec<u8>>,
    exit_status: &mut i32,
    hardlinks: &mut BTreeMap<(u64, u64), (Vec<u8>, u64, u64)>,
) -> Result<(), i32> {
    let pax_cfg = PaxSettings::from_options(&opts.pax_options);
    let pid = sys.getpid();
    let mut chunk_buf = vec![0u8; 64 * 1024];
    let mut failed_dir_prefixes: Vec<Vec<u8>> = Vec::new();

    for item in collected {
        let is_dir = (item.st.mode & 0o170000) == 0o040000;
        if failed_dir_prefixes
            .iter()
            .any(|pfx| item.orig_aname.starts_with(pfx.as_slice()))
        {
            continue;
        }
        let ok = stream_one_member(
            sys,
            opts,
            &SingleDumpInput {
                fs_path: &item.fs_path,
                fs_remove_path: &item.fs_remove_path,
                orig_aname: &item.orig_aname,
                st: &item.st,
                override_typeflag: None,
                override_payload: None,
            },
            sink,
            to_stdout_archive,
            idx_buf,
            ugswidth,
            prog,
            passwd,
            group_db,
            created_paths,
            exit_status,
            hardlinks,
            &pax_cfg,
            pid,
            &mut chunk_buf,
        )?;
        if !ok && is_dir {
            failed_dir_prefixes.push(item.orig_aname);
        }
    }
    Ok(())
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
        CompressKind::Bzip2 => Ok(rustbox_core::bzip2::bzip2_compress(&data, 9)),
        CompressKind::Lzip => run_ext(sys, b"lzip", &[b"lzip"], &data),
        CompressKind::Lzop => run_ext(sys, b"lzop", &[b"lzop"], &data),
        CompressKind::Custom => {
            let cmd = opts.compress_prog.as_deref().unwrap_or(b"");
            run_ext(sys, cmd, &[cmd], &data)
        }
    }
}

fn effective_compress_kind(opts: &TarOpts) -> CompressKind {
    if opts.compress == CompressKind::Auto {
        opts.archive
            .as_deref()
            .and_then(parse_compress_kind)
            .unwrap_or(CompressKind::None)
    } else {
        opts.compress
    }
}

fn maybe_decompress(
    sys: &mut dyn Sys,
    prog: &[u8],
    opts: &TarOpts,
    raw: Vec<u8>,
) -> Result<Vec<u8>, i32> {
    let run_ext_dec = |sys: &mut dyn Sys, cmd: &[u8], argv: &[&[u8]], input: &[u8]| -> Result<Vec<u8>, i32> {
        match sys.fork_exec_stdio(cmd, argv, None, Some(input), true, true, None) {
            Ok((0, out, _)) => Ok(out),
            Ok((code, _, _)) => {
                let c = if code > 0 { code } else { 2 };
                let msg = format!(
                    "{}: Child returned status {c}\n{}: Error is not recoverable: exiting now\n",
                    String::from_utf8_lossy(prog),
                    String::from_utf8_lossy(prog)
                );
                emit_stderr(sys, msg.as_bytes());
                Err(2)
            }
            Err(_) => {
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
    match opts.compress {
        CompressKind::Gzip => {
            return crate::gzip_cmd::gzip_decompress_bytes(&raw).map_err(|_| {
                let msg = format!(
                    "{}: Child returned status 1\n{}: Error is not recoverable: exiting now\n",
                    String::from_utf8_lossy(prog),
                    String::from_utf8_lossy(prog)
                );
                emit_stderr(sys, msg.as_bytes());
                2
            });
        }
        CompressKind::Bzip2 => {
            return rustbox_core::bzip2::bzip2_decompress(&raw).map_err(|_| {
                let msg = format!(
                    "{}: Child returned status 1\n{}: Error is not recoverable: exiting now\n",
                    String::from_utf8_lossy(prog),
                    String::from_utf8_lossy(prog)
                );
                emit_stderr(sys, msg.as_bytes());
                2
            });
        }
        CompressKind::Xz => {
            return crate::xz_cmd::xz_decompress_bytes(&raw).map_err(|_| {
                let msg = format!(
                    "{}: Child returned status 1\n{}: Error is not recoverable: exiting now\n",
                    String::from_utf8_lossy(prog),
                    String::from_utf8_lossy(prog)
                );
                emit_stderr(sys, msg.as_bytes());
                2
            });
        }
        CompressKind::Lzip => return run_ext_dec(sys, b"lzip", &[b"lzip", b"-d"], &raw),
        CompressKind::Lzop => return run_ext_dec(sys, b"lzop", &[b"lzop", b"-d"], &raw),
        CompressKind::Zstd => {
            return crate::zstd_cmd::zstd_decompress_bytes(&raw).map_err(|_| {
                let msg = format!(
                    "{}: Child returned status 1\n{}: Error is not recoverable: exiting now\n",
                    String::from_utf8_lossy(prog),
                    String::from_utf8_lossy(prog)
                );
                emit_stderr(sys, msg.as_bytes());
                2
            });
        }
        CompressKind::None | CompressKind::Auto | CompressKind::Custom => {}
    }

    if raw.starts_with(b"\x1f\x8b") {
        crate::gzip_cmd::gzip_decompress_bytes(&raw).map_err(|_| 2)
    } else if raw.starts_with(b"BZh") {
        rustbox_core::bzip2::bzip2_decompress(&raw).map_err(|_| 2)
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

#[derive(Default)]
struct PaxAccum {
    kv: BTreeMap<Vec<u8>, Vec<u8>>,
    v00_offsets: Vec<u64>,
    v00_numbytes: Vec<u64>,
    xattrs: Vec<(Vec<u8>, Vec<u8>)>,
    acl_access: Option<Vec<u8>>,
    acl_default: Option<Vec<u8>>,
    selinux_ctx: Option<Vec<u8>>,
    volume_label: Option<Vec<u8>>,
    dumpdir: Option<Vec<u8>>,
}

impl PaxAccum {
    fn clear_per_file(&mut self) {
        self.kv.clear();
        self.v00_offsets.clear();
        self.v00_numbytes.clear();
        self.xattrs.clear();
        self.acl_access = None;
        self.acl_default = None;
        self.selinux_ctx = None;
        self.dumpdir = None;
    }

    fn apply_record(&mut self, key: &[u8], val: &[u8]) {
        if key == b"GNU.sparse.offset" {
            if let Some(n) = core::str::from_utf8(val).ok().and_then(|s| s.parse::<u64>().ok()) {
                self.v00_offsets.push(n);
            }
        } else if key == b"GNU.sparse.numbytes" {
            if let Some(n) = core::str::from_utf8(val).ok().and_then(|s| s.parse::<u64>().ok()) {
                self.v00_numbytes.push(n);
            }
        } else if let Some(attr) = decode_xattr_key(key) {
            self.xattrs.push((attr, val.to_vec()));
        } else if key == b"SCHILY.acl.access" {
            self.acl_access = Some(val.to_vec());
        } else if key == b"SCHILY.acl.default" {
            self.acl_default = Some(val.to_vec());
        } else if key == b"RHT.security.selinux" {
            self.selinux_ctx = Some(val.to_vec());
        } else if key == b"GNU.volume.label" {
            self.volume_label = Some(val.to_vec());
        } else if key == b"GNU.dumpdir" {
            self.dumpdir = Some(val.to_vec());
        } else {
            self.kv.insert(key.to_vec(), val.to_vec());
        }
    }
}

fn parse_pax_records(data: &[u8], out: &mut PaxAccum) {
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(sp) = data[pos..].iter().position(|&b| b == b' ') else {
            break;
        };
        let Ok(len) = core::str::from_utf8(&data[pos..pos + sp])
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .ok_or(())
        else {
            break;
        };
        if len == 0 || pos + len > data.len() {
            break;
        }
        let end = pos + len;
        let rec_end = if end > pos + sp + 1 && data[end - 1] == b'\n' {
            end - 1
        } else {
            end
        };
        let rec = &data[pos + sp + 1..rec_end];
        if let Some(eq) = rec.iter().position(|&b| b == b'=') {
            out.apply_record(&rec[..eq], &rec[eq + 1..]);
        }
        pos = end;
    }
}

enum SourceKind {
    Buffer { data: Vec<u8>, pos: usize },
    Fd { fd: i32, seekable: bool, eof: bool },
    ChildPipe { fd: i32, pid: i32, eof: bool },
    Stdin { eof: bool },
}

struct ArchiveSource {
    kind: SourceKind,
    pending: Vec<u8>,
    pending_off: usize,
    stream_pos: u64,
    first_read_done: bool,
    record_size: usize,
    use_record_reads: bool,
    warn_record_size: bool,
    read_full_records: bool,
    checkpoint: Option<usize>,
    checkpoint_actions: Vec<CheckpointAction>,
    checkpoint_count: usize,
    start_sec: i64,
    archives: Vec<Vec<u8>>,
    arch_cursor: usize,
    looped: bool,
    multi_volume: bool,
    active_mv: Option<(Vec<u8>, u64, u64)>,
    mv_consumed_acc: u64,
    prog: Vec<u8>,
}

impl ArchiveSource {
    fn open(
        sys: &mut dyn Sys,
        prog: &[u8],
        opts: &TarOpts,
        start_sec: i64,
    ) -> Result<Self, i32> {
        let rec_size = opts.blocking_factor.max(1) * 512;
        let use_record_reads = opts.checkpoint.is_some()
            || opts.multi_volume
            || opts.block_number
            || opts.archives.len() > 1;
        match opts.archive.as_deref() {
            None | Some(b"-") => {
                let mut head = [0u8; 512];
                let mut n = 0usize;
                let mut eof = false;
                while n < 512 {
                    match sys.read_stdin(&mut head[n..]) {
                        Ok(0) => {
                            eof = true;
                            break;
                        }
                        Ok(r) => n += r,
                        Err(_) => return Err(2),
                    }
                }
                let has_magic = head[..n].starts_with(b"\x1f\x8b")
                    || head[..n].starts_with(b"BZh")
                    || head[..n].starts_with(b"\xfd7zXZ\0")
                    || head[..n].starts_with(b"LZIP")
                    || head[..n].starts_with(b"\x89LZO\0")
                    || head[..n].starts_with(b"\x28\xb5\x2f\xfd");
                let need_decomp =
                    has_magic || !matches!(opts.compress, CompressKind::None | CompressKind::Auto);
                if need_decomp {
                    let mut all = head[..n].to_vec();
                    if !eof {
                        all.extend_from_slice(&read_all_stdin(sys).map_err(|_| 2)?);
                    }
                    let dec = maybe_decompress(sys, prog, opts, all)?;
                    return Ok(Self {
                        kind: SourceKind::Buffer { data: dec, pos: 0 },
                        pending: Vec::new(),
                        pending_off: 0,
                        stream_pos: 0,
                        first_read_done: true,
                        record_size: rec_size,
                        use_record_reads,
                        warn_record_size: opts.warn_record_size,
                        read_full_records: opts.read_full_records,
                        checkpoint: opts.checkpoint,
                        checkpoint_actions: opts.checkpoint_actions.clone(),
                        checkpoint_count: 0,
                        start_sec,
                        archives: opts.archives.clone(),
                        arch_cursor: 0,
                        looped: false,
                        multi_volume: opts.multi_volume,
                        active_mv: None,
                        mv_consumed_acc: 0,
                        prog: prog.to_vec(),
                    });
                }
                Ok(Self {
                    kind: SourceKind::Stdin { eof },
                    pending: head[..n].to_vec(),
                    pending_off: 0,
                    stream_pos: 0,
                    first_read_done: true,
                    record_size: rec_size,
                    use_record_reads,
                    warn_record_size: opts.warn_record_size,
                    read_full_records: opts.read_full_records,
                    checkpoint: opts.checkpoint,
                    checkpoint_actions: opts.checkpoint_actions.clone(),
                    checkpoint_count: 0,
                    start_sec,
                    archives: opts.archives.clone(),
                    arch_cursor: 0,
                    looped: false,
                    multi_volume: opts.multi_volume,
                    active_mv: None,
                    mv_consumed_acc: 0,
                    prog: prog.to_vec(),
                })
            }
            Some(path) => {
                let fd = match sys.open_file_read(path) {
                    Ok(f) => f,
                    Err(errno) => {
                        emit_stderr(sys, &format_prog_errno(prog, path, b"Cannot open", errno));
                        let mut fatal = prog.to_vec();
                        fatal.extend_from_slice(b": Error is not recoverable: exiting now\n");
                        emit_stderr(sys, &fatal);
                        return Err(2);
                    }
                };
                let seekable = matches!(
                    sys.stat(path, true),
                    Ok(st) if (st.mode & 0o170000) == 0o100000
                );
                let mut head = [0u8; 512];
                let n = match sys.read_fd(fd, &mut head) {
                    Ok(r) => r,
                    Err(_) => {
                        let _ = sys.close_fd(fd);
                        return Err(2);
                    }
                };
                let det = if head[..n].starts_with(b"\x1f\x8b") {
                    Some(CompressKind::Gzip)
                } else if head[..n].starts_with(b"BZh") {
                    Some(CompressKind::Bzip2)
                } else if head[..n].starts_with(b"\xfd7zXZ\0") {
                    Some(CompressKind::Xz)
                } else if head[..n].starts_with(b"LZIP") {
                    Some(CompressKind::Lzip)
                } else if head[..n].starts_with(b"\x89LZO\0") {
                    Some(CompressKind::Lzop)
                } else if head[..n].starts_with(b"\x28\xb5\x2f\xfd") {
                    Some(CompressKind::Zstd)
                } else {
                    None
                };
                let comp = if !matches!(opts.compress, CompressKind::None | CompressKind::Auto) {
                    opts.compress
                } else if opts.compress == CompressKind::Auto || opts.compress == CompressKind::None {
                    det.unwrap_or(CompressKind::None)
                } else {
                    CompressKind::None
                };

                let ext_prog: Option<&'static [u8]> = match comp {
                    CompressKind::Gzip => Some(b"gzip"),
                    CompressKind::Bzip2 => Some(b"bzip2"),
                    CompressKind::Lzip => Some(b"lzip"),
                    CompressKind::Lzop => Some(b"lzop"),
                    CompressKind::Xz => Some(b"xz"),
                    CompressKind::Zstd => Some(b"zstd"),
                    _ => None,
                };
                if comp != CompressKind::None {
                    if let Some(cprog) = ext_prog {
                        let _ = sys.lseek_set(fd, 0);
                        match sys.spawn_sort_compressor(cprog, fd, true) {
                            Ok((pipe_fd, pid)) => {
                                let _ = sys.close_fd(fd);
                                return Ok(Self {
                                    kind: SourceKind::ChildPipe {
                                        fd: pipe_fd,
                                        pid,
                                        eof: false,
                                    },
                                    pending: Vec::new(),
                                    pending_off: 0,
                                    stream_pos: 0,
                                    first_read_done: false,
                                    record_size: rec_size,
                                    use_record_reads,
                                    warn_record_size: opts.warn_record_size,
                                    read_full_records: opts.read_full_records,
                                    checkpoint: opts.checkpoint,
                                    checkpoint_actions: opts.checkpoint_actions.clone(),
                                    checkpoint_count: 0,
                                    start_sec,
                                    archives: opts.archives.clone(),
                                    arch_cursor: 0,
                                    looped: false,
                                    multi_volume: opts.multi_volume,
                                    active_mv: None,
                                    mv_consumed_acc: 0,
                                    prog: prog.to_vec(),
                                });
                            }
                            Err(_) => {}
                        }
                    }
                    let _ = sys.close_fd(fd);
                    let raw = sys.read_file(path).map_err(|_| 2)?;
                    let dec = maybe_decompress(sys, prog, opts, raw)?;
                    return Ok(Self {
                        kind: SourceKind::Buffer { data: dec, pos: 0 },
                        pending: Vec::new(),
                        pending_off: 0,
                        stream_pos: 0,
                        first_read_done: true,
                        record_size: rec_size,
                        use_record_reads,
                        warn_record_size: opts.warn_record_size,
                        read_full_records: opts.read_full_records,
                        checkpoint: opts.checkpoint,
                        checkpoint_actions: opts.checkpoint_actions.clone(),
                        checkpoint_count: 0,
                        start_sec,
                        archives: opts.archives.clone(),
                        arch_cursor: 0,
                        looped: false,
                        multi_volume: opts.multi_volume,
                        active_mv: None,
                        mv_consumed_acc: 0,
                        prog: prog.to_vec(),
                    });
                }

                if use_record_reads {
                    let _ = sys.lseek_set(fd, 0);
                    return Ok(Self {
                        kind: SourceKind::Fd {
                            fd,
                            seekable,
                            eof: false,
                        },
                        pending: Vec::new(),
                        pending_off: 0,
                        stream_pos: 0,
                        first_read_done: false,
                        record_size: rec_size,
                        use_record_reads,
                        warn_record_size: opts.warn_record_size,
                        read_full_records: opts.read_full_records,
                        checkpoint: opts.checkpoint,
                        checkpoint_actions: opts.checkpoint_actions.clone(),
                        checkpoint_count: 0,
                        start_sec,
                        archives: opts.archives.clone(),
                        arch_cursor: 0,
                        looped: false,
                        multi_volume: opts.multi_volume,
                        active_mv: None,
                        mv_consumed_acc: 0,
                        prog: prog.to_vec(),
                    });
                }

                Ok(Self {
                    kind: SourceKind::Fd {
                        fd,
                        seekable,
                        eof: n == 0,
                    },
                    pending: head[..n].to_vec(),
                    pending_off: 0,
                    stream_pos: 0,
                    first_read_done: true,
                    record_size: rec_size,
                    use_record_reads,
                    warn_record_size: opts.warn_record_size,
                    read_full_records: opts.read_full_records,
                    checkpoint: opts.checkpoint,
                    checkpoint_actions: opts.checkpoint_actions.clone(),
                    checkpoint_count: 0,
                    start_sec,
                    archives: opts.archives.clone(),
                    arch_cursor: 0,
                    looped: false,
                    multi_volume: opts.multi_volume,
                    active_mv: None,
                    mv_consumed_acc: 0,
                    prog: prog.to_vec(),
                })
            }
        }
    }

    fn mv_begin_read(&mut self, name: &[u8], sizetotal: u64, sizeleft: u64) {
        if self.multi_volume {
            self.active_mv = Some((name.to_vec(), sizetotal, sizeleft));
            self.mv_consumed_acc = 0;
        }
    }

    fn mv_end(&mut self) {
        if self.multi_volume {
            self.active_mv = None;
            self.mv_consumed_acc = 0;
        }
    }

    fn mv_advance(&mut self, bytes: u64) {
        if let Some((_, _, ref mut sizeleft)) = self.active_mv {
            self.mv_consumed_acc += bytes;
            let blocks = self.mv_consumed_acc / 512;
            if blocks > 0 {
                self.mv_consumed_acc %= 512;
                *sizeleft = sizeleft.saturating_sub(blocks * 512);
            }
        }
    }

    fn run_read_checkpoint(&mut self, sys: &mut dyn Sys) {
        if let Some(interval) = self.checkpoint {
            self.checkpoint_count += 1;
            if interval > 0 && self.checkpoint_count % interval == 0 {
                let cp = self.checkpoint_count;
                let acts = self.checkpoint_actions.clone();
                let prog = self.prog.clone();
                let start_sec = self.start_sec;
                let arch_nm = self
                    .archives
                    .get(self.arch_cursor)
                    .map(|v| v.as_slice())
                    .unwrap_or(b"-")
                    .to_vec();
                execute_checkpoint_actions(sys, &prog, &acts, false, cp, start_sec, &arch_nm);
            }
        }
    }

    fn prompt_next_volume(&mut self, sys: &mut dyn Sys) -> Result<(), i32> {
        loop {
            let prompt_msg = format!(
                "Prepare volume #{} for '{}' and hit return: ",
                self.arch_cursor + 2,
                String::from_utf8_lossy(&self.archives[self.arch_cursor])
            );
            emit_stderr(sys, prompt_msg.as_bytes());
            let mut line = Vec::new();
            let mut b = [0u8; 1];
            loop {
                match sys.read_stdin(&mut b) {
                    Ok(0) => {
                        if line.is_empty() {
                            let msg = format!(
                                "{}: EOF where user reply was expected\n",
                                String::from_utf8_lossy(&self.prog)
                            );
                            emit_stderr(sys, msg.as_bytes());
                            return Err(2);
                        }
                        break;
                    }
                    Ok(_) => {
                        if b[0] == b'\n' {
                            break;
                        }
                        line.push(b[0]);
                    }
                    Err(_) => return Err(2),
                }
            }
            match line.first().copied() {
                None | Some(b'\r') | Some(b'y') | Some(b'Y') => return Ok(()),
                Some(b'q') | Some(b'Q') => {
                    let msg = format!(
                        "{}: No new volume; exiting.\n\n",
                        String::from_utf8_lossy(&self.prog)
                    );
                    emit_stderr(sys, msg.as_bytes());
                    return Err(2);
                }
                Some(b'n') | Some(b'N') => {
                    let rest = line[1..].trim_ascii();
                    if !rest.is_empty() {
                        self.archives[self.arch_cursor] = rest.to_vec();
                        return Ok(());
                    }
                    emit_stderr(sys, b"File name not specified. Try again.\n");
                }
                _ => {
                    emit_stderr(sys, b"Invalid input. Type ? for help.\n");
                }
            }
        }
    }

    fn read_record_exact_from(
        sys: &mut dyn Sys,
        fd: Option<i32>,
        rec_size: usize,
        out: &mut Vec<u8>,
    ) -> Result<(usize, bool), i32> {
        let start = out.len();
        out.resize(start + rec_size, 0);
        let mut got = 0usize;
        let mut hit_eof = false;
        while got < rec_size {
            let res = if let Some(f) = fd {
                sys.read_fd(f, &mut out[start + got..start + rec_size])
            } else {
                sys.read_stdin(&mut out[start + got..start + rec_size])
            };
            match res {
                Ok(0) => {
                    hit_eof = true;
                    break;
                }
                Ok(nr) => got += nr,
                Err(_) => {
                    out.truncate(start);
                    return Err(2);
                }
            }
        }
        out.truncate(start + got);
        Ok((got, hit_eof))
    }

    fn try_new_volume(&mut self, sys: &mut dyn Sys) -> Result<usize, i32> {
        if !self.multi_volume || self.archives.is_empty() {
            return Ok(0);
        }
        loop {
            if let SourceKind::Fd { fd, .. } = self.kind {
                if fd >= 0 {
                    let _ = sys.close_fd(fd);
                }
            }
            self.arch_cursor += 1;
            if self.arch_cursor >= self.archives.len() {
                self.arch_cursor = 0;
                self.looped = true;
            }
            let mut prompt = self.looped;
            let (fd_opt, seekable, rec, hit_eof) = loop {
                if prompt {
                    self.prompt_next_volume(sys)?;
                }
                let next_path = self.archives[self.arch_cursor].clone();
                if next_path == b"-" {
                    self.read_full_records = true;
                    let mut buf = Vec::new();
                    let (got, heof) = Self::read_record_exact_from(
                        sys,
                        None,
                        self.record_size.max(512),
                        &mut buf,
                    )?;
                    if got == 0 {
                        prompt = true;
                        continue;
                    }
                    break (None, false, buf, heof);
                }
                let fd = match sys.open_file_read(&next_path) {
                    Ok(f) => f,
                    Err(errno) => {
                        emit_stderr(
                            sys,
                            &format_prog_errno(&self.prog, &next_path, b"Cannot open", errno),
                        );
                        prompt = true;
                        continue;
                    }
                };
                let seekable = matches!(
                    sys.stat(&next_path, true),
                    Ok(st) if (st.mode & 0o170000) == 0o100000
                );
                let mut buf = Vec::new();
                match Self::read_record_exact_from(sys, Some(fd), self.record_size.max(512), &mut buf)
                {
                    Ok((got, heof)) if got >= 512 => break (Some(fd), seekable, buf, heof),
                    Ok(_) => {
                        let _ = sys.close_fd(fd);
                        prompt = true;
                    }
                    Err(e) => {
                        let _ = sys.close_fd(fd);
                        return Err(e);
                    }
                }
            };

            let mut vol_buf = rec;
            let mut vol_eof = hit_eof;
            let rec_sz = self.record_size.max(512);
            let ensure_bytes =
                |vb: &mut Vec<u8>, veof: &mut bool, need: usize, sys: &mut dyn Sys| -> Result<(), i32> {
                    while vb.len() < need && !*veof {
                        let (g, heof) = Self::read_record_exact_from(sys, fd_opt, rec_sz, vb)?;
                        *veof = heof;
                        if g == 0 {
                            break;
                        }
                    }
                    Ok(())
                };

            let mut off = 0usize;
            let mut cont_info: Option<(Vec<u8>, u64, u64)> = None;
            let mut is_gnu_mv = false;

            let tf0 = vol_buf[off + 156];
            if tf0 == b'g' {
                let pax_sz = parse_octal(&vol_buf[off + 124..off + 136]) as usize;
                let pax_pad = ustar_pad_blocks(pax_sz);
                ensure_bytes(&mut vol_buf, &mut vol_eof, off + 512 + pax_pad, sys)?;
                let mut gacc = PaxAccum::default();
                if off + 512 + pax_sz <= vol_buf.len() {
                    parse_pax_records(&vol_buf[off + 512..off + 512 + pax_sz], &mut gacc);
                }
                off = (off + 512 + pax_pad).min(vol_buf.len());
                let vfname = gacc.kv.get(b"GNU.volume.filename".as_slice()).cloned();
                let vsize = gacc
                    .kv
                    .get(b"GNU.volume.size".as_slice())
                    .and_then(|v| core::str::from_utf8(v).ok()?.parse::<u64>().ok());
                let voff = gacc
                    .kv
                    .get(b"GNU.volume.offset".as_slice())
                    .and_then(|v| core::str::from_utf8(v).ok()?.parse::<u64>().ok());
                if let (Some(nm), Some(sz), Some(vo)) = (vfname, vsize, voff) {
                    cont_info = Some((nm, sz, vo));
                }
                loop {
                    ensure_bytes(&mut vol_buf, &mut vol_eof, off + 512, sys)?;
                    if off + 512 > vol_buf.len() {
                        break;
                    }
                    let ctf = vol_buf[off + 156];
                    if ctf == b'x' {
                        let xsz = parse_octal(&vol_buf[off + 124..off + 136]) as usize;
                        let xpad = ustar_pad_blocks(xsz);
                        ensure_bytes(&mut vol_buf, &mut vol_eof, off + 512 + xpad, sys)?;
                        off = (off + 512 + xpad).min(vol_buf.len());
                        continue;
                    }
                    if ctf == b'0' && cont_info.is_some() {
                        off += 512;
                    }
                    break;
                }
            } else {
                if tf0 == b'V' {
                    off += 512;
                    ensure_bytes(&mut vol_buf, &mut vol_eof, off + 512, sys)?;
                }
                if off + 512 <= vol_buf.len() && vol_buf[off + 156] == b'M' {
                    is_gnu_mv = true;
                    let mhdr = &vol_buf[off..off + 512];
                    let cname = cstr(&mhdr[0..100]).to_vec();
                    let csize = parse_octal(&mhdr[124..136]);
                    let coff = parse_octal(&mhdr[369..381]);
                    cont_info = Some((cname, csize, coff));
                    off += 512;
                }
            }

            if let Some((ref exp_name, sizetotal, sizeleft)) = self.active_mv {
                let mut accepted = false;
                if let Some((ref cname, csize, coff)) = cont_info {
                    let name_ok = if cname == exp_name {
                        true
                    } else if is_gnu_mv && exp_name.len() >= 100 && exp_name.starts_with(cname) {
                        let msg = format!(
                            "{}: '{}' is possibly continued on this volume: header contains truncated name\n",
                            String::from_utf8_lossy(&self.prog),
                            String::from_utf8_lossy(exp_name)
                        );
                        emit_stderr(sys, msg.as_bytes());
                        true
                    } else {
                        false
                    };
                    if !name_ok {
                        let msg = format!(
                            "{}: '{}' is not continued on this volume\n",
                            String::from_utf8_lossy(&self.prog),
                            String::from_utf8_lossy(exp_name)
                        );
                        emit_stderr(sys, msg.as_bytes());
                    } else {
                        let sum = csize.saturating_add(coff);
                        let expected_off = sizetotal.saturating_sub(sizeleft);
                        if sizetotal != sum || sum < coff {
                            let msg = format!(
                                "{}: '{}' is the wrong size ({sizetotal} != {csize} + {coff})\n",
                                String::from_utf8_lossy(&self.prog),
                                String::from_utf8_lossy(cname)
                            );
                            emit_stderr(sys, msg.as_bytes());
                        } else if expected_off != coff {
                            let msg = format!(
                                "{}: This volume is out of sequence ({sizetotal} - {sizeleft} != {coff})\n",
                                String::from_utf8_lossy(&self.prog)
                            );
                            emit_stderr(sys, msg.as_bytes());
                        } else {
                            accepted = true;
                        }
                    }
                } else {
                    let msg = format!(
                        "{}: '{}' is not continued on this volume\n",
                        String::from_utf8_lossy(&self.prog),
                        String::from_utf8_lossy(exp_name)
                    );
                    emit_stderr(sys, msg.as_bytes());
                }
                if !accepted {
                    if let Some(f) = fd_opt {
                        let _ = sys.close_fd(f);
                    }
                    self.kind = SourceKind::Fd {
                        fd: -1,
                        seekable: false,
                        eof: true,
                    };
                    continue;
                }
            }

            if off >= vol_buf.len() && !vol_eof {
                self.run_read_checkpoint(sys);
                let (g, heof) = Self::read_record_exact_from(sys, fd_opt, rec_sz, &mut vol_buf)?;
                vol_eof = heof;
                let _ = g;
            }

            self.kind = match fd_opt {
                Some(fd) => SourceKind::Fd {
                    fd,
                    seekable,
                    eof: vol_eof,
                },
                None => SourceKind::Stdin { eof: vol_eof },
            };
            self.pending.clear();
            self.pending_off = off;
            self.pending.extend_from_slice(&vol_buf);
            self.stream_pos = self.stream_pos.saturating_add(off as u64);
            return Ok(vol_buf.len().saturating_sub(off));
        }
    }

    fn refill(&mut self, sys: &mut dyn Sys) -> Result<usize, i32> {
        let mut buf = vec![0u8; if self.use_record_reads { self.record_size.max(512) } else { 64 * 1024 }];
        let n = match &mut self.kind {
            SourceKind::Buffer { data, pos } => {
                if *pos >= data.len() {
                    return Ok(0);
                }
                let avail = data.len() - *pos;
                self.pending.clear();
                self.pending_off = 0;
                self.pending.extend_from_slice(&data[*pos..*pos + avail]);
                *pos += avail;
                return Ok(avail);
            }
            SourceKind::Fd { fd, eof, .. } => {
                if *eof {
                    return self.try_new_volume(sys);
                }
                let fd_val = *fd;
                if self.use_record_reads {
                    self.run_read_checkpoint(sys);
                    let mut got = 0usize;
                    while got < buf.len() {
                        match sys.read_fd(fd_val, &mut buf[got..]) {
                            Ok(0) => {
                                if let SourceKind::Fd { eof, .. } = &mut self.kind {
                                    *eof = true;
                                }
                                break;
                            }
                            Ok(nr) => got += nr,
                            Err(_) => return Err(2),
                        }
                    }
                    if got == 0 {
                        return self.try_new_volume(sys);
                    }
                    got
                } else {
                    let r = sys.read_fd(fd_val, &mut buf).map_err(|_| 2)?;
                    if r == 0 {
                        *eof = true;
                        return self.try_new_volume(sys);
                    }
                    r
                }
            }
            SourceKind::ChildPipe { fd, eof, .. } => {
                if *eof {
                    return Ok(0);
                }
                if !self.first_read_done {
                    self.first_read_done = true;
                    let target = self.record_size.max(512);
                    let mut rec = vec![0u8; target];
                    let mut got = 0usize;
                    while got < target {
                        match sys.read_fd(*fd, &mut rec[got..]) {
                            Ok(0) => {
                                *eof = true;
                                break;
                            }
                            Ok(nr) => got += nr,
                            Err(_) => return Err(2),
                        }
                    }
                    if *eof
                        && got > 0
                        && got < self.record_size
                        && got % 512 == 0
                        && self.warn_record_size
                        && !self.read_full_records
                    {
                        let rsize = got / 512;
                        let noun = if rsize == 1 { "block" } else { "blocks" };
                        let msg = format!(
                            "{}: Record size = {rsize} {noun}\n",
                            String::from_utf8_lossy(&self.prog)
                        );
                        emit_stderr(sys, msg.as_bytes());
                    }
                    if got > 0 {
                        if self.pending_off > 0 && self.pending_off >= self.pending.len() {
                            self.pending.clear();
                            self.pending_off = 0;
                        }
                        self.pending.extend_from_slice(&rec[..got]);
                    }
                    return Ok(got);
                }
                let r = sys.read_fd(*fd, &mut buf).map_err(|_| 2)?;
                if r == 0 {
                    *eof = true;
                }
                r
            }
            SourceKind::Stdin { eof } => {
                if *eof {
                    return if self.multi_volume {
                        self.try_new_volume(sys)
                    } else {
                        Ok(0)
                    };
                }
                if self.use_record_reads || self.read_full_records {
                    self.run_read_checkpoint(sys);
                    let mut got = 0usize;
                    while got < buf.len() {
                        match sys.read_stdin(&mut buf[got..]) {
                            Ok(0) => {
                                if let SourceKind::Stdin { eof } = &mut self.kind {
                                    *eof = true;
                                }
                                break;
                            }
                            Ok(nr) => got += nr,
                            Err(_) => return Err(2),
                        }
                    }
                    if got == 0 {
                        return if self.multi_volume {
                            self.try_new_volume(sys)
                        } else {
                            Ok(0)
                        };
                    }
                    got
                } else {
                    let r = sys.read_stdin(&mut buf).map_err(|_| 2)?;
                    if r == 0 {
                        *eof = true;
                        if self.multi_volume {
                            return self.try_new_volume(sys);
                        }
                    }
                    r
                }
            }
        };
        if n > 0 {
            if self.pending_off > 0 && self.pending_off >= self.pending.len() {
                self.pending.clear();
                self.pending_off = 0;
            }
            self.pending.extend_from_slice(&buf[..n]);
        }
        Ok(n)
    }

    fn read_exact_or_eof(&mut self, sys: &mut dyn Sys, out: &mut [u8]) -> Result<usize, i32> {
        let mut got = 0usize;
        while got < out.len() {
            if self.pending_off < self.pending.len() {
                let take = (out.len() - got).min(self.pending.len() - self.pending_off);
                out[got..got + take]
                    .copy_from_slice(&self.pending[self.pending_off..self.pending_off + take]);
                self.pending_off += take;
                got += take;
                self.stream_pos = self.stream_pos.saturating_add(take as u64);
                self.mv_advance(take as u64);
                continue;
            }
            let r = self.refill(sys)?;
            if r == 0 {
                break;
            }
        }
        Ok(got)
    }

    fn skip_exact(&mut self, sys: &mut dyn Sys, mut count: u64) -> Result<(), i32> {
        if self.active_mv.is_some() || self.checkpoint.is_some() {
            let mut scratch = vec![0u8; 64 * 1024];
            while count > 0 {
                let want = (count as usize).min(scratch.len());
                let r = self.read_exact_or_eof(sys, &mut scratch[..want])?;
                if r == 0 {
                    break;
                }
                count -= r as u64;
            }
            return Ok(());
        }
        let avail = (self.pending.len() - self.pending_off) as u64;
        if count <= avail {
            self.pending_off += count as usize;
            self.stream_pos = self.stream_pos.saturating_add(count);
            return Ok(());
        }
        self.pending_off = self.pending.len();
        self.stream_pos = self.stream_pos.saturating_add(avail);
        count -= avail;
        if count == 0 {
            return Ok(());
        }
        if let SourceKind::Fd { fd, seekable: true, .. } = &mut self.kind {
            if let Ok(delta) = i64::try_from(count) {
                if sys.lseek_whence(*fd, delta, 1 /* SEEK_CUR */).is_ok() {
                    self.stream_pos = self.stream_pos.saturating_add(count);
                    return Ok(());
                }
            }
        } else if let SourceKind::Buffer { data, pos } = &mut self.kind {
            let take = (data.len() - *pos).min(count as usize);
            *pos += take;
            self.stream_pos = self.stream_pos.saturating_add(take as u64);
            return Ok(());
        }
        let mut scratch = vec![0u8; 64 * 1024];
        while count > 0 {
            let want = (count as usize).min(scratch.len());
            let r = self.read_exact_or_eof(sys, &mut scratch[..want])?;
            if r == 0 {
                break;
            }
            count -= r as u64;
        }
        Ok(())
    }

    fn copy_exact_to_fd(&mut self, sys: &mut dyn Sys, dst_fd: i32, mut count: u64) -> Result<(), i32> {
        let mut buf = vec![0u8; 64 * 1024];
        while count > 0 {
            let want = (count as usize).min(buf.len());
            let r = self.read_exact_or_eof(sys, &mut buf[..want])?;
            if r == 0 {
                break;
            }
            sys.write_fd(dst_fd, &buf[..r]).map_err(|_| 2)?;
            count -= r as u64;
        }
        Ok(())
    }

    fn copy_exact_to_stdout(&mut self, sys: &mut dyn Sys, prog: &[u8], mut count: u64) -> Result<(), i32> {
        let mut buf = vec![0u8; 64 * 1024];
        while count > 0 {
            let want = (count as usize).min(buf.len());
            let r = self.read_exact_or_eof(sys, &mut buf[..want])?;
            if r == 0 {
                break;
            }
            tar_write_stdout(sys, prog, &buf[..r])?;
            count -= r as u64;
        }
        Ok(())
    }

    fn close(self, sys: &mut dyn Sys) -> Result<(), i32> {
        match self.kind {
            SourceKind::Fd { fd, .. } => {
                if fd >= 0 {
                    let _ = sys.close_fd(fd);
                }
                Ok(())
            }
            SourceKind::ChildPipe { fd, pid, .. } => {
                let _ = sys.close_fd(fd);
                match sys.wait_filter_child(pid) {
                    Ok((false, 0)) => Ok(()),
                    Ok((true, _)) => Ok(()), // downstream closed pipe early (e.g. --occurrence)
                    Ok((false, code)) => {
                        let msg = format!(
                            "{}: Child returned status {code}\n{}: Error is not recoverable: exiting now\n",
                            String::from_utf8_lossy(&self.prog),
                            String::from_utf8_lossy(&self.prog)
                        );
                        emit_stderr(sys, msg.as_bytes());
                        Err(2)
                    }
                    Err(_) => Ok(()),
                }
            }
            SourceKind::Buffer { .. } | SourceKind::Stdin { .. } => Ok(()),
        }
    }
}

struct StreamedEntry {
    name: Vec<u8>,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    stored_size: u64,
    mtime: i64,
    typeflag: u8,
    linkname: Vec<u8>,
    uname: Vec<u8>,
    gname: Vec<u8>,
    is_v7: bool,
    sparse_map: Option<Vec<(u64, u64)>>,
    sparse_consumed: u64,
    xattrs: Vec<(Vec<u8>, Vec<u8>)>,
    acl_access: Option<Vec<u8>>,
    acl_default: Option<Vec<u8>>,
    selinux_ctx: Option<Vec<u8>>,
    dumpdir: Option<Vec<u8>>,
}

struct ArchiveReaderState {
    global_pax: PaxAccum,
    next_pax: PaxAccum,
    long_name: Option<Vec<u8>>,
    long_link: Option<Vec<u8>>,
    pending_raw_start: Option<u64>,
    saw_first_hdr: bool,
    eof_reached: bool,
    synthetic_label: Option<Vec<u8>>,
    block_number: bool,
    budget: rustbox_core::limits::ResourceBudget,
}

impl ArchiveReaderState {
    fn new(block_number: bool, budget: rustbox_core::limits::ResourceBudget) -> Self {
        Self {
            global_pax: PaxAccum::default(),
            next_pax: PaxAccum::default(),
            long_name: None,
            long_link: None,
            pending_raw_start: None,
            saw_first_hdr: false,
            eof_reached: false,
            synthetic_label: None,
            block_number,
            budget,
        }
    }

    fn next_entry(
        &mut self,
        src: &mut ArchiveSource,
        sys: &mut dyn Sys,
        prog: &[u8],
    ) -> Result<Option<(StreamedEntry, u64)>, i32> {
        if let Some(lbl) = self.synthetic_label.take() {
            return Ok(Some((
                StreamedEntry {
                    name: lbl,
                    mode: 0,
                    uid: 0,
                    gid: 0,
                    size: 0,
                    stored_size: 0,
                    mtime: 0,
                    typeflag: b'V',
                    linkname: Vec::new(),
                    uname: Vec::new(),
                    gname: Vec::new(),
                    is_v7: false,
                    sparse_map: None,
                    sparse_consumed: 0,
                    xattrs: Vec::new(),
                    acl_access: None,
                    acl_default: None,
                    selinux_ctx: None,
                    dumpdir: None,
                },
                0,
            )));
        }
        if self.eof_reached {
            return Ok(None);
        }
        let mut hdr = [0u8; 512];
        loop {
            let got = src.read_exact_or_eof(sys, &mut hdr)?;
            if got == 0 {
                self.eof_reached = true;
                return Ok(None);
            }
            let block_pos = src.stream_pos.saturating_sub(got as u64);
            if got < 512 {
                if !self.saw_first_hdr {
                    let msg = format!(
                        "{}: This does not look like a tar archive\n{}: Exiting with failure status due to previous errors\n",
                        String::from_utf8_lossy(prog),
                        String::from_utf8_lossy(prog)
                    );
                    emit_stderr(sys, msg.as_bytes());
                    return Err(2);
                }
                self.eof_reached = true;
                return Ok(None);
            }
            if hdr.iter().all(|&b| b == 0) {
                if self.block_number {
                    let ord = block_pos / 512;
                    let line = format!("block {ord}: ** Block of NULs **\n");
                    tar_write_stdout(sys, prog, line.as_bytes())?;
                }
                self.eof_reached = true;
                return Ok(None);
            }
            if !verify_tar_header_checksum(&hdr) {
                if !self.saw_first_hdr {
                    let msg = format!(
                        "{}: This does not look like a tar archive\n{}: Exiting with failure status due to previous errors\n",
                        String::from_utf8_lossy(prog),
                        String::from_utf8_lossy(prog)
                    );
                    emit_stderr(sys, msg.as_bytes());
                    return Err(2);
                }
                self.eof_reached = true;
                return Ok(None);
            }
            self.saw_first_hdr = true;
            if self.pending_raw_start.is_none() {
                self.pending_raw_start = Some(block_pos);
            }

            let typeflag = hdr[156];
            let is_v7 = &hdr[257..262] != b"ustar";
            let mut name = cstr(&hdr[0..100]).to_vec();
            let pfx = if !is_v7 && &hdr[257..265] != b"ustar  \0" {
                cstr(&hdr[345..500])
            } else {
                b""
            };
            if !pfx.is_empty() && !matches!(typeflag, b'L' | b'K' | b'S' | b'x' | b'g' | b'V') {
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
            let mut uname = if is_v7 {
                Vec::new()
            } else {
                cstr(&hdr[265..297]).to_vec()
            };
            let mut gname = if is_v7 {
                Vec::new()
            } else {
                cstr(&hdr[297..329]).to_vec()
            };

            let mut sparse_map: Option<Vec<(u64, u64)>> = None;
            let mut real_size = size;
            if typeflag == b'S' {
                let mut map = Vec::new();
                for idx in 0..4 {
                    let base = 386 + idx * 24;
                    let sp_off = parse_octal(&hdr[base..base + 12]);
                    let sp_len = parse_octal(&hdr[base + 12..base + 24]);
                    if sp_off > 0 || sp_len > 0 {
                        map.push((sp_off, sp_len));
                    }
                }
                let mut is_ext = hdr[482] != 0;
                real_size = parse_octal(&hdr[483..495]);
                let mut ehdr = [0u8; 512];
                while is_ext {
                    if src.read_exact_or_eof(sys, &mut ehdr)? < 512 {
                        break;
                    }
                    for slot in 0..21 {
                        let base = slot * 24;
                        let sp_off = parse_octal(&ehdr[base..base + 12]);
                        let sp_len = parse_octal(&ehdr[base + 12..base + 24]);
                        if sp_off > 0 || sp_len > 0 {
                            map.push((sp_off, sp_len));
                        }
                    }
                    is_ext = ehdr[504] != 0;
                }
                sparse_map = Some(map);
            }

            if matches!(typeflag, b'L' | b'K' | b'x' | b'g') {
                let padded = ustar_pad_blocks_u64(size);
                let sz_usize = (size as usize).min(16 * 1024 * 1024);
                let mut payload = Vec::with_capacity(sz_usize.min(4096));
                let mut buf = [0u8; 4096];
                while payload.len() < sz_usize {
                    let want = (sz_usize - payload.len()).min(buf.len());
                    let got = src.read_exact_or_eof(sys, &mut buf[..want])?;
                    if got == 0 {
                        break;
                    }
                    payload.extend_from_slice(&buf[..got]);
                    if got < want {
                        break;
                    }
                }
                if payload.len() == sz_usize && padded > sz_usize as u64 {
                    src.skip_exact(sys, padded - sz_usize as u64)?;
                }
                match typeflag {
                    b'L' => self.long_name = Some(cstr(&payload).to_vec()),
                    b'K' => self.long_link = Some(cstr(&payload).to_vec()),
                    b'x' => parse_pax_records(&payload, &mut self.next_pax),
                    b'g' => {
                        let had_label = self.global_pax.volume_label.clone();
                        parse_pax_records(&payload, &mut self.global_pax);
                        if self.global_pax.volume_label != had_label {
                            if let Some(ref lbl) = self.global_pax.volume_label {
                                self.pending_raw_start = None;
                                return Ok(Some((
                                    StreamedEntry {
                                        name: lbl.clone(),
                                        mode: 0,
                                        uid: 0,
                                        gid: 0,
                                        size: 0,
                                        stored_size: 0,
                                        mtime: 0,
                                        typeflag: b'V',
                                        linkname: Vec::new(),
                                        uname: Vec::new(),
                                        gname: Vec::new(),
                                        is_v7: false,
                                        sparse_map: None,
                                        sparse_consumed: 0,
                                        xattrs: Vec::new(),
                                        acl_access: None,
                                        acl_default: None,
                                        selinux_ctx: None,
                                        dumpdir: None,
                                    },
                                    block_pos,
                                )));
                            }
                        }
                        self.pending_raw_start = None;
                    }
                    _ => {}
                }
                continue;
            }

            // Apply PAX global + per-member overrides
            let mut pax_sparse_major = None;
            let mut merged_kv = self.global_pax.kv.clone();
            merged_kv.extend(self.next_pax.kv.iter().map(|(k, v)| (k.clone(), v.clone())));

            if let Some(v) = merged_kv.get(b"path".as_slice()) {
                name = v.clone();
            }
            if let Some(v) = merged_kv.get(b"linkpath".as_slice()) {
                linkname = v.clone();
            }
            if let Some(v) = merged_kv.get(b"size".as_slice()) {
                if let Some(sz) = core::str::from_utf8(v).ok().and_then(|s| s.parse::<u64>().ok()) {
                    size = sz;
                    if sparse_map.is_none() {
                        real_size = sz;
                    }
                }
            }
            if let Some(v) = merged_kv.get(b"mtime".as_slice()) {
                let sec_s = v.split(|&b| b == b'.').next().unwrap_or(v);
                if let Some(mt) = core::str::from_utf8(sec_s).ok().and_then(|s| s.parse::<i64>().ok()) {
                    mtime = mt;
                }
            }
            if let Some(v) = merged_kv.get(b"uid".as_slice()) {
                if let Some(u) = core::str::from_utf8(v).ok().and_then(|s| s.parse::<u32>().ok()) {
                    uid = u;
                }
            }
            if let Some(v) = merged_kv.get(b"gid".as_slice()) {
                if let Some(g) = core::str::from_utf8(v).ok().and_then(|s| s.parse::<u32>().ok()) {
                    gid = g;
                }
            }
            if let Some(v) = merged_kv.get(b"uname".as_slice()) {
                uname = v.clone();
            }
            if let Some(v) = merged_kv.get(b"gname".as_slice()) {
                gname = v.clone();
            }
            if let Some(v) = merged_kv.get(b"GNU.sparse.major".as_slice()) {
                pax_sparse_major = core::str::from_utf8(v).ok().and_then(|s| s.parse::<u32>().ok());
            }
            if let Some(v) = merged_kv.get(b"GNU.sparse.name".as_slice()) {
                name = v.clone();
            }
            if let Some(v) = merged_kv.get(b"GNU.sparse.realsize".as_slice()) {
                if let Some(rs) = core::str::from_utf8(v).ok().and_then(|s| s.parse::<u64>().ok()) {
                    real_size = rs;
                }
            } else if let Some(v) = merged_kv.get(b"GNU.sparse.size".as_slice()) {
                if let Some(rs) = core::str::from_utf8(v).ok().and_then(|s| s.parse::<u64>().ok()) {
                    real_size = rs;
                }
            }
            if let Some(v) = merged_kv.get(b"GNU.sparse.map".as_slice()) {
                let mut m = Vec::new();
                let nums: Vec<u64> = v
                    .split(|&b| b == b',')
                    .filter_map(|s| core::str::from_utf8(s).ok()?.parse::<u64>().ok())
                    .collect();
                for pair in nums.chunks_exact(2) {
                    m.push((pair[0], pair[1]));
                }
                sparse_map = Some(m);
            } else if !self.next_pax.v00_offsets.is_empty() {
                let mut m = Vec::new();
                for (o, l) in self
                    .next_pax
                    .v00_offsets
                    .iter()
                    .zip(self.next_pax.v00_numbytes.iter())
                {
                    m.push((*o, *l));
                }
                sparse_map = Some(m);
            }

            let mut xattrs = self.global_pax.xattrs.clone();
            xattrs.extend(self.next_pax.xattrs.drain(..));
            let acl_access = self
                .next_pax
                .acl_access
                .take()
                .or_else(|| self.global_pax.acl_access.clone());
            let acl_default = self
                .next_pax
                .acl_default
                .take()
                .or_else(|| self.global_pax.acl_default.clone());
            let selinux_ctx = self
                .next_pax
                .selinux_ctx
                .take()
                .or_else(|| self.global_pax.selinux_ctx.clone());
            let pax_label = self.next_pax.volume_label.take();
            let pax_dumpdir = self.next_pax.dumpdir.take();
            self.next_pax.clear_per_file();

            let mut sparse_consumed = 0u64;
            if pax_sparse_major.unwrap_or(0) >= 1 && size >= 512 {
                let mut map = Vec::new();
                let mut toks = Vec::new();
                let mut cur_tok = Vec::new();
                let mut needed_toks: Option<usize> = None;
                let mut map_blk = [0u8; 512];
                while sparse_consumed + 512 <= size {
                    if src.read_exact_or_eof(sys, &mut map_blk)? < 512 {
                        break;
                    }
                    sparse_consumed += 512;
                    for &b in &map_blk {
                        if b == b'\n' {
                            if let Ok(n) = core::str::from_utf8(&cur_tok)
                                .map_err(|_| ())
                                .and_then(|s| s.parse::<u64>().map_err(|_| ()))
                            {
                                if needed_toks.is_none() {
                                    needed_toks = Some((n as usize) * 2);
                                } else {
                                    toks.push(n);
                                }
                            }
                            cur_tok.clear();
                        } else if b != 0 {
                            cur_tok.push(b);
                        }
                    }
                    if let Some(need) = needed_toks {
                        if toks.len() >= need {
                            break;
                        }
                    }
                }
                for pair in toks.chunks_exact(2) {
                    map.push((pair[0], pair[1]));
                }
                sparse_map = Some(map);
            }

            let final_name = self.long_name.take().unwrap_or(name);
            let final_link = self.long_link.take().unwrap_or(linkname);
            let member_start = self.pending_raw_start.take().unwrap_or(block_pos);

            // `'V'` volume header has no payload blocks in tar even if size field is non-zero (`volsize.at`)
            let mut stored_sz = if typeflag == b'V' { 0 } else { size };
            let mut dumpdir = pax_dumpdir;

            if let Err(le) = self
                .budget
                .record_entry()
                .and_then(|()| self.budget.check_item_size(real_size.max(stored_sz)))
                .and_then(|()| rustbox_core::limits::check_path_bounds(&final_name))
            {
                let msg = format!(
                    "{}: {}: {}\n{}: Exiting with failure status due to previous errors\n",
                    String::from_utf8_lossy(prog),
                    String::from_utf8_lossy(&final_name),
                    String::from_utf8_lossy(le.as_bytes()),
                    String::from_utf8_lossy(prog)
                );
                emit_stderr(sys, msg.as_bytes());
                return Err(2);
            }

            if typeflag == b'D' && stored_sz > 0 {
                let cap = self.budget.max_item_bytes.min(16 * 1024 * 1024) as usize;
                let dlen = (stored_sz as usize).min(cap);
                let mut dd = match rustbox_core::limits::try_alloc_zeroed(dlen, cap) {
                    Ok(v) => v,
                    Err(le) => {
                        let msg = format!(
                            "{}: {}: {}\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(&final_name),
                            String::from_utf8_lossy(le.as_bytes()),
                        );
                        emit_stderr(sys, msg.as_bytes());
                        return Err(2);
                    }
                };
                src.mv_begin_read(&final_name, stored_sz, stored_sz);
                let got = src.read_exact_or_eof(sys, &mut dd)?;
                dd.truncate(got);
                let padded = ustar_pad_blocks_u64(stored_sz);
                if padded > got as u64 {
                    src.skip_exact(sys, padded - got as u64)?;
                }
                src.mv_end();
                dumpdir = Some(dd);
                stored_sz = 0;
            }

            let entry = StreamedEntry {
                name: final_name,
                mode,
                uid,
                gid,
                size: real_size,
                stored_size: stored_sz,
                mtime,
                typeflag,
                linkname: final_link,
                uname,
                gname,
                is_v7,
                sparse_map,
                sparse_consumed,
                xattrs,
                acl_access,
                acl_default,
                selinux_ctx,
                dumpdir,
            };
            if let Some(lbl) = pax_label {
                self.synthetic_label = Some(lbl);
            }
            return Ok(Some((entry, member_start)));
        }
    }

    fn skip_entry_payload(&self, e: &StreamedEntry, src: &mut ArchiveSource, sys: &mut dyn Sys) -> Result<(), i32> {
        let total_padded = ustar_pad_blocks_u64(e.stored_size);
        let rem = total_padded.saturating_sub(e.sparse_consumed);
        if rem > 0 {
            src.mv_begin_read(&e.name, e.size, e.stored_size.saturating_sub(e.sparse_consumed));
            let res = src.skip_exact(sys, rem);
            src.mv_end();
            res?;
        }
        Ok(())
    }
}

fn entry_matches_operands(entry_name: &[u8], operands: &[OperandItem]) -> Option<usize> {
    if operands.is_empty() {
        return Some(0);
    }
    let clean_entry = entry_name.strip_suffix(b"/").unwrap_or(entry_name);
    for (idx, op) in operands.iter().enumerate() {
        if match_operand_pattern(op, clean_entry) {
            return Some(idx);
        }
    }
    None
}

fn tar_has_dotdot(path: &[u8]) -> bool {
    path.contains(&0) || path.split(|&b| b == b'/').any(|seg| seg == b"..")
}

fn open_tar_parent_nofollow(
    sys: &mut dyn Sys,
    dest_root: &[u8],
    rel_path: &[u8],
    umask: u32,
    keep_dir_symlink: bool,
    create_missing: bool,
    absolute_names: bool,
) -> Result<(i32, Vec<u8>), i32> {
    let is_abs = absolute_names && rel_path.starts_with(b"/");
    let (anchor, sub) = if is_abs {
        (b"/".as_slice(), &rel_path[1..])
    } else {
        (dest_root, rel_path)
    };
    let comps: Vec<&[u8]> = sub
        .split(|&b| b == b'/')
        .filter(|c| !c.is_empty() && *c != b".")
        .collect();
    if comps.is_empty() {
        return Err(22);
    }
    if !absolute_names && comps.contains(&b"..".as_slice()) {
        return Err(1);
    }
    let mut cur_dfd = sys.open_dir_at(rustbox_sys::AT_FDCWD, anchor, false)?;
    for &part in &comps[..comps.len() - 1] {
        let next = match sys.open_dir_at(cur_dfd, part, !keep_dir_symlink) {
            Ok(fd) => fd,
            Err(2) if create_missing => {
                match sys.mkdir_at(cur_dfd, part, 0o777 & !umask) {
                    Ok(()) | Err(17) => {}
                    Err(e) => {
                        let _ = sys.close_fd(cur_dfd);
                        return Err(e);
                    }
                }
                match sys.open_dir_at(cur_dfd, part, !keep_dir_symlink) {
                    Ok(fd) => fd,
                    Err(e) => {
                        let _ = sys.close_fd(cur_dfd);
                        return Err(e);
                    }
                }
            }
            Err(e) => {
                let _ = sys.close_fd(cur_dfd);
                return Err(e);
            }
        };
        let _ = sys.close_fd(cur_dfd);
        cur_dfd = next;
    }
    Ok((cur_dfd, comps[comps.len() - 1].to_vec()))
}

fn lookup_name_id_table(table: &[u8], name: &[u8]) -> Option<u32> {
    if name.is_empty() {
        return None;
    }
    for line in table.split(|&b| b == b'\n') {
        let mut fields = line.split(|&b| b == b':');
        if fields.next() == Some(name) {
            let _pw = fields.next()?;
            return core::str::from_utf8(fields.next()?).ok()?.parse::<u32>().ok();
        }
    }
    None
}

fn resolve_tar_extract_owner(
    e: &StreamedEntry,
    opts: &TarOpts,
    passwd_data: &[u8],
    group_data: &[u8],
) -> (Option<u32>, Option<u32>) {
    let uid = if !opts.numeric_owner && !e.uname.is_empty() {
        lookup_name_id_table(passwd_data, &e.uname).or(Some(e.uid as u32))
    } else {
        Some(e.uid as u32)
    }
    .filter(|&u| u != u32::MAX);
    let gid = if !opts.numeric_owner && !e.gname.is_empty() {
        lookup_name_id_table(group_data, &e.gname).or(Some(e.gid as u32))
    } else {
        Some(e.gid as u32)
    }
    .filter(|&g| g != u32::MAX);
    (uid, gid)
}

fn make_parent_dirs(
    sys: &mut dyn Sys,
    prog: &[u8],
    dest_root: &[u8],
    rel_path: &[u8],
    umask: u32,
    keep_dir_symlink: bool,
    failed_dirs: &mut BTreeSet<Vec<u8>>,
) -> Result<(), i32> {
    let mut cur_rel = Vec::new();
    for (idx, part) in rel_path.split(|&b| b == b'/').enumerate() {
        if part.is_empty() || part == b"." {
            continue;
        }
        if part == b".." {
            return Err(1);
        }
        if idx > 0 && !cur_rel.is_empty() {
            cur_rel.push(b'/');
        }
        cur_rel.extend_from_slice(part);
        let cur_fs = if rel_path.starts_with(b"/") {
            let mut abs = Vec::with_capacity(cur_rel.len() + 1);
            abs.push(b'/');
            abs.extend_from_slice(&cur_rel);
            abs
        } else {
            join_path(dest_root, &cur_rel)
        };
        if !keep_dir_symlink && sys.lstat_kind(&cur_fs) == Ok(FileKind::Symlink) {
            if failed_dirs.insert(cur_rel.clone()) {
                emit_stderr(sys, &format_prog_errno(prog, &cur_rel, b"Cannot mkdir", 40));
            }
            return Err(40);
        }
        if let Ok(st) = sys.stat(&cur_fs, keep_dir_symlink) {
            if (st.mode & 0o170000) == 0o040000 {
                continue;
            }
        }
        if let Err(errno) = sys.mkdir(&cur_fs, 0o777 & !umask) {
            // Race or existing non-dir/symlink: check errno
            if failed_dirs.insert(cur_rel.clone()) {
                emit_stderr(sys, &format_prog_errno(prog, &cur_rel, b"Cannot mkdir", errno));
            }
            return Err(errno);
        }
    }
    Ok(())
}

fn drop_volume_label_suffix(lbl: &[u8]) -> Option<&[u8]> {
    let mut end = lbl.len();
    if end == 0 || !lbl[end - 1].is_ascii_digit() {
        return None;
    }
    while end > 0 && lbl[end - 1].is_ascii_digit() {
        end -= 1;
    }
    lbl[..end].strip_suffix(b" Volume ")
}

fn check_label_match(
    sys: &mut dyn Sys,
    prog: &[u8],
    expected: Option<&[u8]>,
    found: Option<&[u8]>,
    multi_volume: bool,
) -> Result<(), i32> {
    let Some(exp) = expected else {
        return Ok(());
    };
    match found {
        Some(lbl)
            if fnmatch_noflags(exp, lbl)
                || (multi_volume
                    && drop_volume_label_suffix(lbl)
                        .map(|base| fnmatch_noflags(exp, base))
                        .unwrap_or(false)) =>
        {
            Ok(())
        }
        Some(lbl) => {
            let msg = format!(
                "{}: Volume '{}' does not match '{}'\n{}: Error is not recoverable: exiting now\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(lbl),
                String::from_utf8_lossy(exp),
                String::from_utf8_lossy(prog)
            );
            emit_stderr(sys, msg.as_bytes());
            Err(2)
        }
        None => {
            let msg = format!(
                "{}: Archive not labeled to match '{}'\n{}: Error is not recoverable: exiting now\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(exp),
                String::from_utf8_lossy(prog)
            );
            emit_stderr(sys, msg.as_bytes());
            Err(2)
        }
    }
}

fn restore_xattrs_entry(
    sys: &mut dyn Sys,
    opts: &TarOpts,
    target: &[u8],
    typeflag: u8,
    e: &StreamedEntry,
    cap_only: bool,
) {
    let follow = typeflag != b'2';
    if opts.selinux && !cap_only {
        if let Some(ref ctx) = e.selinux_ctx {
            let _ = sys.xattr_set(target, b"security.selinux", ctx, 0, follow);
        }
    }
    if opts.xattrs {
        for (name, val) in &e.xattrs {
            let is_cap = name == b"security.capability";
            if is_cap != cap_only {
                continue;
            }
            let incl = if opts.xattrs_include.is_empty() {
                name.starts_with(b"user.")
            } else {
                opts.xattrs_include
                    .iter()
                    .any(|m| fnmatch_noflags(m, name))
            };
            if !incl {
                continue;
            }
            if opts.xattrs_exclude.iter().any(|m| fnmatch_noflags(m, name)) {
                continue;
            }
            let _ = sys.xattr_set(target, name, val, 0, follow);
        }
    }
}

fn restore_acls_entry(
    sys: &mut dyn Sys,
    opts: &TarOpts,
    target: &[u8],
    typeflag: u8,
    create_mode: u32,
    e: &StreamedEntry,
    passwd: &[u8],
    group_db: &[u8],
) {
    if !opts.acls || typeflag == b'2' {
        return;
    }
    if let Some(ref txt) = e.acl_access {
        if let Ok(entries) = parse_acl_from_text(txt, passwd, group_db) {
            let bin = encode_posix_acl_xattr(&entries);
            let _ = sys.xattr_set(target, b"system.posix_acl_access", &bin, 0, true);
            let eff_mode = mode_with_acl(create_mode, &entries);
            let _ = sys.chmod_path(target, eff_mode & 0o7777);
        }
    } else {
        let _ = sys.xattr_remove(target, b"system.posix_acl_access", true);
        let _ = sys.chmod_path(target, create_mode & 0o7777);
    }
    if typeflag == b'5' {
        if let Some(ref dtxt) = e.acl_default {
            if let Ok(entries) = parse_acl_from_text(dtxt, passwd, group_db) {
                let bin = encode_posix_acl_xattr(&entries);
                let _ = sys.xattr_set(target, b"system.posix_acl_default", &bin, 0, true);
            }
        } else {
            let _ = sys.xattr_remove(target, b"system.posix_acl_default", true);
        }
    }
}

#[derive(Clone, Copy)]
enum OptKind {
    Create,
    List,
    Extract,
    Append,
    Update,
    Diff,
    Catenate,
    Delete,
    TestLabel,
    Help,
    Usage,
    Version,
    Verbose,
    NumericOwner,
    Gzip,
    Bzip2,
    Xz,
    Lzip,
    Lzop,
    Zstd,
    AutoCompress,
    NoAutoCompress,
    ToStdout,
    KeepOldFiles,
    SkipOldFiles,
    Overwrite,
    OverwriteDir,
    NoOverwriteDir,
    KeepDirSymlink,
    SamePerms,
    NoSamePerms,
    Preserve,
    SameOwner,
    NoSameOwner,
    SameOrder,
    Touch,
    ClampMtime,
    Utc,
    AbsoluteNames,
    Dereference,
    OneFileSystem,
    Sparse,
    RemoveFiles,
    Verify,
    IgnoreFailedRead,
    CheckLinks,
    DelayDirRestore,
    NoDelayDirRestore,
    FullTime,
    ShowTransformed,
    Posix,
    ReadFullRecords,
    MultiVolume,
    BlockNumber,
    Incremental,
    Level,
    CheckDevice,
    NoCheckDevice,
    RecordSize,
    IgnoreZeros,
    Null,
    VerbatimFilesFrom,
    NoVerbatimFilesFrom,
    Recursion,
    NoRecursion,
    Wildcards,
    NoWildcards,
    Anchored,
    NoAnchored,
    WildcardsMatchSlash,
    NoWildcardsMatchSlash,
    IgnoreCase,
    NoIgnoreCase,
    ExcludeCaches,
    ExcludeCachesUnder,
    ExcludeCachesAll,
    ExcludeBackups,
    ExcludeVcs,
    ExcludeVcsIgnores,
    Xattrs,
    NoXattrs,
    Acls,
    NoAcls,
    Selinux,
    NoSelinux,
    // Value-taking options
    OneTopLevel,
    Checkpoint,
    CheckpointAction,
    Occurrence,
    Backup,
    Format,
    Sort,
    Owner,
    Group,
    OwnerMap,
    GroupMap,
    Mode,
    Mtime,
    File,
    Directory,
    Exclude,
    ExcludeFrom,
    ExcludeTag,
    ExcludeTagUnder,
    ExcludeTagAll,
    AddFile,
    FilesFrom,
    Transform,
    StripComponents,
    BlockingFactor,
    Label,
    IndexFile,
    ListedInc,
    UseCompressProgram,
    PaxOption,
    Suffix,
    QuotingStyleOpt,
    SparseVersion,
    HoleDetection,
    TapeLength,
    Warning,
    XattrsInclude,
    XattrsExclude,
    V7Format,
    NoNull,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArgReq {
    None,
    Required,
    Optional,
}

struct LongOptDef {
    name: &'static [u8],
    kind: OptKind,
    req: ArgReq,
}

const LONG_OPTS: &[LongOptDef] = &[
    LongOptDef { name: b"create", kind: OptKind::Create, req: ArgReq::None },
    LongOptDef { name: b"list", kind: OptKind::List, req: ArgReq::None },
    LongOptDef { name: b"extract", kind: OptKind::Extract, req: ArgReq::None },
    LongOptDef { name: b"get", kind: OptKind::Extract, req: ArgReq::None },
    LongOptDef { name: b"append", kind: OptKind::Append, req: ArgReq::None },
    LongOptDef { name: b"update", kind: OptKind::Update, req: ArgReq::None },
    LongOptDef { name: b"diff", kind: OptKind::Diff, req: ArgReq::None },
    LongOptDef { name: b"compare", kind: OptKind::Diff, req: ArgReq::None },
    LongOptDef { name: b"catenate", kind: OptKind::Catenate, req: ArgReq::None },
    LongOptDef { name: b"concatenate", kind: OptKind::Catenate, req: ArgReq::None },
    LongOptDef { name: b"delete", kind: OptKind::Delete, req: ArgReq::None },
    LongOptDef { name: b"test-label", kind: OptKind::TestLabel, req: ArgReq::None },
    LongOptDef { name: b"help", kind: OptKind::Help, req: ArgReq::None },
    LongOptDef { name: b"usage", kind: OptKind::Usage, req: ArgReq::None },
    LongOptDef { name: b"version", kind: OptKind::Version, req: ArgReq::None },
    LongOptDef { name: b"verbose", kind: OptKind::Verbose, req: ArgReq::None },
    LongOptDef { name: b"numeric-owner", kind: OptKind::NumericOwner, req: ArgReq::None },
    LongOptDef { name: b"gzip", kind: OptKind::Gzip, req: ArgReq::None },
    LongOptDef { name: b"gunzip", kind: OptKind::Gzip, req: ArgReq::None },
    LongOptDef { name: b"ungzip", kind: OptKind::Gzip, req: ArgReq::None },
    LongOptDef { name: b"bzip2", kind: OptKind::Bzip2, req: ArgReq::None },
    LongOptDef { name: b"xz", kind: OptKind::Xz, req: ArgReq::None },
    LongOptDef { name: b"lzip", kind: OptKind::Lzip, req: ArgReq::None },
    LongOptDef { name: b"lzop", kind: OptKind::Lzop, req: ArgReq::None },
    LongOptDef { name: b"zstd", kind: OptKind::Zstd, req: ArgReq::None },
    LongOptDef { name: b"auto-compress", kind: OptKind::AutoCompress, req: ArgReq::None },
    LongOptDef { name: b"no-auto-compress", kind: OptKind::NoAutoCompress, req: ArgReq::None },
    LongOptDef { name: b"to-stdout", kind: OptKind::ToStdout, req: ArgReq::None },
    LongOptDef { name: b"keep-old-files", kind: OptKind::KeepOldFiles, req: ArgReq::None },
    LongOptDef { name: b"skip-old-files", kind: OptKind::SkipOldFiles, req: ArgReq::None },
    LongOptDef { name: b"overwrite", kind: OptKind::Overwrite, req: ArgReq::None },
    LongOptDef { name: b"overwrite-dir", kind: OptKind::OverwriteDir, req: ArgReq::None },
    LongOptDef { name: b"no-overwrite-dir", kind: OptKind::NoOverwriteDir, req: ArgReq::None },
    LongOptDef { name: b"keep-directory-symlink", kind: OptKind::KeepDirSymlink, req: ArgReq::None },
    LongOptDef { name: b"same-permissions", kind: OptKind::SamePerms, req: ArgReq::None },
    LongOptDef { name: b"preserve-permissions", kind: OptKind::SamePerms, req: ArgReq::None },
    LongOptDef { name: b"no-same-permissions", kind: OptKind::NoSamePerms, req: ArgReq::None },
    LongOptDef { name: b"preserve", kind: OptKind::Preserve, req: ArgReq::None },
    LongOptDef { name: b"same-owner", kind: OptKind::SameOwner, req: ArgReq::None },
    LongOptDef { name: b"no-same-owner", kind: OptKind::NoSameOwner, req: ArgReq::None },
    LongOptDef { name: b"same-order", kind: OptKind::SameOrder, req: ArgReq::None },
    LongOptDef { name: b"preserve-order", kind: OptKind::SameOrder, req: ArgReq::None },
    LongOptDef { name: b"touch", kind: OptKind::Touch, req: ArgReq::None },
    LongOptDef { name: b"clamp-mtime", kind: OptKind::ClampMtime, req: ArgReq::None },
    LongOptDef { name: b"utc", kind: OptKind::Utc, req: ArgReq::None },
    LongOptDef { name: b"absolute-names", kind: OptKind::AbsoluteNames, req: ArgReq::None },
    LongOptDef { name: b"dereference", kind: OptKind::Dereference, req: ArgReq::None },
    LongOptDef { name: b"one-file-system", kind: OptKind::OneFileSystem, req: ArgReq::None },
    LongOptDef { name: b"sparse", kind: OptKind::Sparse, req: ArgReq::None },
    LongOptDef { name: b"remove-files", kind: OptKind::RemoveFiles, req: ArgReq::None },
    LongOptDef { name: b"verify", kind: OptKind::Verify, req: ArgReq::None },
    LongOptDef { name: b"ignore-failed-read", kind: OptKind::IgnoreFailedRead, req: ArgReq::None },
    LongOptDef { name: b"check-links", kind: OptKind::CheckLinks, req: ArgReq::None },
    LongOptDef { name: b"delay-directory-restore", kind: OptKind::DelayDirRestore, req: ArgReq::None },
    LongOptDef { name: b"no-delay-directory-restore", kind: OptKind::NoDelayDirRestore, req: ArgReq::None },
    LongOptDef { name: b"full-time", kind: OptKind::FullTime, req: ArgReq::None },
    LongOptDef { name: b"show-transformed-names", kind: OptKind::ShowTransformed, req: ArgReq::None },
    LongOptDef { name: b"show-stored-names", kind: OptKind::ShowTransformed, req: ArgReq::None },
    LongOptDef { name: b"posix", kind: OptKind::Posix, req: ArgReq::None },
    LongOptDef { name: b"read-full-records", kind: OptKind::ReadFullRecords, req: ArgReq::None },
    LongOptDef { name: b"multi-volume", kind: OptKind::MultiVolume, req: ArgReq::None },
    LongOptDef { name: b"block-number", kind: OptKind::BlockNumber, req: ArgReq::None },
    LongOptDef { name: b"incremental", kind: OptKind::Incremental, req: ArgReq::None },
    LongOptDef { name: b"level", kind: OptKind::Level, req: ArgReq::Required },
    LongOptDef { name: b"check-device", kind: OptKind::CheckDevice, req: ArgReq::None },
    LongOptDef { name: b"no-check-device", kind: OptKind::NoCheckDevice, req: ArgReq::None },
    LongOptDef { name: b"record-size", kind: OptKind::RecordSize, req: ArgReq::Required },
    LongOptDef { name: b"ignore-zeros", kind: OptKind::IgnoreZeros, req: ArgReq::None },
    LongOptDef { name: b"null", kind: OptKind::Null, req: ArgReq::None },
    LongOptDef { name: b"verbatim-files-from", kind: OptKind::VerbatimFilesFrom, req: ArgReq::None },
    LongOptDef { name: b"no-verbatim-files-from", kind: OptKind::NoVerbatimFilesFrom, req: ArgReq::None },
    LongOptDef { name: b"recursion", kind: OptKind::Recursion, req: ArgReq::None },
    LongOptDef { name: b"no-recursion", kind: OptKind::NoRecursion, req: ArgReq::None },
    LongOptDef { name: b"wildcards", kind: OptKind::Wildcards, req: ArgReq::None },
    LongOptDef { name: b"no-wildcards", kind: OptKind::NoWildcards, req: ArgReq::None },
    LongOptDef { name: b"anchored", kind: OptKind::Anchored, req: ArgReq::None },
    LongOptDef { name: b"no-anchored", kind: OptKind::NoAnchored, req: ArgReq::None },
    LongOptDef { name: b"wildcards-match-slash", kind: OptKind::WildcardsMatchSlash, req: ArgReq::None },
    LongOptDef { name: b"no-wildcards-match-slash", kind: OptKind::NoWildcardsMatchSlash, req: ArgReq::None },
    LongOptDef { name: b"ignore-case", kind: OptKind::IgnoreCase, req: ArgReq::None },
    LongOptDef { name: b"no-ignore-case", kind: OptKind::NoIgnoreCase, req: ArgReq::None },
    LongOptDef { name: b"exclude-caches", kind: OptKind::ExcludeCaches, req: ArgReq::None },
    LongOptDef { name: b"exclude-caches-under", kind: OptKind::ExcludeCachesUnder, req: ArgReq::None },
    LongOptDef { name: b"exclude-caches-all", kind: OptKind::ExcludeCachesAll, req: ArgReq::None },
    LongOptDef { name: b"exclude-backups", kind: OptKind::ExcludeBackups, req: ArgReq::None },
    LongOptDef { name: b"exclude-vcs", kind: OptKind::ExcludeVcs, req: ArgReq::None },
    LongOptDef { name: b"exclude-vcs-ignores", kind: OptKind::ExcludeVcsIgnores, req: ArgReq::None },
    LongOptDef { name: b"xattrs", kind: OptKind::Xattrs, req: ArgReq::None },
    LongOptDef { name: b"no-xattrs", kind: OptKind::NoXattrs, req: ArgReq::None },
    LongOptDef { name: b"acls", kind: OptKind::Acls, req: ArgReq::None },
    LongOptDef { name: b"no-acls", kind: OptKind::NoAcls, req: ArgReq::None },
    LongOptDef { name: b"selinux", kind: OptKind::Selinux, req: ArgReq::None },
    LongOptDef { name: b"no-selinux", kind: OptKind::NoSelinux, req: ArgReq::None },
    LongOptDef { name: b"one-top-level", kind: OptKind::OneTopLevel, req: ArgReq::Optional },
    LongOptDef { name: b"checkpoint", kind: OptKind::Checkpoint, req: ArgReq::Optional },
    LongOptDef { name: b"checkpoint-action", kind: OptKind::CheckpointAction, req: ArgReq::Required },
    LongOptDef { name: b"occurrence", kind: OptKind::Occurrence, req: ArgReq::Optional },
    LongOptDef { name: b"backup", kind: OptKind::Backup, req: ArgReq::Optional },
    LongOptDef { name: b"format", kind: OptKind::Format, req: ArgReq::Required },
    LongOptDef { name: b"sort", kind: OptKind::Sort, req: ArgReq::Required },
    LongOptDef { name: b"owner", kind: OptKind::Owner, req: ArgReq::Required },
    LongOptDef { name: b"group", kind: OptKind::Group, req: ArgReq::Required },
    LongOptDef { name: b"owner-map", kind: OptKind::OwnerMap, req: ArgReq::Required },
    LongOptDef { name: b"group-map", kind: OptKind::GroupMap, req: ArgReq::Required },
    LongOptDef { name: b"mode", kind: OptKind::Mode, req: ArgReq::Required },
    LongOptDef { name: b"mtime", kind: OptKind::Mtime, req: ArgReq::Required },
    LongOptDef { name: b"file", kind: OptKind::File, req: ArgReq::Required },
    LongOptDef { name: b"directory", kind: OptKind::Directory, req: ArgReq::Required },
    LongOptDef { name: b"exclude", kind: OptKind::Exclude, req: ArgReq::Required },
    LongOptDef { name: b"exclude-from", kind: OptKind::ExcludeFrom, req: ArgReq::Required },
    LongOptDef { name: b"exclude-tag", kind: OptKind::ExcludeTag, req: ArgReq::Required },
    LongOptDef { name: b"exclude-tag-under", kind: OptKind::ExcludeTagUnder, req: ArgReq::Required },
    LongOptDef { name: b"exclude-tag-all", kind: OptKind::ExcludeTagAll, req: ArgReq::Required },
    LongOptDef { name: b"add-file", kind: OptKind::AddFile, req: ArgReq::Required },
    LongOptDef { name: b"files-from", kind: OptKind::FilesFrom, req: ArgReq::Required },
    LongOptDef { name: b"transform", kind: OptKind::Transform, req: ArgReq::Required },
    LongOptDef { name: b"xform", kind: OptKind::Transform, req: ArgReq::Required },
    LongOptDef { name: b"strip-components", kind: OptKind::StripComponents, req: ArgReq::Required },
    LongOptDef { name: b"blocking-factor", kind: OptKind::BlockingFactor, req: ArgReq::Required },
    LongOptDef { name: b"label", kind: OptKind::Label, req: ArgReq::Required },
    LongOptDef { name: b"index-file", kind: OptKind::IndexFile, req: ArgReq::Required },
    LongOptDef { name: b"listed-incremental", kind: OptKind::ListedInc, req: ArgReq::Required },
    LongOptDef { name: b"use-compress-program", kind: OptKind::UseCompressProgram, req: ArgReq::Required },
    LongOptDef { name: b"pax-option", kind: OptKind::PaxOption, req: ArgReq::Required },
    LongOptDef { name: b"suffix", kind: OptKind::Suffix, req: ArgReq::Required },
    LongOptDef { name: b"quoting-style", kind: OptKind::QuotingStyleOpt, req: ArgReq::Required },
    LongOptDef { name: b"sparse-version", kind: OptKind::SparseVersion, req: ArgReq::Required },
    LongOptDef { name: b"hole-detection", kind: OptKind::HoleDetection, req: ArgReq::Required },
    LongOptDef { name: b"tape-length", kind: OptKind::TapeLength, req: ArgReq::Required },
    LongOptDef { name: b"warning", kind: OptKind::Warning, req: ArgReq::Required },
    LongOptDef { name: b"xattrs-include", kind: OptKind::XattrsInclude, req: ArgReq::Required },
    LongOptDef { name: b"xattrs-exclude", kind: OptKind::XattrsExclude, req: ArgReq::Required },
    LongOptDef { name: b"lzma", kind: OptKind::Xz, req: ArgReq::None },
    LongOptDef { name: b"old-archive", kind: OptKind::V7Format, req: ArgReq::Optional },
    LongOptDef { name: b"portability", kind: OptKind::V7Format, req: ArgReq::Optional },
    LongOptDef { name: b"no-null", kind: OptKind::NoNull, req: ArgReq::Optional },
    LongOptDef { name: b"Continued", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"Long", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"Volume", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"after-date", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"all", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"atime-preserve", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"compress", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"confirmation", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"cut", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"exclude-ignore", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"exclude-ignore-recursive", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"exec", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"force", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"force-local", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"hard-dereference", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"ignore-command-error", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"info-script", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"interactive", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"keep-newer-files", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"new-volume-script", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"newer", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"newer-mtime", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"no-ignore-command-error", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"no-quote-chars", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"no-seek", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"no-unquote", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"pattern", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"quote-chars", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"recursive-unlink", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"restrict", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"rmt-command", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"rsh-command", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"seek", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"show-defaults", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"show-omitted-dirs", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"show-snapshot-field-ranges", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"starting-file", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"time", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"to-command", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"totals", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"uncompress", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"unlink-first", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"unquote", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
    LongOptDef { name: b"volno-file", kind: OptKind::DelayDirRestore, req: ArgReq::Optional },
];

fn lookup_long_opt(raw_name: &[u8]) -> Result<&'static LongOptDef, ()> {
    for d in LONG_OPTS {
        if d.name == raw_name {
            return Ok(d);
        }
    }
    let mut matches: Option<&'static LongOptDef> = None;
    for d in LONG_OPTS {
        if d.name.starts_with(raw_name) {
            if matches.is_some() {
                return Err(());
            }
            matches = Some(d);
        }
    }
    matches.ok_or(())
}

fn parse_tar_size_bytes(raw: &[u8], default_unit: u64) -> Option<u64> {
    if raw.is_empty() {
        return None;
    }
    let mut digits_end = 0usize;
    while digits_end < raw.len() && raw[digits_end].is_ascii_digit() {
        digits_end += 1;
    }
    if digits_end == 0 {
        return None;
    }
    let num: u64 = core::str::from_utf8(&raw[..digits_end]).ok()?.parse().ok()?;
    let suf = &raw[digits_end..];
    if suf.is_empty() {
        return num.checked_mul(default_unit);
    }
    let mult = match suf {
        b"b" => 512u64,
        b"c" => 1u64,
        b"w" => 2u64,
        b"k" | b"K" | b"kB" | b"KB" => 1024u64,
        b"m" | b"M" | b"MB" => 1024u64 * 1024u64,
        b"g" | b"G" | b"GB" => 1024u64 * 1024u64 * 1024u64,
        b"t" | b"T" => 1024u64 * 1024u64 * 1024u64 * 1024u64,
        _ => return None,
    };
    num.checked_mul(mult)
}

fn parse_checkpoint_action(val: &[u8]) -> Result<CheckpointAction, ()> {
    if val == b"." || val == b"dot" {
        Ok(CheckpointAction::Dot)
    } else if val == b"echo" {
        Ok(CheckpointAction::Echo(None))
    } else if let Some(rest) = val.strip_prefix(b"echo=") {
        Ok(CheckpointAction::Echo(Some(unquote_c_escapes(rest))))
    } else if let Some(rest) = val.strip_prefix(b"ttyout=") {
        let s = unquote_c_escapes(rest);
        if s == b"." {
            Ok(CheckpointAction::Dot)
        } else {
            Ok(CheckpointAction::Ttyout(s))
        }
    } else if let Some(rest) = val.strip_prefix(b"sleep=") {
        let secs = core::str::from_utf8(rest).ok().and_then(|s| s.parse::<u64>().ok()).ok_or(())?;
        Ok(CheckpointAction::Sleep(secs))
    } else if val == b"wait=SIGUSR1" || val == b"wait=USR1" || val == b"wait=10" {
        Ok(CheckpointAction::WaitSigUsr1)
    } else if let Some(rest) = val.strip_prefix(b"exec=") {
        Ok(CheckpointAction::Exec(unquote_c_escapes(rest)))
    } else {
        Err(())
    }
}

fn parse_mtime_value(sys: &mut dyn Sys, raw: &[u8]) -> Option<i64> {
    if let Some(rest) = raw.strip_prefix(b"@") {
        return core::str::from_utf8(rest).ok()?.parse::<i64>().ok();
    }
    if let Ok(v) = core::str::from_utf8(raw).unwrap_or("").parse::<i64>() {
        return Some(v);
    }
    let tz = sys
        .env_var(b"TZ")
        .map(|spec| TzRule::from_env_or_zoneinfo(&spec, sys.read_file(b"/etc/localtime").ok().as_deref()))
        .unwrap_or_else(|| crate::date::load_current_tz(sys));
    let now = sys.clock_realtime_timespec().unwrap_or((0, 0));
    parse_gnu_datetime(raw, now.0, now.1, &tz, &mut |p| sys.read_file(p).ok())
        .ok()
        .map(|p| p.sec)
}

fn apply_delayed_extract_dirs(
    sys: &mut dyn Sys,
    opts: &TarOpts,
    deferred_dirs: Vec<(Vec<u8>, u32, i64, bool, bool)>,
) {
    if opts.to_stdout {
        return;
    }
    for (dpath, mode, mtime, apply_mode, apply_time) in deferred_dirs.into_iter().rev() {
        match sys.open_dir_at(rustbox_sys::AT_FDCWD, &dpath, true) {
            Ok(dfd) => {
                if apply_mode {
                    let _ = sys.fchmod_fd(dfd, mode);
                }
                if apply_time && !opts.touch_mtime {
                    let _ = sys.utimensat_path(
                        Some(dfd),
                        None,
                        Some([(mtime, 0), (mtime, 0)]),
                        false,
                    );
                }
                let _ = sys.close_fd(dfd);
            }
            Err(38) => {
                if sys.lstat_kind(&dpath) == Ok(FileKind::Dir) {
                    if apply_mode {
                        let _ = sys.chmod_path(&dpath, mode);
                    }
                    if apply_time && !opts.touch_mtime {
                        let _ = sys.utimensat_path(
                            None,
                            Some(&dpath),
                            Some([(mtime, 0), (mtime, 0)]),
                            true,
                        );
                    }
                }
            }
            Err(_) => {}
        }
    }
}

pub fn run_tar(sys: &mut dyn Sys, args: &[&[u8]]) -> i32 {
    let prog = args.first().copied().unwrap_or(b"tar");
    let (start_sec, start_nsec) = sys.clock_realtime_timespec().unwrap_or((0, 0));
    let cwd = sys.getcwd().unwrap_or_else(|_| b".".to_vec());
    let mut opts = TarOpts {
        op: TarOp::None,
        verbose: 0,
        archive: None,
        archives: Vec::new(),
        format: TarFormat::Gnu,
        sort_name: false,
        owner: None,
        group: None,
        owner_map: None,
        group_map: None,
        numeric_owner: false,
        mtime: None,
        clamp_mtime: false,
        mode_changes: None,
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
        overwrite: false,
        no_overwrite_dir: false,
        keep_directory_symlink: false,
        same_permissions: None,
        same_owner: None,
        touch_mtime: false,
        absolute_names: false,
        dereference: false,
        one_file_system: false,
        sparse: false,
        sparse_version: (1, 0),
        hole_detection: HoleDetection::Default,
        remove_files: false,
        verify: false,
        ignore_failed_read: false,
        check_links: false,
        label: None,
        index_file: None,
        listed_inc: None,
        incremental: false,
        dump_level: None,
        check_device: true,
        block_number: false,
        multi_volume: false,
        tape_length: None,
        occurrence: None,
        checkpoint: None,
        checkpoint_actions: Vec::new(),
        pax_options: Vec::new(),
        backup: false,
        backup_suffix: sys
            .env_var(b"SIMPLE_BACKUP_SUFFIX")
            .unwrap_or_else(|| b"~".to_vec()),
        full_time: false,
        quoting_style: QuotingStyle::Escape,
        xattrs: false,
        xattrs_include: Vec::new(),
        xattrs_exclude: Vec::new(),
        acls: false,
        selinux: false,
        warn_record_size: true,
        warn_file_changed: true,
        warn_file_removed: true,
        warn_file_shrank: true,
        warn_new_dir: true,
        warn_rename_dir: true,
        warn_xdev: true,
        warn_existing_file: true,
        read_full_records: false,
    };

    let mut pos = PosState {
        ch_dir: None,
        recursion: true,
        wildcards: None,
        anchored: None,
        match_slash: true,
        icase: false,
    };
    let mut c_count = 0usize;
    let mut c_after_operand = false;

    let set_op = |opts: &mut TarOpts, new_op: TarOp| {
        if opts.op != TarOp::None && opts.op != new_op {
            opts.op = TarOp::Conflict;
        } else {
            opts.op = new_op;
        }
    };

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
    let mut saw_files_from = false;
    let mut verify_flag_str: Option<Vec<u8>> = None;
    let mut occurrence_flag_str: Option<Vec<u8>> = None;
    let mut ineffective_positional: Vec<Vec<u8>> = Vec::new();
    let mut last_operand_idx: Option<usize> = None;
    let mut positional_log: Vec<(usize, Vec<u8>)> = Vec::new();

    let passwd_data = sys.read_file(b"/etc/passwd").unwrap_or_default();
    let group_data = sys.read_file(b"/etc/group").unwrap_or_default();

    // Handle old-style clustered options at the first CLI argument (e.g., `tar cf archive file`)
    let mut old_style_consumed_end = env_count;
    if env_count < all_toks.len() {
        let first_cli = &all_toks[env_count];
        if !first_cli.is_empty() && !first_cli.starts_with(b"-") {
            let mut next_arg = env_count + 1;
            for &ch in first_cli {
                match ch {
                    b'c' => set_op(&mut opts, TarOp::Create),
                    b't' => set_op(&mut opts, TarOp::List),
                    b'x' => set_op(&mut opts, TarOp::Extract),
                    b'r' => set_op(&mut opts, TarOp::Append),
                    b'u' => set_op(&mut opts, TarOp::Update),
                    b'd' => set_op(&mut opts, TarOp::Diff),
                    b'A' => set_op(&mut opts, TarOp::Catenate),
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
                    b'p' => opts.same_permissions = Some(true),
                    b'P' => opts.absolute_names = true,
                    b'S' => opts.sparse = true,
                    b'l' => opts.check_links = true,
                    b'G' => opts.incremental = true,
                    b'M' => opts.multi_volume = true,
                    b'R' => opts.block_number = true,
                    b's' | b'B' | b'i' | b'Z' | b'U' | b'n' | b'w' => {
                        if ch == b'B' {
                            opts.read_full_records = true;
                        }
                    }
                    b'W' => {
                        opts.verify = true;
                        verify_flag_str = Some(b"--verify".to_vec());
                    }
                    b'0' => {
                        null_files_from = true;
                        verbatim_files_from = true;
                    }
                    b'f' | b'C' | b'T' | b'X' | b'b' | b'V' | b'I' | b'g' | b'H' | b'L' => {
                        if next_arg >= all_toks.len() {
                            emit_stderr(sys, b"tar: option requires an argument\n");
                            return 2;
                        }
                        let val = all_toks[next_arg].clone();
                        next_arg += 1;
                        match ch {
                            b'f' => {
                                if opts.archives.is_empty() {
                                    opts.archive = Some(val.clone());
                                }
                                opts.archives.push(val);
                            }
                            b'C' => {
                                c_count += 1;
                                if !opts.operands.is_empty() {
                                    c_after_operand = true;
                                }
                                pos.ch_dir = chain_ch_dir(&pos.ch_dir, &val);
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
                                    &mut saw_files_from,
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
                            b'g' => {
                                opts.listed_inc = Some(val);
                                opts.incremental = true;
                            }
                            b'H' => {
                                if let Some(f) = parse_format_name(&val) {
                                    opts.format = f;
                                }
                            }
                            b'L' => {
                                let Some(sz) = parse_tar_size_bytes(&val, 1024) else {
                                    let msg = format!(
                                        "{}: {}: Invalid tape length\n",
                                        String::from_utf8_lossy(prog),
                                        String::from_utf8_lossy(&val)
                                    );
                                    emit_stderr(sys, msg.as_bytes());
                                    return 2;
                                };
                                opts.tape_length = Some(sz);
                                opts.multi_volume = true;
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
            old_style_consumed_end = next_arg;
        }
    }

    let mut i = 0usize;
    let mut force_operands = false;
    while i < all_toks.len() {
        if i == env_count && old_style_consumed_end > env_count {
            i = old_style_consumed_end;
            continue;
        }
        let a = all_toks[i].clone();
        if force_operands {
            last_operand_idx = Some(opts.operands.len());
            push_operand(&mut opts, &pos, a);
            i += 1;
            continue;
        }
        if a == b"--" {
            force_operands = true;
            i += 1;
            continue;
        }
        if a.starts_with(b"--") {
            let body = &a[2..];
            let (raw_name, eq_val) = match body.iter().position(|&b| b == b'=') {
                Some(p) => (&body[..p], Some(body[p + 1..].to_vec())),
                None => (body, None),
            };
            let def = match lookup_long_opt(raw_name) {
                Ok(d) => d,
                Err(()) => {
                    let msg = format!(
                        "{}: unrecognized option '{}'\nTry '{} --help' or '{} --usage' for more information.\n",
                        String::from_utf8_lossy(prog),
                        String::from_utf8_lossy(&a),
                        String::from_utf8_lossy(prog),
                        String::from_utf8_lossy(prog)
                    );
                    emit_stderr(sys, msg.as_bytes());
                    return 2;
                }
            };
            let val: Option<Vec<u8>> = match def.req {
                ArgReq::None => {
                    if eq_val.is_some() {
                        let msg = format!(
                            "{}: option '--{}' doesn't allow an argument\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(def.name)
                        );
                        emit_stderr(sys, msg.as_bytes());
                        return 2;
                    }
                    None
                }
                ArgReq::Optional => eq_val,
                ArgReq::Required => {
                    if let Some(v) = eq_val {
                        Some(v)
                    } else if i + 1 < all_toks.len() {
                        i += 1;
                        Some(all_toks[i].clone())
                    } else {
                        let msg = format!(
                            "{}: option '--{}' requires an argument\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(def.name)
                        );
                        emit_stderr(sys, msg.as_bytes());
                        return 2;
                    }
                }
            };
            match def.kind {
                OptKind::Help => {
                    if let Ok(text) = zlib_decompress(TAR_HELP_ZLIB, TAR_HELP_LEN) {
                        if let Err(c) = tar_write_stdout(sys, prog, &text) {
                            return c;
                        }
                    }
                    return tar_finish_stdout(sys, prog, 0);
                }
                OptKind::Usage => {
                    if let Err(c) = tar_write_stdout(sys, prog, TAR_USAGE) {
                        return c;
                    }
                    return tar_finish_stdout(sys, prog, 0);
                }
                OptKind::Version => {
                    if let Err(c) = tar_write_stdout(sys, prog, TAR_VERSION) {
                        return c;
                    }
                    return tar_finish_stdout(sys, prog, 0);
                }
                OptKind::Create => set_op(&mut opts, TarOp::Create),
                OptKind::List => set_op(&mut opts, TarOp::List),
                OptKind::Extract => set_op(&mut opts, TarOp::Extract),
                OptKind::Append => set_op(&mut opts, TarOp::Append),
                OptKind::Update => set_op(&mut opts, TarOp::Update),
                OptKind::Diff => set_op(&mut opts, TarOp::Diff),
                OptKind::Catenate => set_op(&mut opts, TarOp::Catenate),
                OptKind::Delete => set_op(&mut opts, TarOp::Delete),
                OptKind::TestLabel => set_op(&mut opts, TarOp::TestLabel),
                OptKind::Verbose => opts.verbose += 1,
                OptKind::NumericOwner => opts.numeric_owner = true,
                OptKind::Gzip => opts.compress = CompressKind::Gzip,
                OptKind::Bzip2 => opts.compress = CompressKind::Bzip2,
                OptKind::Xz => opts.compress = CompressKind::Xz,
                OptKind::Lzip => opts.compress = CompressKind::Lzip,
                OptKind::Lzop => opts.compress = CompressKind::Lzop,
                OptKind::Zstd => opts.compress = CompressKind::Zstd,
                OptKind::AutoCompress => opts.compress = CompressKind::Auto,
                OptKind::NoAutoCompress => opts.compress = CompressKind::None,
                OptKind::ToStdout => opts.to_stdout = true,
                OptKind::KeepOldFiles => opts.keep_old_files = true,
                OptKind::SkipOldFiles => opts.skip_old_files = true,
                OptKind::Overwrite => opts.overwrite = true,
                OptKind::OverwriteDir => opts.no_overwrite_dir = false,
                OptKind::NoOverwriteDir => opts.no_overwrite_dir = true,
                OptKind::KeepDirSymlink => opts.keep_directory_symlink = true,
                OptKind::SamePerms => opts.same_permissions = Some(true),
                OptKind::NoSamePerms => opts.same_permissions = Some(false),
                OptKind::Preserve => opts.same_permissions = Some(true),
                OptKind::SameOwner => opts.same_owner = Some(true),
                OptKind::NoSameOwner => opts.same_owner = Some(false),
                OptKind::SameOrder => {}
                OptKind::Touch => opts.touch_mtime = true,
                OptKind::ClampMtime => opts.clamp_mtime = true,
                OptKind::Utc | OptKind::IgnoreZeros => {}
                OptKind::BlockNumber => opts.block_number = true,
                OptKind::Incremental => opts.incremental = true,
                OptKind::Level => {
                    if let Some(v) = val {
                        let Ok(lvl) = core::str::from_utf8(&v).unwrap_or("").parse::<usize>() else {
                            let msg = format!(
                                "{}: Invalid incremental level value\n",
                                String::from_utf8_lossy(prog)
                            );
                            emit_stderr(sys, msg.as_bytes());
                            return 2;
                        };
                        opts.dump_level = Some(lvl);
                    }
                }
                OptKind::CheckDevice => opts.check_device = true,
                OptKind::NoCheckDevice => opts.check_device = false,
                OptKind::RecordSize => {
                    if let Some(v) = val {
                        let Some(sz) = parse_tar_size_bytes(&v, 1) else {
                            let msg = format!(
                                "{}: {}: Invalid record size\n",
                                String::from_utf8_lossy(prog),
                                String::from_utf8_lossy(&v)
                            );
                            emit_stderr(sys, msg.as_bytes());
                            return 2;
                        };
                        if sz == 0 || sz % 512 != 0 {
                            let msg = format!(
                                "{}: Record size must be a multiple of 512.\n",
                                String::from_utf8_lossy(prog)
                            );
                            emit_stderr(sys, msg.as_bytes());
                            return 2;
                        }
                        opts.blocking_factor = (sz / 512) as usize;
                    }
                }
                OptKind::ReadFullRecords => opts.read_full_records = true,
                OptKind::MultiVolume => opts.multi_volume = true,
                OptKind::AbsoluteNames => opts.absolute_names = true,
                OptKind::Dereference => opts.dereference = true,
                OptKind::OneFileSystem => opts.one_file_system = true,
                OptKind::Sparse => opts.sparse = true,
                OptKind::RemoveFiles => opts.remove_files = true,
                OptKind::Verify => {
                    opts.verify = true;
                    verify_flag_str = Some(b"--verify".to_vec());
                }
                OptKind::IgnoreFailedRead => opts.ignore_failed_read = true,
                OptKind::CheckLinks => opts.check_links = true,
                OptKind::DelayDirRestore | OptKind::NoDelayDirRestore => {}
                OptKind::V7Format => opts.format = TarFormat::V7,
                OptKind::NoNull => null_files_from = false,
                OptKind::FullTime => opts.full_time = true,
                OptKind::ShowTransformed => opts.show_transformed = true,
                OptKind::Posix => opts.format = TarFormat::Pax,
                OptKind::Null => {
                    null_files_from = true;
                    verbatim_files_from = true;
                }
                OptKind::VerbatimFilesFrom => verbatim_files_from = true,
                OptKind::NoVerbatimFilesFrom => verbatim_files_from = false,
                OptKind::Recursion => {
                    pos.recursion = true;
                    positional_log.push((opts.operands.len(), b"--recursion".to_vec()));
                }
                OptKind::NoRecursion => {
                    pos.recursion = false;
                    positional_log.push((opts.operands.len(), b"--no-recursion".to_vec()));
                }
                OptKind::Wildcards => pos.wildcards = Some(true),
                OptKind::NoWildcards => pos.wildcards = Some(false),
                OptKind::Anchored => pos.anchored = Some(true),
                OptKind::NoAnchored => pos.anchored = Some(false),
                OptKind::WildcardsMatchSlash => pos.match_slash = true,
                OptKind::NoWildcardsMatchSlash => pos.match_slash = false,
                OptKind::IgnoreCase => pos.icase = true,
                OptKind::NoIgnoreCase => pos.icase = false,
                OptKind::ExcludeCaches => opts.exclude_tags.push(ExcludeTagRule {
                    kind: ExcludeTagKind::Caches,
                    filename: b"CACHEDIR.TAG".to_vec(),
                }),
                OptKind::ExcludeCachesUnder => opts.exclude_tags.push(ExcludeTagRule {
                    kind: ExcludeTagKind::CachesUnder,
                    filename: b"CACHEDIR.TAG".to_vec(),
                }),
                OptKind::ExcludeCachesAll => opts.exclude_tags.push(ExcludeTagRule {
                    kind: ExcludeTagKind::CachesAll,
                    filename: b"CACHEDIR.TAG".to_vec(),
                }),
                OptKind::ExcludeBackups => {
                    push_exclude_pat(&mut opts, &pos, b"*~");
                    push_exclude_pat(&mut opts, &pos, b".#*");
                    push_exclude_pat(&mut opts, &pos, b"#*#");
                }
                OptKind::ExcludeVcs => {
                    for v in [
                        b"CVS".as_slice(), b".cvsignore", b"RCS", b"SCCS", b".svn", b".git",
                        b".gitignore", b".gitattributes", b".gitmodules", b".arch-ids", b"{arch}",
                        b"=RELEASE-ID", b"=meta-update", b"=update", b".bzr", b".bzrignore",
                        b".bzrtags", b".hg", b".hgignore", b".hgtags", b"_darcs",
                    ] {
                        push_exclude_pat(&mut opts, &pos, v);
                    }
                }
                OptKind::ExcludeVcsIgnores => {}
                OptKind::Xattrs => {
                    opts.xattrs = true;
                    opts.format = TarFormat::Pax;
                }
                OptKind::NoXattrs => opts.xattrs = false,
                OptKind::Acls => {
                    opts.acls = true;
                    opts.format = TarFormat::Pax;
                }
                OptKind::NoAcls => opts.acls = false,
                OptKind::Selinux => {
                    opts.selinux = true;
                    opts.format = TarFormat::Pax;
                }
                OptKind::NoSelinux => opts.selinux = false,
                OptKind::OneTopLevel => opts.one_top_level = Some(val.unwrap_or_default()),
                OptKind::Checkpoint => {
                    if let Some(ref v) = val {
                        if let Some(rest) = v.strip_prefix(b".") {
                            let n = if rest.is_empty() {
                                10
                            } else {
                                core::str::from_utf8(rest)
                                    .ok()
                                    .and_then(|s| s.parse().ok())
                                    .unwrap_or(10)
                            };
                            opts.checkpoint = Some(n);
                            opts.checkpoint_actions.clear();
                            opts.checkpoint_actions.push(CheckpointAction::Dot);
                        } else {
                            opts.checkpoint = core::str::from_utf8(v)
                                .ok()
                                .and_then(|s| s.parse().ok())
                                .or(Some(10));
                        }
                    } else {
                        opts.checkpoint = Some(10);
                    }
                }
                OptKind::CheckpointAction => {
                    let v = val.unwrap_or_default();
                    if opts.checkpoint.is_none() {
                        opts.checkpoint = Some(10);
                    }
                    match parse_checkpoint_action(&v) {
                        Ok(act) => opts.checkpoint_actions.push(act),
                        Err(()) => {
                            let msg = format!(
                                "{}: {}: unknown checkpoint action\n",
                                String::from_utf8_lossy(prog),
                                String::from_utf8_lossy(&v)
                            );
                            emit_stderr(sys, msg.as_bytes());
                            return 2;
                        }
                    }
                }
                OptKind::Occurrence => {
                    let n = val
                        .as_deref()
                        .and_then(|v| core::str::from_utf8(v).ok()?.parse().ok())
                        .unwrap_or(1);
                    opts.occurrence = Some(n);
                    occurrence_flag_str = Some(b"--occurrence".to_vec());
                }
                OptKind::Backup => {
                    opts.backup = val.as_deref() != Some(b"none") && val.as_deref() != Some(b"off");
                }
                OptKind::Format => {
                    if let Some(f) = val.as_deref().and_then(parse_format_name) {
                        opts.format = f;
                    }
                }
                OptKind::Sort => {
                    if val.as_deref() == Some(b"name") {
                        opts.sort_name = true;
                    }
                }
                OptKind::Owner => {
                    if let Some(v) = val {
                        opts.owner = Some(parse_owner_spec(&v, &passwd_data, false));
                    }
                }
                OptKind::Group => {
                    if let Some(v) = val {
                        opts.group = Some(parse_owner_spec(&v, &group_data, true));
                    }
                }
                OptKind::OwnerMap => {
                    if let Some(v) = val {
                        let m = parse_owner_map(sys, &v, &passwd_data, false);
                        opts.owner_map = Some(m);
                    }
                }
                OptKind::GroupMap => {
                    if let Some(v) = val {
                        let m = parse_owner_map(sys, &v, &group_data, true);
                        opts.group_map = Some(m);
                    }
                }
                OptKind::Mode => {
                    if let Some(v) = val {
                        opts.mode_changes = mode_compile(&v);
                    }
                }
                OptKind::Mtime => {
                    if let Some(v) = val {
                        opts.mtime = parse_mtime_value(sys, &v);
                    }
                }
                OptKind::File => {
                    if let Some(v) = val {
                        if opts.archives.is_empty() {
                            opts.archive = Some(v.clone());
                        }
                        opts.archives.push(v);
                    }
                }
                OptKind::Directory => {
                    if let Some(v) = val {
                        c_count += 1;
                        if !opts.operands.is_empty() {
                            c_after_operand = true;
                        }
                        positional_log.push((
                            opts.operands.len(),
                            format!("-C '{}'", String::from_utf8_lossy(&v)).into_bytes(),
                        ));
                        pos.ch_dir = chain_ch_dir(&pos.ch_dir, &v);
                    }
                }
                OptKind::Exclude => {
                    if let Some(v) = val {
                        positional_log.push((
                            opts.operands.len(),
                            format!("--exclude '{}'", String::from_utf8_lossy(&v)).into_bytes(),
                        ));
                        push_exclude_pat(&mut opts, &pos, &v);
                    }
                }
                OptKind::ExcludeFrom => {
                    if let Some(v) = val {
                        if let Ok(pats) = parse_exclude_file(sys, &v) {
                            for p in pats {
                                push_exclude_pat(&mut opts, &pos, &p);
                            }
                        }
                    }
                }
                OptKind::ExcludeTag => {
                    if let Some(v) = val {
                        opts.exclude_tags.push(ExcludeTagRule {
                            kind: ExcludeTagKind::Tag,
                            filename: v,
                        });
                    }
                }
                OptKind::ExcludeTagUnder => {
                    if let Some(v) = val {
                        opts.exclude_tags.push(ExcludeTagRule {
                            kind: ExcludeTagKind::TagUnder,
                            filename: v,
                        });
                    }
                }
                OptKind::ExcludeTagAll => {
                    if let Some(v) = val {
                        opts.exclude_tags.push(ExcludeTagRule {
                            kind: ExcludeTagKind::TagAll,
                            filename: v,
                        });
                    }
                }
                OptKind::AddFile => {
                    if let Some(v) = val {
                        last_operand_idx = Some(opts.operands.len());
                        push_operand(&mut opts, &pos, v);
                    }
                }
                OptKind::FilesFrom => {
                    if let Some(v) = val {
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
                            &mut saw_files_from,
                        ) {
                            return c;
                        }
                    }
                }
                OptKind::Transform => {
                    if let Some(v) = val {
                        match parse_transform_expr(&v) {
                            Ok(r) => opts.transforms.extend(r),
                            Err(msg) => {
                                emit_stderr(sys, &msg);
                                emit_stderr(sys, b"\n");
                                return 2;
                            }
                        }
                    }
                }
                OptKind::StripComponents => {
                    opts.strip_components = val
                        .as_deref()
                        .and_then(|v| core::str::from_utf8(v).ok()?.parse().ok())
                        .unwrap_or(0);
                }
                OptKind::BlockingFactor => {
                    opts.blocking_factor = val
                        .as_deref()
                        .and_then(|v| core::str::from_utf8(v).ok()?.parse().ok())
                        .unwrap_or(20);
                }
                OptKind::Label => opts.label = val,
                OptKind::IndexFile => opts.index_file = val,
                OptKind::ListedInc => {
                    opts.listed_inc = val;
                    opts.incremental = true;
                }
                OptKind::UseCompressProgram => {
                    opts.compress = CompressKind::Custom;
                    opts.compress_prog = val;
                }
                OptKind::PaxOption => {
                    if let Some(v) = val {
                        opts.pax_options.push(v);
                    }
                }
                OptKind::Suffix => {
                    if let Some(v) = val {
                        opts.backup_suffix = v;
                    }
                }
                OptKind::QuotingStyleOpt => {
                    if let Some(qs) = val.as_deref().and_then(parse_quoting_style) {
                        opts.quoting_style = qs;
                    }
                }
                OptKind::SparseVersion => {
                    if let Some(v) = val {
                        let mut parts = v.split(|&b| b == b'.');
                        let maj = parts
                            .next()
                            .and_then(|s| core::str::from_utf8(s).ok()?.parse().ok())
                            .unwrap_or(1);
                        let min = parts
                            .next()
                            .and_then(|s| core::str::from_utf8(s).ok()?.parse().ok())
                            .unwrap_or(0);
                        opts.sparse_version = (maj, min);
                    }
                }
                OptKind::HoleDetection => {
                    if val.as_deref() == Some(b"seek") {
                        opts.hole_detection = HoleDetection::Seek;
                    } else if val.as_deref() == Some(b"raw") {
                        opts.hole_detection = HoleDetection::Raw;
                    }
                }
                OptKind::TapeLength => {
                    if let Some(v) = val {
                        let Some(sz) = parse_tar_size_bytes(&v, 1024) else {
                            let msg = format!(
                                "{}: {}: Invalid tape length\n",
                                String::from_utf8_lossy(prog),
                                String::from_utf8_lossy(&v)
                            );
                            emit_stderr(sys, msg.as_bytes());
                            return 2;
                        };
                        opts.tape_length = Some(sz);
                        opts.multi_volume = true;
                    }
                }
                OptKind::Warning => {
                    if let Some(v) = val {
                        for item in v.split(|&b| b == b',') {
                            let (neg, key) = if let Some(rest) = item.strip_prefix(b"no-") {
                                (true, rest)
                            } else {
                                (false, item)
                            };
                            match key {
                                b"none" => {
                                    opts.warn_record_size = false;
                                    opts.warn_file_changed = false;
                                    opts.warn_file_removed = false;
                                    opts.warn_file_shrank = false;
                                    opts.warn_new_dir = false;
                                    opts.warn_rename_dir = false;
                                    opts.warn_xdev = false;
                                    opts.warn_existing_file = false;
                                }
                                b"all" => {
                                    opts.warn_record_size = !neg;
                                    opts.warn_file_changed = !neg;
                                    opts.warn_file_removed = !neg;
                                    opts.warn_file_shrank = !neg;
                                    opts.warn_new_dir = !neg;
                                    opts.warn_rename_dir = !neg;
                                    opts.warn_xdev = !neg;
                                    opts.warn_existing_file = !neg;
                                }
                                b"record-size" => opts.warn_record_size = !neg,
                                b"file-changed" => opts.warn_file_changed = !neg,
                                b"file-removed" => opts.warn_file_removed = !neg,
                                b"file-shrank" => opts.warn_file_shrank = !neg,
                                b"new-directory" | b"new-dir" => opts.warn_new_dir = !neg,
                                b"rename-directory" => opts.warn_rename_dir = !neg,
                                b"xdev" => opts.warn_xdev = !neg,
                                b"existing-file" => opts.warn_existing_file = !neg,
                                _ => {}
                            }
                        }
                    }
                }
                OptKind::XattrsInclude => {
                    if let Some(v) = val {
                        opts.xattrs = true;
                        opts.format = TarFormat::Pax;
                        opts.xattrs_include.push(v);
                    }
                }
                OptKind::XattrsExclude => {
                    if let Some(v) = val {
                        opts.xattrs = true;
                        opts.format = TarFormat::Pax;
                        opts.xattrs_exclude.push(v);
                    }
                }
            }
        } else if a.starts_with(b"-") && a.len() > 1 {
            let mut j = 1usize;
            while j < a.len() {
                let ch = a[j];
                match ch {
                    b'c' => set_op(&mut opts, TarOp::Create),
                    b't' => set_op(&mut opts, TarOp::List),
                    b'x' => set_op(&mut opts, TarOp::Extract),
                    b'r' => set_op(&mut opts, TarOp::Append),
                    b'u' => set_op(&mut opts, TarOp::Update),
                    b'd' => set_op(&mut opts, TarOp::Diff),
                    b'A' => set_op(&mut opts, TarOp::Catenate),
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
                    b'p' => opts.same_permissions = Some(true),
                    b'P' => opts.absolute_names = true,
                    b'S' => opts.sparse = true,
                    b'l' => opts.check_links = true,
                    b'G' => opts.incremental = true,
                    b'M' => opts.multi_volume = true,
                    b'R' => opts.block_number = true,
                    b's' | b'B' | b'i' | b'Z' | b'U' | b'n' | b'w' => {
                        if ch == b'B' {
                            opts.read_full_records = true;
                        }
                    }
                    b'W' => {
                        opts.verify = true;
                        verify_flag_str = Some(b"--verify".to_vec());
                    }
                    b'0' => {
                        null_files_from = true;
                        verbatim_files_from = true;
                    }
                    b'f' | b'C' | b'T' | b'X' | b'b' | b'V' | b'I' | b'g' | b'H' | b'L' => {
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
                            b'f' => {
                                if opts.archives.is_empty() {
                                    opts.archive = Some(val.clone());
                                }
                                opts.archives.push(val);
                            }
                            b'C' => {
                                c_count += 1;
                                if !opts.operands.is_empty() {
                                    c_after_operand = true;
                                }
                                positional_log.push((
                                    opts.operands.len(),
                                    format!("-C '{}'", String::from_utf8_lossy(&val)).into_bytes(),
                                ));
                                pos.ch_dir = chain_ch_dir(&pos.ch_dir, &val);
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
                                    &mut saw_files_from,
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
                            b'g' => {
                                opts.listed_inc = Some(val);
                                opts.incremental = true;
                            }
                            b'H' => {
                                if let Some(f) = parse_format_name(&val) {
                                    opts.format = f;
                                }
                            }
                            b'L' => {
                                let Some(sz) = parse_tar_size_bytes(&val, 1024) else {
                                    let msg = format!(
                                        "{}: {}: Invalid tape length\n",
                                        String::from_utf8_lossy(prog),
                                        String::from_utf8_lossy(&val)
                                    );
                                    emit_stderr(sys, msg.as_bytes());
                                    return 2;
                                };
                                opts.tape_length = Some(sz);
                                opts.multi_volume = true;
                            }
                            _ => {}
                        }
                        break;
                    }
                    b'?' => {
                        if let Ok(text) = zlib_decompress(TAR_HELP_ZLIB, TAR_HELP_LEN) {
                            if let Err(c) = tar_write_stdout(sys, prog, &text) {
                                return c;
                            }
                        }
                        return tar_finish_stdout(sys, prog, 0);
                    }
                    b'F' | b'K' | b'N' => {
                        if j + 1 < a.len() {
                            break;
                        } else if i + 1 < all_toks.len() && !all_toks[i + 1].starts_with(b"-") {
                            i += 1;
                            break;
                        }
                    }
                    _ => {
                        let msg = format!(
                            "{}: invalid option -- '{}'\nTry '{} --help' or '{} --usage' for more information.\n",
                            String::from_utf8_lossy(prog),
                            ch as char,
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(prog)
                        );
                        emit_stderr(sys, msg.as_bytes());
                        return 2;
                    }
                }
                j += 1;
            }
        } else {
            last_operand_idx = Some(opts.operands.len());
            push_operand(&mut opts, &pos, a);
        }
        i += 1;
    }

    let total_ops = opts.operands.len();
    for (op_idx, desc) in positional_log {
        if last_operand_idx.is_some()
            && op_idx == total_ops
            && total_ops > 0
            && matches!(opts.op, TarOp::Create | TarOp::Append | TarOp::Update)
        {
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

    if matches!(opts.op, TarOp::Create | TarOp::Append | TarOp::Update) && opts.format != TarFormat::Pax
    {
        let bad_flag = if opts.acls {
            Some("--acls")
        } else if opts.selinux {
            Some("--selinux")
        } else if opts.xattrs {
            Some("--xattrs")
        } else {
            None
        };
        if let Some(flag) = bad_flag {
            let msg = format!(
                "{}: {} can be used only on POSIX archives\nTry '{} --help' or '{} --usage' for more information.\n",
                String::from_utf8_lossy(prog),
                flag,
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(prog),
            );
            emit_stderr(sys, msg.as_bytes());
            return 2;
        }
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
        emit_stderr(sys, msg.as_bytes());
        2
    };

    if opts.archives.len() > 1 && !opts.multi_volume {
        let msg = format!(
            "{}: Multiple archive files require '-M' option\nTry '{} --help' or '{} --usage' for more information.\n",
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(prog),
        );
        emit_stderr(sys, msg.as_bytes());
        return 2;
    }

    if let Some(tl) = opts.tape_length {
        let rec_bytes = (opts.blocking_factor.max(1) as u64) * 512;
        if tl < rec_bytes {
            let msg = format!(
                "{}: Volume length cannot be less than record size\nTry '{} --help' or '{} --usage' for more information.\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(prog),
            );
            emit_stderr(sys, msg.as_bytes());
            return 2;
        }
    }

    if opts
        .checkpoint_actions
        .iter()
        .any(|a| matches!(a, CheckpointAction::WaitSigUsr1))
    {
        let _ = sys.dd_install_sigusr1(true);
        let _ = sys.dd_take_sigusr1();
    }

    let to_stdout_archive = matches!(opts.archive.as_deref(), None | Some(b"-"));
    let mut idx_buf = Vec::new();
    let mut ugswidth = 19usize;

    match opts.op {
        TarOp::Create => {
            if opts.listed_inc.is_some() {
                if c_count > 1 {
                    let msg = format!(
                        "{}: Only one -C option is allowed with --listed-incremental\nTry '{} --help' or '{} --usage' for more information.\n",
                        String::from_utf8_lossy(prog),
                        String::from_utf8_lossy(prog),
                        String::from_utf8_lossy(prog),
                    );
                    emit_stderr(sys, msg.as_bytes());
                    return 2;
                }
                if c_count == 1 && c_after_operand {
                    let msg = format!(
                        "{}: Using -C option inside file list is not allowed with --listed-incremental\nTry '{} --help' or '{} --usage' for more information.\n",
                        String::from_utf8_lossy(prog),
                        String::from_utf8_lossy(prog),
                        String::from_utf8_lossy(prog),
                    );
                    emit_stderr(sys, msg.as_bytes());
                    return 2;
                }
            }
            if opts.operands.is_empty() && !saw_files_from && opts.label.is_none() {
                emit_stderr(sys, b"tar: Cowardly refusing to create an empty archive\n");
                return 2;
            }
            let eff_comp = effective_compress_kind(&opts);
            let is_compressed = eff_comp != CompressKind::None;

            // Open output archive early (before collecting / modifying) when writing uncompressed to file.
            // If compressed, check output file writability early so `remfiles01/02` fail with `(child)`.
            let early_fd = if !to_stdout_archive {
                if let Some(ref out_file) = opts.archive {
                    match sys.open_create_mode(out_file, 0o666, true, false) {
                        Ok(fd) => Some(fd),
                        Err(errno) => {
                            let err_prog = if is_compressed {
                                let mut p = prog.to_vec();
                                p.extend_from_slice(b" (child)");
                                p
                            } else {
                                prog.to_vec()
                            };
                            emit_stderr(
                                sys,
                                &format_prog_errno(&err_prog, out_file, b"Cannot open", errno),
                            );
                            let fatal = format!(
                                "{}: Error is not recoverable: exiting now\n",
                                String::from_utf8_lossy(&err_prog)
                            );
                            emit_stderr(sys, fatal.as_bytes());
                            return 2;
                        }
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let sink_dest = if is_compressed {
                if let Some(fd) = early_fd {
                    let _ = sys.close_fd(fd);
                }
                SinkDest::Buffer(Vec::new())
            } else if to_stdout_archive {
                SinkDest::Stdout
            } else if let Some(fd) = early_fd {
                SinkDest::Fd(fd)
            } else {
                SinkDest::Stdout
            };

            let mut sink = ArchiveSink::new(sink_dest, &opts, prog, start_sec);
            let pax_cfg = PaxSettings::from_options(&opts.pax_options);

            let mut exit_status = if had_parse_err { 2 } else { 0 };
            let mut stripped_leading = false;
            let mut created_paths = Vec::new();
            let mut hardlinks: BTreeMap<(u64, u64), (Vec<u8>, u64, u64)> = BTreeMap::new();

            if let Some(ref lbl) = opts.label {
                let first_lbl = if opts.multi_volume {
                    format!("{} Volume 1", String::from_utf8_lossy(lbl)).into_bytes()
                } else {
                    lbl.clone()
                };
                if opts.format == TarFormat::Pax {
                    let mut recs = Vec::new();
                    push_pax_record(&mut recs, b"GNU.volume.label", &first_lbl);
                    if let Ok(ghdr) = build_ustar_header_with_pax(
                        b"GlobalHead",
                        b"",
                        0o644,
                        0,
                        0,
                        recs.len() as u64,
                        0,
                        b'g',
                        b"",
                        b"",
                        TarFormat::Ustar,
                        &[],
                        &pax_cfg,
                    ) {
                        let _ = sink.write_bytes(sys, &ghdr);
                        let _ = sink.write_bytes(sys, &recs);
                        let padded = ustar_pad_blocks(recs.len());
                        if padded > recs.len() {
                            let _ = sink.write_zeros(sys, padded - recs.len());
                        }
                    }
                } else if let Ok(vhdr) = build_ustar_header_with_pax(
                    &first_lbl,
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
                    &[],
                    &pax_cfg,
                ) {
                    if sink.write_bytes(sys, &vhdr).is_err() {
                        return 2;
                    }
                }
            }

            let pid = sys.getpid();
            let mut chunk_buf = vec![0u8; 64 * 1024];
            let arch_owned = opts
                .archive
                .as_deref()
                .filter(|&p| p != b"-")
                .map(|p| p.to_vec());
            let arch_ref = arch_owned.as_deref();

            if opts.incremental || opts.listed_inc.is_some() {
                let first_ch_dir = opts.operands.first().and_then(|o| o.ch_dir.as_deref());
                let mut snar_db = if let Some(ref snar_p) = opts.listed_inc {
                    crate::tar_inc::SnarDb::read_from(
                        sys,
                        &cwd,
                        snar_p,
                        opts.dump_level,
                        first_ch_dir,
                    )
                } else {
                    crate::tar_inc::SnarDb {
                        snap_sec: 0,
                        snap_nsec: -1,
                        dirs: Vec::new(),
                    }
                };
                if opts.operands.is_empty() {
                    push_operand(&mut opts, &pos, b".".to_vec());
                }
                let inc_nodes = crate::tar_inc::collect_incremental_nodes(
                    sys,
                    &mut snar_db,
                    &opts,
                    prog,
                    &cwd,
                    &mut exit_status,
                );
                let excl_all_ops = ExcludeSet::build(&opts.excludes);
                let mut failed_dir_nodes: Vec<bool> = vec![false; inc_nodes.len()];

                // Pass 1: emit all directories ('D' / PAX '5'+GNU.dumpdir) and any top-level regular files
                for (n_idx, node) in inc_nodes.iter().enumerate() {
                    if excl_all_ops.matches(&node.name) {
                        continue;
                    }
                    let fs_path = match &node.ch_dir {
                        Some(c) if !node.name.starts_with(b"/") => join_path(c, &node.name),
                        _ => node.name.clone(),
                    };
                    let fs_remove_path = if node.ch_dir.is_some() {
                        node.caname.clone()
                    } else {
                        fs_path.clone()
                    };
                    if !opts.absolute_names && node.name.starts_with(b"/") && !stripped_leading {
                        stripped_leading = true;
                        let msg = format!(
                            "{}: Removing leading `/' from member names\n",
                            String::from_utf8_lossy(prog)
                        );
                        emit_stderr(sys, msg.as_bytes());
                    }
                    let st = match sys.stat(&fs_path, opts.dereference) {
                        Ok(s) => s,
                        Err(errno) => {
                            failed_dir_nodes[n_idx] = true;
                            if node.parent_name.is_some() && errno == 2 {
                                if opts.warn_file_removed {
                                    let msg = format!(
                                        "{}: {}: File removed before we read it\n",
                                        String::from_utf8_lossy(prog),
                                        String::from_utf8_lossy(&node.name)
                                    );
                                    emit_stderr(sys, msg.as_bytes());
                                }
                                if !opts.ignore_failed_read && exit_status == 0 {
                                    exit_status = 1;
                                }
                            } else {
                                emit_stderr(sys, &format_prog_errno(prog, &node.name, b"Cannot stat", errno));
                                if !opts.ignore_failed_read {
                                    exit_status = 2;
                                }
                            }
                            continue;
                        }
                    };
                    if let Some(d_idx) = node.dir_idx {
                        let contents = snar_db.dirs[d_idx].contents.clone();
                        let tf = if opts.format == TarFormat::Pax { b'5' } else { b'D' };
                        let mut dir_orig = node.name.clone();
                        if !dir_orig.ends_with(b"/") {
                            dir_orig.push(b'/');
                        }
                        if stream_one_member(
                            sys,
                            &opts,
                            &SingleDumpInput {
                                fs_path: &fs_path,
                                fs_remove_path: &fs_remove_path,
                                orig_aname: &dir_orig,
                                st: &st,
                                override_typeflag: Some(tf),
                                override_payload: Some(&contents),
                            },
                            &mut sink,
                            to_stdout_archive,
                            &mut idx_buf,
                            &mut ugswidth,
                            prog,
                            &passwd_data,
                            &group_data,
                            &mut created_paths,
                            &mut exit_status,
                            &mut hardlinks,
                            &pax_cfg,
                            pid,
                            &mut chunk_buf,
                        )
                        .is_err()
                        {
                            return 2;
                        }
                    } else {
                        let is_reg_or_non_dir = (st.mode & 0o170000) != 0o040000;
                        if is_reg_or_non_dir
                            && crate::tar_inc::older_stat_time(
                                st.mtime_sec,
                                st.mtime_nsec,
                                snar_db.snap_sec,
                                snar_db.snap_nsec,
                            )
                            && (!opts.incremental
                                || crate::tar_inc::older_stat_time(
                                    st.ctime_sec,
                                    st.ctime_nsec,
                                    snar_db.snap_sec,
                                    snar_db.snap_nsec,
                                ))
                        {
                            continue;
                        }
                        if stream_one_member(
                            sys,
                            &opts,
                            &SingleDumpInput {
                                fs_path: &fs_path,
                                fs_remove_path: &fs_remove_path,
                                orig_aname: &node.name,
                                st: &st,
                                override_typeflag: None,
                                override_payload: None,
                            },
                            &mut sink,
                            to_stdout_archive,
                            &mut idx_buf,
                            &mut ugswidth,
                            prog,
                            &passwd_data,
                            &group_data,
                            &mut created_paths,
                            &mut exit_status,
                            &mut hardlinks,
                            &pax_cfg,
                            pid,
                            &mut chunk_buf,
                        )
                        .is_err()
                        {
                            return 2;
                        }
                    }
                }

                // Pass 2: dump 'Y' regular/symlink/etc. children of each directory node
                for (n_idx, node) in inc_nodes.iter().enumerate() {
                    if failed_dir_nodes[n_idx] || excl_all_ops.matches(&node.name) {
                        continue;
                    }
                    let Some(d_idx) = node.dir_idx else {
                        continue;
                    };
                    let entries = crate::tar_inc::dumpdir_entries(&snar_db.dirs[d_idx].contents);
                    let mut checked_parent_open = false;
                    let mut parent_gone = false;
                    for (code, child_nm) in entries {
                        if code != b'Y' {
                            continue;
                        }
                        if !checked_parent_open {
                            checked_parent_open = true;
                            let dir_fs = match &node.ch_dir {
                                Some(c) if !node.name.starts_with(b"/") => join_path(c, &node.name),
                                _ => node.name.clone(),
                            };
                            if let Err(errno) = sys.read_dir(&dir_fs) {
                                if node.parent_name.is_some() && errno == 2 {
                                    if opts.warn_file_removed {
                                        let msg = format!(
                                            "{}: {}: File removed before we read it\n",
                                            String::from_utf8_lossy(prog),
                                            String::from_utf8_lossy(&node.name)
                                        );
                                        emit_stderr(sys, msg.as_bytes());
                                    }
                                    if !opts.ignore_failed_read && exit_status == 0 {
                                        exit_status = 1;
                                    }
                                } else {
                                    emit_stderr(
                                        sys,
                                        &format_prog_errno(prog, &node.name, b"Cannot open", errno),
                                    );
                                    if !opts.ignore_failed_read {
                                        exit_status = 2;
                                    }
                                }
                                parent_gone = true;
                            }
                        }
                        if parent_gone {
                            break;
                        }
                        let child_arch = join_path(&node.name, &child_nm);
                        let child_fs = match &node.ch_dir {
                            Some(c) if !child_arch.starts_with(b"/") => join_path(c, &child_arch),
                            _ => child_arch.clone(),
                        };
                        let child_rm = if node.ch_dir.is_some() {
                            crate::tar_inc::normalize_filename(&cwd, node.ch_dir.as_deref(), &child_arch)
                        } else {
                            child_fs.clone()
                        };
                        if let Some(arch) = arch_ref {
                            let clean_fs = child_fs.strip_prefix(b"./").unwrap_or(&child_fs);
                            let clean_arch = arch.strip_prefix(b"./").unwrap_or(arch);
                            if clean_fs == clean_arch || arch == child_arch {
                                let msg = format!(
                                    "{}: {}: archive cannot contain itself; not dumped\n",
                                    String::from_utf8_lossy(prog),
                                    String::from_utf8_lossy(&child_fs)
                                );
                                emit_stderr(sys, msg.as_bytes());
                                continue;
                            }
                        }
                        let cst = match sys.stat(&child_fs, opts.dereference) {
                            Ok(s) => s,
                            Err(errno) => {
                                if errno == 2 {
                                    if opts.warn_file_removed {
                                        let msg = format!(
                                            "{}: {}: File removed before we read it\n",
                                            String::from_utf8_lossy(prog),
                                            String::from_utf8_lossy(&child_arch)
                                        );
                                        emit_stderr(sys, msg.as_bytes());
                                    }
                                    if !opts.ignore_failed_read && exit_status == 0 {
                                        exit_status = 1;
                                    }
                                } else {
                                    emit_stderr(sys, &format_prog_errno(prog, &child_arch, b"Cannot stat", errno));
                                    if !opts.ignore_failed_read {
                                        exit_status = 2;
                                    }
                                }
                                continue;
                            }
                        };
                        if stream_one_member(
                            sys,
                            &opts,
                            &SingleDumpInput {
                                fs_path: &child_fs,
                                fs_remove_path: &child_rm,
                                orig_aname: &child_arch,
                                st: &cst,
                                override_typeflag: None,
                                override_payload: None,
                            },
                            &mut sink,
                            to_stdout_archive,
                            &mut idx_buf,
                            &mut ugswidth,
                            prog,
                            &passwd_data,
                            &group_data,
                            &mut created_paths,
                            &mut exit_status,
                            &mut hardlinks,
                            &pax_cfg,
                            pid,
                            &mut chunk_buf,
                        )
                        .is_err()
                        {
                            return 2;
                        }
                    }
                }

                if let Some(ref snar_p) = opts.listed_inc {
                    let _ = snar_db.write_to(sys, snar_p, start_sec, start_nsec);
                }
            } else {
                for item in &opts.operands {
                    let excl_set =
                        ExcludeSet::build(&opts.excludes[..item.exclude_len.min(opts.excludes.len())]);
                    let fs_path = match &item.ch_dir {
                        Some(c) if !item.path.starts_with(b"/") => join_path(c, &item.path),
                        _ => item.path.clone(),
                    };
                    let fs_remove = if opts.remove_files && item.ch_dir.is_some() {
                        crate::tar_inc::normalize_filename(&cwd, item.ch_dir.as_deref(), &item.path)
                    } else {
                        fs_path.clone()
                    };
                    if stream_create_lazy_rec(
                        sys,
                        &fs_path,
                        &fs_remove,
                        &item.path,
                        true,
                        &opts,
                        &excl_set,
                        item.recursion,
                        None,
                        arch_ref,
                        &mut stripped_leading,
                        &mut sink,
                        to_stdout_archive,
                        &mut idx_buf,
                        &mut ugswidth,
                        prog,
                        &passwd_data,
                        &group_data,
                        &mut created_paths,
                        &mut exit_status,
                        &mut hardlinks,
                        &pax_cfg,
                        pid,
                        &mut chunk_buf,
                    )
                    .is_err()
                    {
                        return 2;
                    }
                }
            }

            if opts.check_links {
                for (_, (first_name, nlink, cnt)) in &hardlinks {
                    if *nlink > 1 && *cnt < *nlink {
                        let msg = format!(
                            "{}: Missing links to '{}'.\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(first_name)
                        );
                        emit_stderr(sys, msg.as_bytes());
                    }
                }
            }

            let maybe_buf = match sink.finish(sys) {
                Ok(b) => b,
                Err(_) => return 2,
            };

            if let Some(raw_arch) = maybe_buf {
                let comp_bytes = match compress_bytes(sys, prog, &opts, raw_arch) {
                    Ok(b) => b,
                    Err(c) => return c,
                };
                if to_stdout_archive {
                    if let Err(c) = tar_write_stdout(sys, prog, &comp_bytes) {
                        if c != 0 {
                            return c;
                        }
                    }
                } else if let Some(ref out_file) = opts.archive {
                    let fd = match sys.open_create_mode(out_file, 0o666, true, false) {
                        Ok(f) => f,
                        Err(errno) => {
                            let err_prog = if is_compressed {
                                let mut p = prog.to_vec();
                                p.extend_from_slice(b" (child)");
                                p
                            } else {
                                prog.to_vec()
                            };
                            emit_stderr(
                                sys,
                                &format_prog_errno(&err_prog, out_file, b"Cannot open", errno),
                            );
                            return 2;
                        }
                    };
                    let mut off = 0usize;
                    while off < comp_bytes.len() {
                        let n = (comp_bytes.len() - off).min(65536);
                        if sys.write_fd(fd, &comp_bytes[off..off + n]).is_err() {
                            let _ = sys.close_fd(fd);
                            return 2;
                        }
                        off += n;
                    }
                    let _ = sys.close_fd(fd);
                }
            }

            if opts.verify && !to_stdout_archive && opts.verbose > 0 {
                for p in &created_paths {
                    let _ = sys.stat(p, opts.dereference);
                    let clean_name = p.strip_prefix(b"./").unwrap_or(p);
                    let line = format!("Verify {}\n", String::from_utf8_lossy(clean_name));
                    if let Err(c) = tar_write_stdout(sys, prog, line.as_bytes()) {
                        return c;
                    }
                }
            }

            if flush_index_file(sys, &opts, &idx_buf).is_err() {
                return 2;
            }

            if opts.remove_files && exit_status != 2 {
                for p in created_paths.iter().rev() {
                    if let Ok(st) = sys.stat(p, false) {
                        if (st.mode & 0o170000) == 0o040000 {
                            if let Err(errno) = sys.rmdir(p) {
                                emit_stderr(sys, &format_prog_errno(prog, p, b"Cannot rmdir", errno));
                                exit_status = 2;
                            }
                        } else if let Err(errno) = sys.unlink(p) {
                            if errno != 2 {
                                emit_stderr(
                                    sys,
                                    &format_prog_errno(prog, p, b"Cannot unlink", errno),
                                );
                                exit_status = 2;
                            }
                        }
                    }
                }
            }

            let ineff_rc = emit_ineffective(sys, prog, &ineffective_positional);
            if ineff_rc != 0 || exit_status == 2 {
                let msg = format!(
                    "{}: Exiting with failure status due to previous errors\n",
                    String::from_utf8_lossy(prog)
                );
                emit_stderr(sys, msg.as_bytes());
                return tar_finish_stdout(sys, prog, 2);
            }
            tar_finish_stdout(sys, prog, exit_status)
        }
        TarOp::Append | TarOp::Update => {
            let Some(ref arch_path) = opts.archive else {
                return 2;
            };
            let mut found_label: Option<Vec<u8>> = None;
            let mut latest_mtime: BTreeMap<Vec<u8>, i64> = BTreeMap::new();
            let mut existing_prefix_len = 0u64;
            let mut archive_existed = false;

            if let Ok(st) = sys.stat(arch_path, true) {
                if st.size > 0 {
                    archive_existed = true;
                    let mut src = match ArchiveSource::open(sys, prog, &opts, start_sec) {
                        Ok(s) => s,
                        Err(c) => return c,
                    };
                    let tar_budget = crate::security_gate::resource_budget_for_env(b"tar", sys);
                    let mut reader = ArchiveReaderState::new(opts.block_number, tar_budget);
                    while let Some((e, _)) = match reader.next_entry(&mut src, sys, prog) {
                        Ok(x) => x,
                        Err(c) => {
                            let _ = src.close(sys);
                            return c;
                        }
                    } {
                        if e.typeflag == b'V' {
                            if found_label.is_none() {
                                found_label = Some(e.name.clone());
                            }
                        } else {
                            let clean = e.name.strip_suffix(b"/").unwrap_or(&e.name).to_vec();
                            latest_mtime.insert(e.name.clone(), e.mtime);
                            latest_mtime.insert(clean, e.mtime);
                        }
                        if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                            let _ = src.close(sys);
                            return 2;
                        }
                        existing_prefix_len = src.stream_pos;
                    }
                    let _ = src.close(sys);
                }
            }

            if archive_existed
                && check_label_match(
                    sys,
                    prog,
                    opts.label.as_deref(),
                    found_label.as_deref(),
                    opts.multi_volume,
                )
                .is_err()
            {
                return 2;
            }

            let mut delayed_err = had_parse_err;
            let mut stripped_leading = false;
            let mut collected = Vec::new();
            let mut unmatched_ops = Vec::new();
            for item in &opts.operands {
                let excl_set = ExcludeSet::build(&opts.excludes[..item.exclude_len.min(opts.excludes.len())]);
                let fs_path = match &item.ch_dir {
                    Some(c) if !item.path.starts_with(b"/") => join_path(c, &item.path),
                    _ => item.path.clone(),
                };
                if opts.op == TarOp::Update && item.wildcards && item.path.iter().any(|&b| matches!(b, b'*' | b'?' | b'[')) {
                    // Expand wildcards against existing archive members (`update04.at`)
                    let mut matched_any = false;
                    let keys: Vec<Vec<u8>> = latest_mtime.keys().cloned().collect();
                    for k in keys {
                        if match_operand_pattern(item, k.strip_suffix(b"/").unwrap_or(&k)) {
                            matched_any = true;
                            let target_fs = match &item.ch_dir {
                                Some(c) if !k.starts_with(b"/") => join_path(c, &k),
                                _ => k.clone(),
                            };
                            if sys.stat(&target_fs, opts.dereference).is_ok() && !excl_set.matches(&k) {
                                collect_tree(
                                    sys,
                                    &target_fs,
                                    &target_fs,
                                    &k,
                                    &opts,
                                    &excl_set,
                                    item.recursion,
                                    None,
                                    Some(arch_path.as_slice()),
                                    prog,
                                    &mut delayed_err,
                                    &mut collected,
                                );
                            }
                        }
                    }
                    if !matched_any {
                        unmatched_ops.push(item.path.clone());
                    }
                    continue;
                }
                let (arch_name, did_strip) = if opts.absolute_names {
                    (item.path.clone(), false)
                } else {
                    strip_leading_slashes(&item.path)
                };
                if did_strip && !stripped_leading {
                    stripped_leading = true;
                    let msg = format!(
                        "{}: Removing leading `/' from member names\n",
                        String::from_utf8_lossy(prog)
                    );
                    emit_stderr(sys, msg.as_bytes());
                }
                if excl_set.matches(&arch_name) {
                    continue;
                }
                collect_tree(
                    sys,
                    &fs_path,
                    &fs_path,
                    &arch_name,
                    &opts,
                    &excl_set,
                    item.recursion,
                    None,
                    Some(arch_path.as_slice()),
                    prog,
                    &mut delayed_err,
                    &mut collected,
                );
            }

            for u in unmatched_ops {
                let msg = format!(
                    "{}: {}: Not found in archive\n",
                    String::from_utf8_lossy(prog),
                    String::from_utf8_lossy(&u)
                );
                emit_stderr(sys, msg.as_bytes());
                delayed_err = true;
            }

            if opts.op == TarOp::Update {
                collected.retain(|c| {
                    let clean = c.orig_aname.strip_suffix(b"/").unwrap_or(&c.orig_aname);
                    if (c.st.mode & 0o170000) == 0o040000 {
                        return !latest_mtime.contains_key(&c.orig_aname)
                            && !latest_mtime.contains_key(clean);
                    }
                    match latest_mtime
                        .get(&c.orig_aname)
                        .or_else(|| latest_mtime.get(clean))
                    {
                        Some(&arch_mt) => c.st.mtime_sec > arch_mt,
                        None => true,
                    }
                });
            }

            let out_fd = match if archive_existed {
                sys.open_file_rdwr(arch_path)
            } else {
                sys.open_create_mode(arch_path, 0o666, true, false)
            } {
                Ok(f) => f,
                Err(errno) => {
                    emit_stderr(sys, &format_prog_errno(prog, arch_path, b"Cannot open", errno));
                    return 2;
                }
            };
            if existing_prefix_len > 0 {
                if sys.lseek_set(out_fd, existing_prefix_len as i64).is_err() {
                    let _ = sys.close_fd(out_fd);
                    return 2;
                }
                let _ = sys.ftruncate_fd(out_fd, existing_prefix_len as i64);
            } else if archive_existed {
                let _ = sys.lseek_set(out_fd, 0);
                let _ = sys.ftruncate_fd(out_fd, 0);
            }

            let mut sink =
                ArchiveSink::new_at(SinkDest::Fd(out_fd), &opts, prog, existing_prefix_len, start_sec);
            let mut created_paths = Vec::new();
            let mut hardlinks: BTreeMap<(u64, u64), (Vec<u8>, u64, u64)> = BTreeMap::new();
            let mut app_status = if delayed_err { 2 } else { 0 };
            if stream_members_to_sink(
                sys,
                &opts,
                collected,
                &mut sink,
                false,
                &mut idx_buf,
                &mut ugswidth,
                prog,
                &passwd_data,
                &group_data,
                &mut created_paths,
                &mut app_status,
                &mut hardlinks,
            )
            .is_err()
            {
                return 2;
            }
            if sink.finish(sys).is_err() {
                return 2;
            }
            if opts.remove_files && app_status != 2 {
                for p in created_paths.iter().rev() {
                    if let Ok(st) = sys.stat(p, false) {
                        if (st.mode & 0o170000) == 0o040000 {
                            if let Err(errno) = sys.rmdir(p) {
                                emit_stderr(sys, &format_prog_errno(prog, p, b"Cannot rmdir", errno));
                                app_status = 2;
                            }
                        } else if let Err(errno) = sys.unlink(p) {
                            if errno != 2 {
                                emit_stderr(
                                    sys,
                                    &format_prog_errno(prog, p, b"Cannot unlink", errno),
                                );
                                app_status = 2;
                            }
                        }
                    }
                }
            }
            if app_status == 2 {
                let msg = format!(
                    "{}: Exiting with failure status due to previous errors\n",
                    String::from_utf8_lossy(prog)
                );
                emit_stderr(sys, msg.as_bytes());
                return tar_finish_stdout(sys, prog, 2);
            }
            tar_finish_stdout(sys, prog, app_status)
        }
        TarOp::Catenate => {
            let Some(ref arch_path) = opts.archive else {
                return 2;
            };
            let existing = sys.read_file(arch_path).unwrap_or_default();
            let eof_off = find_raw_archive_eof(&existing);
            let mut combined = existing[..eof_off].to_vec();
            for item in &opts.operands {
                let p = match &item.ch_dir {
                    Some(c) if !item.path.starts_with(b"/") => join_path(c, &item.path),
                    _ => item.path.clone(),
                };
                let Ok(part) = sys.read_file(&p) else {
                    return 2;
                };
                let peof = find_raw_archive_eof(&part);
                combined.extend_from_slice(&part[..peof]);
            }
            combined.resize(combined.len() + 1024, 0);
            let rec_size = opts.blocking_factor.max(1) * 512;
            let rem = combined.len() % rec_size;
            if rem != 0 {
                combined.resize(combined.len() + (rec_size - rem), 0);
            }
            let fd = sys.open_create_mode(arch_path, 0o666, true, false).map_err(|_| 2);
            let Ok(fd) = fd else { return 2; };
            let mut off = 0usize;
            while off < combined.len() {
                let n = (combined.len() - off).min(65536);
                if sys.write_fd(fd, &combined[off..off + n]).is_err() {
                    let _ = sys.close_fd(fd);
                    return 2;
                }
                off += n;
            }
            let _ = sys.close_fd(fd);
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
            let chunks = split_raw_archive_members(&raw);
            let mut matched_ops = vec![false; opts.operands.len()];
            let mut kept = Vec::new();
            for (name, raw_blocks) in chunks {
                if let Some(op_idx) = entry_matches_operands(&name, &opts.operands) {
                    if !opts.operands.is_empty() {
                        matched_ops[op_idx] = true;
                        continue;
                    }
                }
                kept.extend_from_slice(&raw_blocks);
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
            kept.resize(kept.len() + 1024, 0);
            let rec_size = opts.blocking_factor.max(1) * 512;
            let rem = kept.len() % rec_size;
            if rem != 0 {
                kept.resize(kept.len() + (rec_size - rem), 0);
            }
            if to_stdout_archive {
                if tar_write_stdout(sys, prog, &kept).is_err() {
                    return 2;
                }
            } else if let Some(ref p) = opts.archive {
                let Ok(fd) = sys.open_create_mode(p, 0o666, true, false) else {
                    return 2;
                };
                let mut off = 0usize;
                while off < kept.len() {
                    let n = (kept.len() - off).min(65536);
                    if sys.write_fd(fd, &kept[off..off + n]).is_err() {
                        let _ = sys.close_fd(fd);
                        return 2;
                    }
                    off += n;
                }
                let _ = sys.close_fd(fd);
            }
            tar_finish_stdout(sys, prog, if missing { 2 } else { 0 })
        }
        TarOp::List | TarOp::Extract | TarOp::Diff | TarOp::TestLabel => {
            let mut src = match ArchiveSource::open(sys, prog, &opts, start_sec) {
                Ok(s) => s,
                Err(c) => return c,
            };
            let tar_budget = crate::security_gate::resource_budget_for_env(b"tar", sys);
            let mut reader = ArchiveReaderState::new(opts.block_number, tar_budget);

            if opts.op == TarOp::TestLabel {
                let mut found_label = false;
                let mut matched = false;
                while let Some((e, _)) = match reader.next_entry(&mut src, sys, prog) {
                    Ok(x) => x,
                    Err(c) => {
                        let _ = src.close(sys);
                        return c;
                    }
                } {
                    if e.typeflag == b'V' {
                        found_label = true;
                        if opts.operands.is_empty() || opts.verbose > 0 {
                            let mut out = e.name.clone();
                            out.push(b'\n');
                            if let Err(c) = tar_write_stdout(sys, prog, &out) {
                                let _ = src.close(sys);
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
                    if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                        let _ = src.close(sys);
                        return 2;
                    }
                }
                let _ = src.close(sys);
                if !found_label && !opts.operands.is_empty() {
                    return tar_finish_stdout(sys, prog, 1);
                }
                let rc = if found_label && !matched { 1 } else { 0 };
                return tar_finish_stdout(sys, prog, rc);
            }

            // Compute --one-top-level prefix if requested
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

            let excl_set = ExcludeSet::build(&opts.excludes);
            let mut label_checked = opts.label.is_none();
            let mut occ_counts: BTreeMap<Vec<u8>, usize> = BTreeMap::new();

            if opts.op == TarOp::List {
                while let Some((e, member_start)) = match reader.next_entry(&mut src, sys, prog) {
                    Ok(x) => x,
                    Err(c) => {
                        let _ = src.close(sys);
                        return c;
                    }
                } {
                    if !label_checked {
                        label_checked = true;
                        let found_lbl = (e.typeflag == b'V').then_some(e.name.as_slice());
                        if check_label_match(
                            sys,
                            prog,
                            opts.label.as_deref(),
                            found_lbl,
                            opts.multi_volume,
                        )
                        .is_err()
                        {
                            let _ = src.close(sys);
                            return 2;
                        }
                    }
                    if excl_set.matches(&e.name) {
                        if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                            let _ = src.close(sys);
                            return 2;
                        }
                        continue;
                    }
                    if e.typeflag != b'V' && entry_matches_operands(&e.name, &opts.operands).is_none() {
                        if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                            let _ = src.close(sys);
                            return 2;
                        }
                        continue;
                    }
                    if let Some(max_occ) = opts.occurrence {
                        let cnt = occ_counts.entry(e.name.clone()).or_insert(0);
                        *cnt += 1;
                        if *cnt > max_occ {
                            if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                                let _ = src.close(sys);
                                return 2;
                            }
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
                        if !otp.is_empty() && otp != b"." && e.typeflag != b'V' {
                            let clean_d = disp.strip_prefix(b"./").unwrap_or(&disp);
                            let first_comp = clean_d.split(|&b| b == b'/').next().unwrap_or(b"");
                            if first_comp != otp.as_slice() {
                                disp = join_path(otp, clean_d);
                            }
                        }
                    }
                    if let Err(c) = emit_verbose_line(
                        sys,
                        &opts,
                        prog,
                        false,
                        &mut idx_buf,
                        &mut ugswidth,
                        Some(member_start / 512),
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
                        e.is_v7,
                    ) {
                        let _ = src.close(sys);
                        return c;
                    }
                    if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                        let _ = src.close(sys);
                        return 2;
                    }
                }
                if !label_checked {
                    if check_label_match(
                        sys,
                        prog,
                        opts.label.as_deref(),
                        None,
                        opts.multi_volume,
                    )
                    .is_err()
                    {
                        let _ = src.close(sys);
                        return 2;
                    }
                }
                if src.close(sys).is_err() {
                    return 2;
                }
                if flush_index_file(sys, &opts, &idx_buf).is_err() {
                    return 2;
                }
                return tar_finish_stdout(sys, prog, 0);
            }

            if opts.op == TarOp::Diff {
                let mut diff_rc = 0i32;
                let dest_root = opts
                    .operands
                    .first()
                    .and_then(|o| o.ch_dir.as_deref())
                    .or(pos.ch_dir.as_deref())
                    .unwrap_or(b".");
                while let Some((e, member_start)) = match reader.next_entry(&mut src, sys, prog) {
                    Ok(x) => x,
                    Err(c) => {
                        let _ = src.close(sys);
                        return c;
                    }
                } {
                    if !label_checked {
                        label_checked = true;
                        let found_lbl = (e.typeflag == b'V').then_some(e.name.as_slice());
                        if check_label_match(
                            sys,
                            prog,
                            opts.label.as_deref(),
                            found_lbl,
                            opts.multi_volume,
                        )
                        .is_err()
                        {
                            let _ = src.close(sys);
                            return 2;
                        }
                    }
                    if e.typeflag == b'V'
                        || excl_set.matches(&e.name)
                        || entry_matches_operands(&e.name, &opts.operands).is_none()
                    {
                        if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                            let _ = src.close(sys);
                            return 2;
                        }
                        continue;
                    }
                    if opts.verbose > 0 {
                        if emit_verbose_line(
                            sys,
                            &opts,
                            prog,
                            false,
                            &mut idx_buf,
                            &mut ugswidth,
                            Some(member_start / 512),
                            &e.name,
                            e.mode,
                            e.uid,
                            e.gid,
                            e.size,
                            e.mtime,
                            e.typeflag,
                            &e.linkname,
                            &e.uname,
                            &e.gname,
                            e.is_v7,
                        )
                        .is_err()
                        {
                            let _ = src.close(sys);
                            return 2;
                        }
                    }
                    let clean_entry = e.name.strip_prefix(b"./").unwrap_or(&e.name);
                    let target = if dest_root == b"." {
                        e.name.clone()
                    } else {
                        join_path(dest_root, clean_entry)
                    };
                    let Ok(st) = sys.stat(&target, false) else {
                        let msg = format!(
                            "{}: {}: Warning: Cannot stat: No such file or directory\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(&e.name)
                        );
                        emit_stderr(sys, msg.as_bytes());
                        diff_rc = 1;
                        if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                            let _ = src.close(sys);
                            return 2;
                        }
                        continue;
                    };
                    if e.typeflag == b'1' {
                        let clean_l = e.linkname.strip_prefix(b"./").unwrap_or(&e.linkname);
                        let src_tgt = if dest_root == b"." {
                            e.linkname.clone()
                        } else {
                            join_path(dest_root, clean_l)
                        };
                        let same_inode = match sys.stat(&src_tgt, false) {
                            Ok(lst) => lst.dev == st.dev && lst.ino == st.ino,
                            Err(_) => false,
                        };
                        if !same_inode {
                            let line = format!(
                                "{}: Not linked to {}\n",
                                String::from_utf8_lossy(&e.name),
                                String::from_utf8_lossy(&e.linkname)
                            );
                            let _ = tar_write_stdout(sys, prog, line.as_bytes());
                            diff_rc = 1;
                        }
                        if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                            let _ = src.close(sys);
                            return 2;
                        }
                    } else if e.typeflag == b'0' || e.typeflag == b'S' || e.typeflag == 0 {
                        if (st.mode & 0o170000) != 0o100000 {
                            diff_rc = 1;
                            if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                                let _ = src.close(sys);
                                return 2;
                            }
                        } else {
                            if st.mtime_sec != e.mtime {
                                let line = format!(
                                    "{}: Mod time differs\n",
                                    String::from_utf8_lossy(&e.name)
                                );
                                let _ = tar_write_stdout(sys, prog, line.as_bytes());
                                diff_rc = 1;
                            }
                            if st.size as u64 != e.size {
                                let line = format!(
                                    "{}: Size differs\n",
                                    String::from_utf8_lossy(&e.name)
                                );
                                let _ = tar_write_stdout(sys, prog, line.as_bytes());
                                diff_rc = 1;
                                if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                                    let _ = src.close(sys);
                                    return 2;
                                }
                            } else if let Ok(dfd) = sys.open_file_read(&target) {
                                src.mv_begin_read(
                                    &e.name,
                                    e.size,
                                    e.stored_size.saturating_sub(e.sparse_consumed),
                                );
                                let differed = compare_stream_to_fd(&e, &mut src, sys, prog, dfd);
                                let _ = sys.close_fd(dfd);
                                if differed {
                                    diff_rc = 1;
                                }
                                let rem_pad = ustar_pad_blocks_u64(e.stored_size)
                                    .saturating_sub(e.stored_size);
                                if rem_pad > 0 {
                                    let _ = src.skip_exact(sys, rem_pad);
                                }
                                src.mv_end();
                            } else {
                                diff_rc = 1;
                                if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                                    let _ = src.close(sys);
                                    return 2;
                                }
                            }
                        }
                    } else if e.typeflag == b'2' {
                        if let Ok(tgt) = sys.readlink(&target) {
                            if tgt != e.linkname {
                                let line = format!(
                                    "{}: Symlink differs\n",
                                    String::from_utf8_lossy(&e.name)
                                );
                                let _ = tar_write_stdout(sys, prog, line.as_bytes());
                                diff_rc = 1;
                            }
                        } else {
                            diff_rc = 1;
                        }
                        if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                            let _ = src.close(sys);
                            return 2;
                        }
                    } else if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                        let _ = src.close(sys);
                        return 2;
                    }
                }
                if !label_checked {
                    if check_label_match(
                        sys,
                        prog,
                        opts.label.as_deref(),
                        None,
                        opts.multi_volume,
                    )
                    .is_err()
                    {
                        let _ = src.close(sys);
                        return 2;
                    }
                }
                if src.close(sys).is_err() {
                    return 2;
                }
                return tar_finish_stdout(sys, prog, diff_rc);
            }

            // Extract
            let is_root = sys.geteuid() == 0;
            let same_perm = opts.same_permissions.unwrap_or(is_root);
            let same_owner = opts.same_owner.unwrap_or(is_root);
            let umask = sys.get_umask();
            let mut extract_rc = 0i32;
            let mut deferred_dirs: Vec<(Vec<u8>, u32, i64, bool, bool)> = Vec::new();
            let mut failed_dirs: BTreeSet<Vec<u8>> = BTreeSet::new();
            let mut active_cwd: &[u8] = pos.ch_dir.as_deref().unwrap_or(b".");
            let mut rename_seq = 0usize;

            while let Some((e, member_start)) = match reader.next_entry(&mut src, sys, prog) {
                Ok(x) => x,
                Err(c) => {
                    let _ = src.close(sys);
                    return c;
                }
            } {
                if !label_checked {
                    label_checked = true;
                    let found_lbl = (e.typeflag == b'V').then_some(e.name.as_slice());
                    if check_label_match(
                        sys,
                        prog,
                        opts.label.as_deref(),
                        found_lbl,
                        opts.multi_volume,
                    )
                    .is_err()
                    {
                        let _ = src.close(sys);
                        return 2;
                    }
                }
                if e.typeflag == b'V' || excl_set.matches(&e.name) {
                    if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                        let _ = src.close(sys);
                        return 2;
                    }
                    continue;
                }
                let matched_op = entry_matches_operands(&e.name, &opts.operands);
                if matched_op.is_none() {
                    if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                        let _ = src.close(sys);
                        return 2;
                    }
                    continue;
                }
                if let Some(max_occ) = opts.occurrence {
                    let cnt = occ_counts.entry(e.name.clone()).or_insert(0);
                    *cnt += 1;
                    if *cnt > max_occ {
                        if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                            let _ = src.close(sys);
                            return 2;
                        }
                        continue;
                    }
                }
                if let Some(op_idx) = matched_op {
                    if !opts.operands.is_empty() {
                        if let Some(op) = opts.operands.get(op_idx) {
                            if let Some(ref c) = op.ch_dir {
                                active_cwd = c.as_slice();
                            }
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
                    if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                        let _ = src.close(sys);
                        return 2;
                    }
                    continue;
                }
                if !opts.absolute_names && !opts.to_stdout && tar_has_dotdot(&xname) {
                    let msg = format!(
                        "{}: {}: Member name contains '..'\n",
                        String::from_utf8_lossy(prog),
                        String::from_utf8_lossy(&e.name)
                    );
                    emit_stderr(sys, msg.as_bytes());
                    extract_rc = 2;
                    if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                        let _ = src.close(sys);
                        return 2;
                    }
                    continue;
                }
                if let Some(ref otp) = one_top_prefix {
                    if !otp.is_empty() && otp != b"." {
                        let stripped_abs = if !opts.absolute_names {
                            let mut idx = 0usize;
                            while idx < xname.len() && xname[idx] == b'/' {
                                idx += 1;
                            }
                            &xname[idx..]
                        } else {
                            xname.as_slice()
                        };
                        let clean_x = stripped_abs.strip_prefix(b"./").unwrap_or(stripped_abs);
                        if clean_x == b"." || clean_x.is_empty() {
                            xname = otp.clone();
                        } else {
                            let first_comp = clean_x.split(|&b| b == b'/').next().unwrap_or(b"");
                            if first_comp != otp.as_slice() {
                                xname = join_path(otp, clean_x);
                            } else {
                                xname = clean_x.to_vec();
                            }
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
                        &mut ugswidth,
                        Some(member_start / 512),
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
                        e.is_v7,
                    )
                    .is_err()
                    {
                        let _ = src.close(sys);
                        return 2;
                    }
                }

                if opts.to_stdout {
                    if matches!(e.typeflag, b'0' | b'7' | b'S' | 0) {
                        src.mv_begin_read(
                            &e.name,
                            e.size,
                            e.stored_size.saturating_sub(e.sparse_consumed),
                        );
                        if let Err(c) = stream_extract_to_stdout(&e, &mut src, sys, prog) {
                            src.mv_end();
                            let _ = src.close(sys);
                            return c;
                        }
                        let rem_pad =
                            ustar_pad_blocks_u64(e.stored_size).saturating_sub(e.stored_size);
                        if rem_pad > 0 {
                            let _ = src.skip_exact(sys, rem_pad);
                        }
                        src.mv_end();
                    } else if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                        let _ = src.close(sys);
                        return 2;
                    }
                    continue;
                }

                let norm = normalize_member_name(&xname, !opts.absolute_names);
                let clean_rel = norm.strip_prefix(b"./").unwrap_or(&norm);
                let dest_root = active_cwd;
                if clean_rel == b"." || clean_rel.is_empty() {
                    if !opts.no_overwrite_dir {
                        let cur_st = sys.stat(dest_root, false).ok();
                        let desired_mode = if same_perm {
                            e.mode & 0o7777
                        } else {
                            (e.mode & 0o777) & !umask
                        };
                        if let Some(st) = cur_st {
                            if (st.mode & 0o700) != 0o700 {
                                let _ = sys.chmod_path(dest_root, (st.mode & 0o7777) | 0o700);
                            }
                            deferred_dirs.push((
                                dest_root.to_vec(),
                                if same_perm { desired_mode } else { st.mode & 0o7777 },
                                e.mtime,
                                same_perm || (st.mode & 0o700) != 0o700,
                                true,
                            ));
                        }
                    }
                    if opts.incremental || opts.listed_inc.is_some() {
                        if let Some(ref dd) = e.dumpdir {
                            if crate::tar_inc::try_purge_directory(
                                sys,
                                &opts,
                                prog,
                                dest_root,
                                dest_root,
                                &e.name,
                                dd,
                                &mut deferred_dirs,
                                &mut rename_seq,
                            )
                            .is_err()
                            {
                                let _ = src.close(sys);
                                return 2;
                            }
                        }
                    }
                    if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                        let _ = src.close(sys);
                        return 2;
                    }
                    continue;
                }

                let rel_no_slash = clean_rel.strip_suffix(b"/").unwrap_or(clean_rel);
                let target = if opts.absolute_names && norm.starts_with(b"/") {
                    norm.clone()
                } else if dest_root == b"." {
                    rel_no_slash.to_vec()
                } else {
                    join_path(dest_root, rel_no_slash)
                };

                let rel_for_open = if opts.absolute_names && norm.starts_with(b"/") {
                    norm.as_slice()
                } else {
                    rel_no_slash
                };
                if e.typeflag == b'5' || e.typeflag == b'D' {
                    let parent_res = open_tar_parent_nofollow(
                        sys,
                        dest_root,
                        rel_for_open,
                        umask,
                        opts.keep_directory_symlink,
                        true,
                        opts.absolute_names,
                    );
                    let use_at = match &parent_res {
                        Ok(_) => true,
                        Err(38) => false,
                        Err(errno) => {
                            emit_stderr(
                                sys,
                                &format_prog_errno(prog, rel_no_slash, b"Cannot mkdir", *errno),
                            );
                            extract_rc = 2;
                            let _ = reader.skip_entry_payload(&e, &mut src, sys);
                            continue;
                        }
                    };
                    let lkind = if let Ok((pfd, ref leaf)) = parent_res {
                        match sys.fstat_at(pfd, leaf, false) {
                            Ok(st) => match st.mode & 0o170000 {
                                0o040000 => Ok(FileKind::Dir),
                                0o120000 => Ok(FileKind::Symlink),
                                _ => Ok(FileKind::Other),
                            },
                            Err(e) => Err(e),
                        }
                    } else {
                        sys.lstat_kind(&target)
                    };
                    let mut is_kept_symlink = false;
                    let mut existed = match lkind {
                        Ok(FileKind::Dir) => true,
                        Ok(FileKind::Symlink) => {
                            if opts.keep_directory_symlink
                                && matches!(sys.stat(&target, true), Ok(st) if (st.mode & 0o170000) == 0o040000)
                            {
                                is_kept_symlink = true;
                                true
                            } else {
                                if let Ok((pfd, ref leaf)) = parent_res {
                                    let _ = sys.unlink_at(pfd, leaf, false);
                                } else {
                                    let _ = sys.unlink(&target);
                                }
                                false
                            }
                        }
                        Ok(FileKind::Other) => {
                            if let Ok((pfd, ref leaf)) = parent_res {
                                let _ = sys.unlink_at(pfd, leaf, false);
                            } else {
                                let _ = sys.unlink(&target);
                            }
                            false
                        }
                        Err(_) => false,
                    };
                    if !existed {
                        if !use_at {
                            if let Some(sl) = rel_no_slash.iter().rposition(|&b| b == b'/') {
                                if make_parent_dirs(
                                    sys,
                                    prog,
                                    dest_root,
                                    &rel_no_slash[..sl],
                                    umask,
                                    opts.keep_directory_symlink,
                                    &mut failed_dirs,
                                )
                                .is_err()
                                {
                                    extract_rc = 2;
                                    let _ = reader.skip_entry_payload(&e, &mut src, sys);
                                    continue;
                                }
                            }
                        }
                        let raw_desired = if same_perm {
                            e.mode & 0o7777
                        } else {
                            (e.mode & 0o777) & !umask
                        };
                        let mk_res = if let Ok((pfd, ref leaf)) = parent_res {
                            sys.mkdir_at(pfd, leaf, (raw_desired & 0o0777) | 0o700)
                        } else {
                            sys.mkdir(&target, (raw_desired & 0o0777) | 0o700)
                        };
                        if let Err(errno) = mk_res {
                            emit_stderr(
                                sys,
                                &format_prog_errno(prog, rel_no_slash, b"Cannot mkdir", errno),
                            );
                            extract_rc = 2;
                        } else {
                            let mut chown_ok = true;
                            if same_owner {
                                let (tu, tg) =
                                    resolve_tar_extract_owner(&e, &opts, &passwd_data, &group_data);
                                if let Ok((pfd, ref leaf)) = parent_res {
                                    if let Ok(dfd) = sys.open_dir_at(pfd, leaf, true) {
                                        if let Err(err) = sys.fchown_fd(dfd, tu, tg) {
                                            if err != 38 {
                                                chown_ok = false;
                                            }
                                        }
                                        let _ = sys.close_fd(dfd);
                                    } else {
                                        chown_ok = false;
                                    }
                                } else if let Err(err) = sys.chown_path(&target, tu, tg, false) {
                                    if err != 38 {
                                        chown_ok = false;
                                    }
                                }
                            }
                            let desired = if is_root && (!same_owner || !chown_ok) {
                                raw_desired & 0o0777
                            } else {
                                raw_desired
                            };
                            restore_xattrs_entry(sys, &opts, &target, b'5', &e, false);
                            restore_acls_entry(
                                sys,
                                &opts,
                                &target,
                                b'5',
                                desired,
                                &e,
                                &passwd_data,
                                &group_data,
                            );
                            let apply_final_mode = !opts.acls || e.acl_access.is_none();
                            deferred_dirs.push((
                                target.clone(),
                                desired,
                                e.mtime,
                                apply_final_mode,
                                true,
                            ));
                        }
                        existed = true;
                    } else if !is_kept_symlink {
                        if opts.skip_old_files {
                            if let Ok((pfd, _)) = parent_res {
                                let _ = sys.close_fd(pfd);
                            }
                            if opts.verbose > 0 {
                                let msg = format!(
                                    "{}: {}: skipping existing file\n",
                                    String::from_utf8_lossy(prog),
                                    String::from_utf8_lossy(rel_no_slash)
                                );
                                emit_stderr(sys, msg.as_bytes());
                            }
                            let _ = reader.skip_entry_payload(&e, &mut src, sys);
                            continue;
                        }
                        if opts.incremental || opts.listed_inc.is_some() {
                            if let Some(ref dd) = e.dumpdir {
                                if crate::tar_inc::try_purge_directory(
                                    sys,
                                    &opts,
                                    prog,
                                    dest_root,
                                    &target,
                                    &e.name,
                                    dd,
                                    &mut deferred_dirs,
                                    &mut rename_seq,
                                )
                                .is_err()
                                {
                                    if let Ok((pfd, _)) = parent_res {
                                        let _ = sys.close_fd(pfd);
                                    }
                                    let _ = src.close(sys);
                                    return 2;
                                }
                            }
                        }
                        if let Ok(cur_st) = sys.stat(&target, false) {
                            if opts.no_overwrite_dir || opts.keep_old_files {
                                if (cur_st.mode & 0o700) != 0o700 {
                                    let _ = sys.chmod_path(&target, (cur_st.mode & 0o7777) | 0o700);
                                }
                                deferred_dirs.push((
                                    target.clone(),
                                    cur_st.mode & 0o7777,
                                    cur_st.mtime_sec,
                                    true,
                                    true,
                                ));
                            } else {
                                let raw_desired = if same_perm {
                                    e.mode & 0o7777
                                } else {
                                    (e.mode & 0o777) & !umask
                                };
                                let desired = if is_root && !same_owner {
                                    raw_desired & 0o0777
                                } else {
                                    raw_desired
                                };
                                if (cur_st.mode & 0o700) != 0o700 {
                                    let _ = sys.chmod_path(&target, (cur_st.mode & 0o7777) | 0o700);
                                }
                                let apply_final_mode = !opts.acls || e.acl_access.is_none();
                                deferred_dirs.push((
                                    target.clone(),
                                    desired,
                                    e.mtime,
                                    apply_final_mode,
                                    true,
                                ));
                                restore_xattrs_entry(sys, &opts, &target, b'5', &e, false);
                                restore_acls_entry(
                                    sys,
                                    &opts,
                                    &target,
                                    b'5',
                                    desired,
                                    &e,
                                    &passwd_data,
                                    &group_data,
                                );
                            }
                        }
                    }
                    if let Ok((pfd, _)) = parent_res {
                        let _ = sys.close_fd(pfd);
                    }
                    let _ = existed;
                    if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                        let _ = src.close(sys);
                        return 2;
                    }
                } else if e.typeflag == b'2' {
                    let parent_res = open_tar_parent_nofollow(
                        sys,
                        dest_root,
                        rel_for_open,
                        umask,
                        opts.keep_directory_symlink,
                        true,
                        opts.absolute_names,
                    );
                    let use_at = match &parent_res {
                        Ok(_) => true,
                        Err(38) => false,
                        Err(errno) => {
                            emit_stderr(
                                sys,
                                &format_prog_errno(prog, rel_no_slash, b"Cannot create symlink", *errno),
                            );
                            extract_rc = 2;
                            let _ = reader.skip_entry_payload(&e, &mut src, sys);
                            continue;
                        }
                    };
                    if !use_at {
                        if let Some(sl) = rel_no_slash.iter().rposition(|&b| b == b'/') {
                            if make_parent_dirs(
                                sys,
                                prog,
                                dest_root,
                                &rel_no_slash[..sl],
                                umask,
                                opts.keep_directory_symlink,
                                &mut failed_dirs,
                            )
                            .is_err()
                            {
                                extract_rc = 2;
                                let _ = reader.skip_entry_payload(&e, &mut src, sys);
                                continue;
                            }
                        }
                    }
                    let exists = if let Ok((pfd, ref leaf)) = parent_res {
                        sys.fstat_at(pfd, leaf, false).is_ok()
                    } else {
                        sys.lstat_kind(&target).is_ok()
                    };
                    if exists {
                        if opts.skip_old_files {
                            if let Ok((pfd, _)) = parent_res {
                                let _ = sys.close_fd(pfd);
                            }
                            if opts.verbose > 0 {
                                let msg = format!(
                                    "{}: {}: skipping existing file\n",
                                    String::from_utf8_lossy(prog),
                                    String::from_utf8_lossy(rel_no_slash)
                                );
                                emit_stderr(sys, msg.as_bytes());
                            }
                            let _ = reader.skip_entry_payload(&e, &mut src, sys);
                            continue;
                        }
                        if opts.keep_old_files {
                            if let Ok((pfd, _)) = parent_res {
                                let _ = sys.close_fd(pfd);
                            }
                            let msg = format!(
                                "{}: {}: Cannot open: File exists\n",
                                String::from_utf8_lossy(prog),
                                String::from_utf8_lossy(&e.name)
                            );
                            emit_stderr(sys, msg.as_bytes());
                            extract_rc = 2;
                            let _ = reader.skip_entry_payload(&e, &mut src, sys);
                            continue;
                        }
                        if let Ok((pfd, ref leaf)) = parent_res {
                            let _ = sys.unlink_at(pfd, leaf, false);
                        } else {
                            let _ = sys.unlink(&target);
                        }
                    }
                    let sym_res = if let Ok((pfd, ref leaf)) = parent_res {
                        sys.symlink_at(&e.linkname, pfd, leaf)
                    } else {
                        sys.symlink(&e.linkname, &target)
                    };
                    if let Err(errno) = sym_res {
                        emit_stderr(
                            sys,
                            &format_prog_errno(prog, rel_no_slash, b"Cannot create symlink", errno),
                        );
                        extract_rc = 2;
                    } else {
                        if same_owner {
                            let (tu, tg) =
                                resolve_tar_extract_owner(&e, &opts, &passwd_data, &group_data);
                            if let Ok((pfd, ref leaf)) = parent_res {
                                let _ = sys.fchown_at(pfd, leaf, tu, tg, false);
                            } else {
                                let _ = sys.chown_path(&target, tu, tg, false);
                            }
                        }
                        restore_xattrs_entry(sys, &opts, &target, b'2', &e, false);
                    }
                    if let Ok((pfd, _)) = parent_res {
                        let _ = sys.close_fd(pfd);
                    }
                    if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                        let _ = src.close(sys);
                        return 2;
                    }
                } else if e.typeflag == b'1' {
                    let mut x_link = apply_transforms(&opts.transforms, &e.linkname, TransformTarget::Hardlink);
                    if let Some(stripped) = strip_path_components(&x_link, opts.strip_components) {
                        x_link = stripped;
                    }
                    if !opts.absolute_names && (x_link.starts_with(b"/") || tar_has_dotdot(&x_link)) {
                        let msg = format!(
                            "{}: {}: Link target contains '..' or leading '/'\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(&e.name)
                        );
                        emit_stderr(sys, msg.as_bytes());
                        extract_rc = 2;
                        let _ = reader.skip_entry_payload(&e, &mut src, sys);
                        continue;
                    }
                    if let Some(ref otp) = one_top_prefix {
                        if !otp.is_empty() && otp != b"." {
                            let clean_l = x_link.strip_prefix(b"./").unwrap_or(&x_link);
                            let first_comp = clean_l.split(|&b| b == b'/').next().unwrap_or(b"");
                            if first_comp != otp.as_slice() {
                                x_link = join_path(otp, clean_l);
                            }
                        }
                    }
                    let norm_link = normalize_member_name(&x_link, !opts.absolute_names);
                    let clean_link = norm_link.strip_prefix(b"./").unwrap_or(&norm_link);
                    let src_target = if opts.absolute_names && norm_link.starts_with(b"/") {
                        norm_link.clone()
                    } else {
                        join_path(dest_root, clean_link)
                    };
                    let src_rel_for_open = if opts.absolute_names && norm_link.starts_with(b"/") {
                        norm_link.as_slice()
                    } else {
                        clean_link
                    };
                    let dst_parent_res = open_tar_parent_nofollow(
                        sys,
                        dest_root,
                        rel_for_open,
                        umask,
                        opts.keep_directory_symlink,
                        true,
                        opts.absolute_names,
                    );
                    let use_at = match &dst_parent_res {
                        Ok(_) => true,
                        Err(38) => false,
                        Err(errno) => {
                            emit_stderr(
                                sys,
                                &format_prog_errno(prog, rel_no_slash, b"Cannot hard link", *errno),
                            );
                            extract_rc = 2;
                            let _ = reader.skip_entry_payload(&e, &mut src, sys);
                            continue;
                        }
                    };
                    if !use_at {
                        if let Some(sl) = rel_no_slash.iter().rposition(|&b| b == b'/') {
                            if make_parent_dirs(
                                sys,
                                prog,
                                dest_root,
                                &rel_no_slash[..sl],
                                umask,
                                opts.keep_directory_symlink,
                                &mut failed_dirs,
                            )
                            .is_err()
                            {
                                extract_rc = 2;
                                let _ = reader.skip_entry_payload(&e, &mut src, sys);
                                continue;
                            }
                        }
                    }
                    if let Ok((dpfd, ref dleaf)) = dst_parent_res {
                        match open_tar_parent_nofollow(
                            sys,
                            dest_root,
                            src_rel_for_open,
                            umask,
                            opts.keep_directory_symlink,
                            false,
                            opts.absolute_names,
                        ) {
                            Ok((spfd, sleaf)) => {
                                let already_same = match (
                                    sys.fstat_at(dpfd, dleaf, false),
                                    sys.fstat_at(spfd, &sleaf, false),
                                ) {
                                    (Ok(ts), Ok(ss)) => ts.dev == ss.dev && ts.ino == ss.ino,
                                    _ => false,
                                };
                                if !already_same {
                                    let exists = sys.fstat_at(dpfd, dleaf, false).is_ok();
                                    let mut skip = false;
                                    if exists {
                                        if opts.skip_old_files {
                                            if opts.verbose > 0 {
                                                let msg = format!(
                                                    "{}: {}: skipping existing file\n",
                                                    String::from_utf8_lossy(prog),
                                                    String::from_utf8_lossy(rel_no_slash)
                                                );
                                                emit_stderr(sys, msg.as_bytes());
                                            }
                                            skip = true;
                                        } else if opts.keep_old_files {
                                            let msg = format!(
                                                "{}: {}: Cannot open: File exists\n",
                                                String::from_utf8_lossy(prog),
                                                String::from_utf8_lossy(&e.name)
                                            );
                                            emit_stderr(sys, msg.as_bytes());
                                            extract_rc = 2;
                                            skip = true;
                                        } else {
                                            let _ = sys.unlink_at(dpfd, dleaf, false);
                                        }
                                    }
                                    if !skip {
                                        if let Err(errno) =
                                            sys.link_at(spfd, &sleaf, dpfd, dleaf, false)
                                        {
                                            emit_stderr(
                                                sys,
                                                &format_prog_errno(
                                                    prog,
                                                    rel_no_slash,
                                                    b"Cannot hard link",
                                                    errno,
                                                ),
                                            );
                                            extract_rc = 2;
                                        }
                                    }
                                }
                                let _ = sys.close_fd(spfd);
                            }
                            Err(errno) => {
                                emit_stderr(
                                    sys,
                                    &format_prog_errno(
                                        prog,
                                        rel_no_slash,
                                        b"Cannot hard link",
                                        errno,
                                    ),
                                );
                                extract_rc = 2;
                            }
                        }
                        let _ = sys.close_fd(dpfd);
                    } else {
                        let already_same_inode =
                            match (sys.stat(&target, false), sys.stat(&src_target, false)) {
                                (Ok(ts), Ok(ss)) => ts.dev == ss.dev && ts.ino == ss.ino,
                                _ => false,
                            };
                        if !already_same_inode {
                            if sys.lstat_kind(&target).is_ok() {
                                if opts.skip_old_files {
                                    if opts.verbose > 0 {
                                        let msg = format!(
                                            "{}: {}: skipping existing file\n",
                                            String::from_utf8_lossy(prog),
                                            String::from_utf8_lossy(rel_no_slash)
                                        );
                                        emit_stderr(sys, msg.as_bytes());
                                    }
                                    let _ = reader.skip_entry_payload(&e, &mut src, sys);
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
                                    let _ = reader.skip_entry_payload(&e, &mut src, sys);
                                    continue;
                                }
                                let _ = sys.unlink(&target);
                            }
                            let _ = sys.linkat_follow(&src_target, &target, false);
                        }
                    }
                    if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                        let _ = src.close(sys);
                        return 2;
                    }
                } else {
                    let parent_res = open_tar_parent_nofollow(
                        sys,
                        dest_root,
                        rel_for_open,
                        umask,
                        opts.keep_directory_symlink,
                        true,
                        opts.absolute_names,
                    );
                    let use_at = match &parent_res {
                        Ok(_) => true,
                        Err(38) => false,
                        Err(errno) => {
                            emit_stderr(
                                sys,
                                &format_prog_errno(prog, rel_no_slash, b"Cannot open", *errno),
                            );
                            extract_rc = 2;
                            if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                                let _ = src.close(sys);
                                return 2;
                            }
                            continue;
                        }
                    };
                    if !use_at {
                        if let Some(sl) = rel_no_slash.iter().rposition(|&b| b == b'/') {
                            if make_parent_dirs(
                                sys,
                                prog,
                                dest_root,
                                &rel_no_slash[..sl],
                                umask,
                                opts.keep_directory_symlink,
                                &mut failed_dirs,
                            )
                            .is_err()
                            {
                                extract_rc = 2;
                                if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                                    let _ = src.close(sys);
                                    return 2;
                                }
                                continue;
                            }
                        }
                    }
                    let exists_lstat = if let Ok((pfd, ref leaf)) = parent_res {
                        match sys.fstat_at(pfd, leaf, false) {
                            Ok(st) => match st.mode & 0o170000 {
                                0o040000 => Ok(FileKind::Dir),
                                0o120000 => Ok(FileKind::Symlink),
                                _ => Ok(FileKind::Other),
                            },
                            Err(e) => Err(e),
                        }
                    } else {
                        sys.lstat_kind(&target)
                    };
                    let exists_follow = if opts.keep_directory_symlink {
                        sys.stat(&target, true).is_ok()
                    } else {
                        exists_lstat.is_ok()
                    };
                    let mut keep_sym = false;
                    if exists_lstat.is_ok() || exists_follow {
                        if opts.skip_old_files {
                            if let Ok((pfd, _)) = parent_res {
                                let _ = sys.close_fd(pfd);
                            }
                            if opts.verbose > 0 {
                                let msg = format!(
                                    "{}: {}: skipping existing file\n",
                                    String::from_utf8_lossy(prog),
                                    String::from_utf8_lossy(rel_no_slash)
                                );
                                emit_stderr(sys, msg.as_bytes());
                            }
                            let _ = reader.skip_entry_payload(&e, &mut src, sys);
                            continue;
                        }
                        if opts.keep_old_files {
                            if let Ok((pfd, _)) = parent_res {
                                let _ = sys.close_fd(pfd);
                            }
                            let msg = format!(
                                "{}: {}: Cannot open: File exists\n",
                                String::from_utf8_lossy(prog),
                                String::from_utf8_lossy(&e.name)
                            );
                            emit_stderr(sys, msg.as_bytes());
                            extract_rc = 2;
                            let _ = reader.skip_entry_payload(&e, &mut src, sys);
                            continue;
                        }
                        if opts.backup {
                            let mut bak = target.clone();
                            bak.extend_from_slice(&opts.backup_suffix);
                            let renamed = if let Ok((pfd, ref leaf)) = parent_res {
                                let mut bak_leaf = leaf.clone();
                                bak_leaf.extend_from_slice(&opts.backup_suffix);
                                sys.rename_at(pfd, leaf, pfd, &bak_leaf).is_ok()
                            } else {
                                sys.rename_noreplace(&target, &bak, false).is_ok()
                            };
                            if renamed && opts.verbose > 0 {
                                let mut bak_rel = rel_no_slash.to_vec();
                                bak_rel.extend_from_slice(&opts.backup_suffix);
                                let line = format!(
                                    "Renaming '{}' to '{}'\n",
                                    String::from_utf8_lossy(rel_no_slash),
                                    String::from_utf8_lossy(&bak_rel)
                                );
                                let _ = tar_write_stdout(sys, prog, line.as_bytes());
                            }
                        } else {
                            keep_sym = opts.overwrite
                                && opts.dereference
                                && matches!(exists_lstat, Ok(FileKind::Symlink));
                            if !keep_sym {
                                if let Ok((pfd, ref leaf)) = parent_res {
                                    let _ = sys.unlink_at(pfd, leaf, false);
                                } else {
                                    let _ = sys.unlink(&target);
                                }
                            }
                        }
                    }
                    let raw_desired_mode = if same_perm {
                        e.mode & 0o7777
                    } else {
                        (e.mode & 0o777) & !umask
                    };
                    let init_mode = 0o600u32;
                    let open_res = if let Ok((pfd, ref leaf)) = parent_res {
                        if keep_sym {
                            sys.open_create_mode(&target, init_mode, true, false)
                        } else {
                            sys.open_create_at_nofollow(pfd, leaf, init_mode, true, true)
                        }
                    } else {
                        sys.open_create_mode(&target, init_mode, true, false)
                    };
                    match open_res {
                        Ok(fd) => {
                            src.mv_begin_read(
                                &e.name,
                                e.size,
                                e.stored_size.saturating_sub(e.sparse_consumed),
                            );
                            if let Err(c) = stream_extract_to_fd(&e, &mut src, sys, fd) {
                                src.mv_end();
                                let _ = sys.close_fd(fd);
                                if let Ok((pfd, _)) = parent_res {
                                    let _ = sys.close_fd(pfd);
                                }
                                let _ = src.close(sys);
                                return c;
                            }
                            let mut chown_ok = true;
                            if same_owner {
                                let (tu, tg) =
                                    resolve_tar_extract_owner(&e, &opts, &passwd_data, &group_data);
                                if tu.is_some() || tg.is_some() {
                                    if let Err(err) = sys.fchown_fd(fd, tu, tg) {
                                        if err != 38 {
                                            chown_ok = false;
                                        }
                                    }
                                }
                            }
                            let desired_mode = if is_root && (!same_owner || !chown_ok) {
                                raw_desired_mode & 0o0777
                            } else {
                                raw_desired_mode
                            };
                            let open_mode = if (opts.xattrs || opts.acls || opts.selinux)
                                && (desired_mode & 0o200) == 0
                            {
                                desired_mode | 0o200
                            } else {
                                desired_mode
                            };
                            let _ = sys.fchmod_fd(fd, open_mode);
                            if !opts.touch_mtime && open_mode == desired_mode {
                                let _ = sys.utimensat_path(
                                    Some(fd),
                                    None,
                                    Some([(e.mtime, 0), (e.mtime, 0)]),
                                    false,
                                );
                            }
                            if let Err(errno) = sys.close_fd(fd) {
                                emit_stderr(
                                    sys,
                                    &format_prog_errno(prog, rel_no_slash, b"Cannot close", errno),
                                );
                                extract_rc = 2;
                            }
                            restore_xattrs_entry(sys, &opts, &target, e.typeflag, &e, false);
                            restore_acls_entry(
                                sys,
                                &opts,
                                &target,
                                e.typeflag,
                                desired_mode,
                                &e,
                                &passwd_data,
                                &group_data,
                            );
                            if open_mode != desired_mode && (!opts.acls || e.acl_access.is_none()) {
                                if let Ok((pfd, ref leaf)) = parent_res {
                                    if let Ok(rfd) = sys.open_at_nofollow(pfd, leaf, false) {
                                        let _ = sys.fchmod_fd(rfd, desired_mode);
                                        if !opts.touch_mtime {
                                            let _ = sys.utimensat_path(
                                                Some(rfd),
                                                None,
                                                Some([(e.mtime, 0), (e.mtime, 0)]),
                                                false,
                                            );
                                        }
                                        let _ = sys.close_fd(rfd);
                                    }
                                } else {
                                    let _ = sys.chmod_path(&target, desired_mode);
                                }
                            } else if !opts.touch_mtime {
                                if let Ok((pfd, ref leaf)) = parent_res {
                                    if sys.utimensat_at(
                                        pfd,
                                        leaf,
                                        Some([(e.mtime, 0), (e.mtime, 0)]),
                                        true,
                                    ) == Err(38)
                                    {
                                        let _ = sys.utimensat_path(
                                            None,
                                            Some(&target),
                                            Some([(e.mtime, 0), (e.mtime, 0)]),
                                            true,
                                        );
                                    }
                                } else {
                                    let _ = sys.utimensat_path(
                                        None,
                                        Some(&target),
                                        Some([(e.mtime, 0), (e.mtime, 0)]),
                                        true,
                                    );
                                }
                            }
                            restore_xattrs_entry(sys, &opts, &target, e.typeflag, &e, true);
                            if let Ok((pfd, _)) = parent_res {
                                let _ = sys.close_fd(pfd);
                            }
                            let rem_pad =
                                ustar_pad_blocks_u64(e.stored_size).saturating_sub(e.stored_size);
                            if rem_pad > 0 {
                                if src.skip_exact(sys, rem_pad).is_err() {
                                    src.mv_end();
                                    let _ = src.close(sys);
                                    return 2;
                                }
                            }
                            src.mv_end();
                        }
                        Err(errno) => {
                            if let Ok((pfd, _)) = parent_res {
                                let _ = sys.close_fd(pfd);
                            }
                            emit_stderr(
                                sys,
                                &format_prog_errno(prog, rel_no_slash, b"Cannot open", errno),
                            );
                            extract_rc = 2;
                            if reader.skip_entry_payload(&e, &mut src, sys).is_err() {
                                let _ = src.close(sys);
                                return 2;
                            }
                        }
                    }
                }
            }
            if !label_checked {
                if check_label_match(
                    sys,
                    prog,
                    opts.label.as_deref(),
                    None,
                    opts.multi_volume,
                )
                .is_err()
                {
                    let _ = src.close(sys);
                    return 2;
                }
            }
            apply_delayed_extract_dirs(sys, &opts, deferred_dirs);
            if src.close(sys).is_err() {
                return 2;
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
            tar_finish_stdout(sys, prog, extract_rc)
        }
        TarOp::None => 2,
        TarOp::Conflict => 2,
    }
}

fn stream_extract_to_fd(
    e: &StreamedEntry,
    src: &mut ArchiveSource,
    sys: &mut dyn Sys,
    fd: i32,
) -> Result<(), i32> {
    if let Some(ref map) = e.sparse_map {
        for &(sp_off, sp_len) in map {
            if sp_len == 0 {
                continue;
            }
            let _ = sys.lseek_set(fd, sp_off as i64);
            src.copy_exact_to_fd(sys, fd, sp_len)?;
        }
        let consumed_payload = map.iter().fold(e.sparse_consumed, |acc, p| acc.saturating_add(p.1));
        if e.stored_size > consumed_payload {
            src.skip_exact(sys, e.stored_size - consumed_payload)?;
        }
        let _ = sys.ftruncate_fd(fd, e.size as i64);
        Ok(())
    } else {
        src.copy_exact_to_fd(sys, fd, e.stored_size)
    }
}

fn stream_extract_to_stdout(
    e: &StreamedEntry,
    src: &mut ArchiveSource,
    sys: &mut dyn Sys,
    prog: &[u8],
) -> Result<(), i32> {
    if let Some(ref map) = e.sparse_map {
        let z = [0u8; 4096];
        let mut cursor = 0u64;
        for &(sp_off, sp_len) in map {
            while cursor < sp_off {
                let n = ((sp_off - cursor) as usize).min(z.len());
                tar_write_stdout(sys, prog, &z[..n])?;
                cursor += n as u64;
            }
            if sp_len > 0 {
                src.copy_exact_to_stdout(sys, prog, sp_len)?;
                cursor += sp_len;
            }
        }
        while cursor < e.size {
            let n = ((e.size - cursor) as usize).min(z.len());
            tar_write_stdout(sys, prog, &z[..n])?;
            cursor += n as u64;
        }
        let consumed_payload = map.iter().fold(e.sparse_consumed, |acc, p| acc.saturating_add(p.1));
        if e.stored_size > consumed_payload {
            src.skip_exact(sys, e.stored_size - consumed_payload)?;
        }
        Ok(())
    } else {
        src.copy_exact_to_stdout(sys, prog, e.stored_size)
    }
}

fn compare_stream_to_fd(
    e: &StreamedEntry,
    src: &mut ArchiveSource,
    sys: &mut dyn Sys,
    prog: &[u8],
    dfd: i32,
) -> bool {
    let mut arc_buf = vec![0u8; 64 * 1024];
    let mut dsk_buf = vec![0u8; 64 * 1024];
    let mut differed = false;
    if let Some(ref map) = e.sparse_map {
        let mut cursor = 0u64;
        let check_hole = |sys: &mut dyn Sys,
                          dsk: &mut [u8],
                          upto: u64,
                          cur: &mut u64|
         -> Option<&'static str> {
            while *cur < upto {
                let want = ((upto - *cur) as usize).min(512);
                match sys.read_fd(dfd, &mut dsk[..want]) {
                    Ok(0) => return Some("Size differs"),
                    Ok(n) => {
                        if dsk[..n].iter().any(|&b| b != 0) {
                            return Some("HOLE_NONZERO");
                        }
                        *cur += n as u64;
                    }
                    Err(_) => return Some("Size differs"),
                }
            }
            None
        };
        let mut consumed_sp = e.sparse_consumed;
        let mut reported = false;
        'outer: for &(sp_off, sp_len) in map {
            if let Some(kind) = check_hole(sys, &mut dsk_buf, sp_off, &mut cursor) {
                let msg = if kind == "HOLE_NONZERO" {
                    format!(
                        "{}: File fragment at {} is not a hole\n",
                        String::from_utf8_lossy(&e.name),
                        cursor
                    )
                } else {
                    format!("{}: Size differs\n", String::from_utf8_lossy(&e.name))
                };
                let _ = tar_write_stdout(sys, prog, msg.as_bytes());
                reported = true;
                differed = true;
                break 'outer;
            }
            let mut rem = sp_len;
            while rem > 0 {
                let want = (rem as usize).min(512);
                let Ok(an) = src.read_exact_or_eof(sys, &mut arc_buf[..want]) else {
                    return true;
                };
                consumed_sp += an as u64;
                if an == 0 {
                    differed = true;
                    break 'outer;
                }
                let mut dpos = 0usize;
                while dpos < an {
                    match sys.read_fd(dfd, &mut dsk_buf[dpos..an]) {
                        Ok(0) => {
                            let line =
                                format!("{}: Size differs\n", String::from_utf8_lossy(&e.name));
                            let _ = tar_write_stdout(sys, prog, line.as_bytes());
                            reported = true;
                            differed = true;
                            break 'outer;
                        }
                        Ok(dn) => dpos += dn,
                        Err(_) => {
                            differed = true;
                            break 'outer;
                        }
                    }
                }
                if arc_buf[..an] != dsk_buf[..an] {
                    let line =
                        format!("{}: Contents differ\n", String::from_utf8_lossy(&e.name));
                    let _ = tar_write_stdout(sys, prog, line.as_bytes());
                    reported = true;
                    differed = true;
                    break 'outer;
                }
                rem -= an as u64;
                cursor += an as u64;
            }
        }
        if !reported && !differed {
            if let Some(kind) = check_hole(sys, &mut dsk_buf, e.size, &mut cursor) {
                let msg = if kind == "HOLE_NONZERO" {
                    format!(
                        "{}: File fragment at {} is not a hole\n",
                        String::from_utf8_lossy(&e.name),
                        cursor
                    )
                } else {
                    format!("{}: Size differs\n", String::from_utf8_lossy(&e.name))
                };
                let _ = tar_write_stdout(sys, prog, msg.as_bytes());
                differed = true;
            }
        }
        let rem_blocks = ustar_pad_blocks_u64(e.stored_size)
            .saturating_sub(consumed_sp)
            .saturating_sub(
                ustar_pad_blocks_u64(e.stored_size).saturating_sub(e.stored_size),
            );
        if rem_blocks > 0 {
            let _ = src.skip_exact(sys, rem_blocks);
        }
        differed
    } else {
        let mut rem = e.stored_size;
        while rem > 0 {
            let want = (rem as usize).min(arc_buf.len());
            let Ok(an) = src.read_exact_or_eof(sys, &mut arc_buf[..want]) else {
                return true;
            };
            if an == 0 {
                return true;
            }
            let mut dpos = 0usize;
            while dpos < an {
                match sys.read_fd(dfd, &mut dsk_buf[dpos..an]) {
                    Ok(0) => {
                        let line =
                            format!("{}: Size differs\n", String::from_utf8_lossy(&e.name));
                        let _ = tar_write_stdout(sys, prog, line.as_bytes());
                        rem -= an as u64;
                        if rem > 0 {
                            let _ = src.skip_exact(sys, rem);
                        }
                        return true;
                    }
                    Ok(dn) => dpos += dn,
                    Err(_) => {
                        differed = true;
                        break;
                    }
                }
            }
            if dpos == an && arc_buf[..an] != dsk_buf[..an] {
                let line =
                    format!("{}: Contents differ\n", String::from_utf8_lossy(&e.name));
                let _ = tar_write_stdout(sys, prog, line.as_bytes());
                rem -= an as u64;
                if rem > 0 {
                    let _ = src.skip_exact(sys, rem);
                }
                return true;
            }
            rem -= an as u64;
        }
        differed
    }
}

fn find_raw_archive_eof(data: &[u8]) -> usize {
    let mut off = 0usize;
    while off + 512 <= data.len() {
        let hdr = &data[off..off + 512];
        if hdr.iter().all(|&b| b == 0) {
            return off;
        }
        let typeflag = hdr[156];
        let mut size = parse_octal(&hdr[124..136]);
        off += 512;
        if typeflag == b'S' {
            let mut ext = hdr[482] != 0;
            while ext && off + 512 <= data.len() {
                ext = data[off + 504] != 0;
                off += 512;
            }
        }
        if typeflag == b'V' {
            size = 0;
        }
        off = off.saturating_add(ustar_pad_blocks(size as usize));
    }
    data.len()
}

fn split_raw_archive_members(data: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    let mut pending_start: Option<usize> = None;
    let mut long_name: Option<Vec<u8>> = None;
    let mut next_pax = PaxAccum::default();

    while off + 512 <= data.len() {
        let member_start = off;
        let hdr = &data[off..off + 512];
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        if pending_start.is_none() {
            pending_start = Some(member_start);
        }
        off += 512;
        let typeflag = hdr[156];
        let mut name = cstr(&hdr[0..100]).to_vec();
        let is_v7 = &hdr[257..262] != b"ustar";
        let pfx = if !is_v7 && &hdr[257..265] != b"ustar  \0" {
            cstr(&hdr[345..500])
        } else {
            b""
        };
        if !pfx.is_empty() && !matches!(typeflag, b'L' | b'K' | b'S' | b'x' | b'g' | b'V') {
            let mut full = pfx.to_vec();
            full.push(b'/');
            full.extend_from_slice(&name);
            name = full;
        }
        let mut size = parse_octal(&hdr[124..136]);
        if typeflag == b'S' {
            let mut ext = hdr[482] != 0;
            while ext && off + 512 <= data.len() {
                ext = data[off + 504] != 0;
                off += 512;
            }
        }
        if !matches!(typeflag, b'x' | b'g') {
            if let Some(v) = next_pax.kv.get(b"size".as_slice()) {
                if let Some(sz) = core::str::from_utf8(v).ok().and_then(|s| s.parse::<u64>().ok()) {
                    size = sz;
                }
            }
            if let Some(v) = next_pax.kv.get(b"path".as_slice()) {
                name = v.clone();
            }
        }
        if typeflag == b'V' {
            size = 0;
        }
        let padded = ustar_pad_blocks(size as usize);
        let payload = if off + (size as usize) <= data.len() {
            &data[off..off + (size as usize)]
        } else {
            b""
        };
        off = off.saturating_add(padded).min(data.len());
        match typeflag {
            b'L' => {
                long_name = Some(cstr(payload).to_vec());
                continue;
            }
            b'K' => continue,
            b'x' => {
                parse_pax_records(payload, &mut next_pax);
                continue;
            }
            b'g' => {
                let raw = data[pending_start.take().unwrap_or(member_start)..off].to_vec();
                out.push((Vec::new(), raw));
                continue;
            }
            _ => {}
        }
        next_pax.clear_per_file();
        let final_name = long_name.take().unwrap_or(name);
        let start = pending_start.take().unwrap_or(member_start);
        out.push((final_name, data[start..off].to_vec()));
    }
    out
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
            if let Err(c) = tar_write_stdout(sys, prog, RMT_HELP) {
                return c;
            }
            return tar_finish_stdout(sys, prog, 0);
        }
        if a == b"--version" || a == b"-V" {
            if let Err(c) = tar_write_stdout(sys, prog, RMT_VERSION) {
                return c;
            }
            return tar_finish_stdout(sys, prog, 0);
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
                        let _ = tar_write_stdout(sys, prog, b"A0\n");
                    }
                    Err(e) => {
                        let _ = tar_write_stdout(
                            sys,
                            prog,
                            format!("E{e}\nNo such file or directory\n").as_bytes(),
                        );
                    }
                }
            }
            b'C' => {
                let _dev = &line[1..];
                if let Some(fd) = cur_fd.take() {
                    let _ = sys.close_fd(fd);
                }
                let _ = tar_write_stdout(sys, prog, b"A0\n");
            }
            b'L' => {
                let whence: i32 = core::str::from_utf8(&line[1..])
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                let off_line = read_stdin_line(sys).unwrap_or_default();
                let off: i64 = core::str::from_utf8(&off_line)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                if let Some(fd) = cur_fd {
                    match sys.lseek_whence(fd, off, whence) {
                        Ok(pos) => {
                            let _ = tar_write_stdout(sys, prog, format!("A{pos}\n").as_bytes());
                        }
                        Err(e) => {
                            let _ =
                                tar_write_stdout(sys, prog, format!("E{e}\nInvalid argument\n").as_bytes());
                        }
                    }
                } else {
                    let _ = tar_write_stdout(sys, prog, b"E9\nBad file descriptor\n");
                }
            }
            b'R' => {
                let count: usize = core::str::from_utf8(&line[1..])
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                if let Some(fd) = cur_fd {
                    let mut buf = vec![0u8; count];
                    match sys.read_fd(fd, &mut buf) {
                        Ok(n) => {
                            let _ = tar_write_stdout(sys, prog, format!("A{n}\n").as_bytes());
                            let _ = tar_write_stdout(sys, prog, &buf[..n]);
                        }
                        Err(e) => {
                            let _ = tar_write_stdout(
                                sys,
                                prog,
                                format!("E{e}\nInput/output error\n").as_bytes(),
                            );
                        }
                    }
                } else {
                    let _ = tar_write_stdout(sys, prog, b"E9\nBad file descriptor\n");
                }
            }
            b'S' => {
                if cur_fd.is_some() {
                    let mut st = [0u8; 48];
                    st[0..8].copy_from_slice(&0i64.to_ne_bytes());
                    let _ = tar_write_stdout(sys, prog, b"A48\n");
                    let _ = tar_write_stdout(sys, prog, &st);
                } else {
                    let _ = tar_write_stdout(sys, prog, b"E9\nBad file descriptor\n");
                }
            }
            _ => {
                let _ = tar_write_stdout(sys, prog, b"E22\nGarbage command\n");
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
    tar_finish_stdout(sys, prog, 0)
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
        sys.env
            .push((b"TAR_OPTIONS".to_vec(), b"--numeric-owner".to_vec()));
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
        assert_eq!(
            run_tar(&mut sys, &[b"tar", b"--occurrence=1", b"-cf", b"t.tar", b"."]),
            2
        );
        assert!(String::from_utf8_lossy(&sys.stderr).contains("'--occurrence' cannot be used with '-c'"));

        sys.stderr.clear();
        assert_eq!(
            run_tar(&mut sys, &[b"tar", b"--occurrence=1", b"-tf", b"t.tar"]),
            2
        );
        assert!(String::from_utf8_lossy(&sys.stderr).contains("--occurrence is meaningless without a file list"));

        sys.stderr.clear();
        assert_eq!(
            run_tar(&mut sys, &[b"tar", b"-tWf", b"t.tar", b"."]),
            2
        );
        assert!(String::from_utf8_lossy(&sys.stderr).contains("'--verify' cannot be used with '-t'"));

        sys.stderr.clear();
        assert_eq!(run_tar(&mut sys, &[b"tar", b"rzf", b"t.tar", b"f"]), 2);
        assert!(String::from_utf8_lossy(&sys.stderr).contains("Cannot update compressed archives"));

        sys.stderr.clear();
        assert_eq!(
            run_tar(
                &mut sys,
                &[b"tar", b"-Hgnu", b"-cf", b"t.tar", b"--pax-option", b"user:=root", b"."]
            ),
            2
        );
        assert!(String::from_utf8_lossy(&sys.stderr).contains("--pax-option can be used only on POSIX archives"));

        // Auto-decompress gzipped archive piped via stdin without -z
        let mut gz_sys = MockSys::default();
        gz_sys.files.insert(b"hello".to_vec(), b"world".to_vec());
        assert_eq!(
            run_tar(&mut gz_sys, &[b"tar", b"czf", b"arc.tgz", b"hello"]),
            0
        );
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
            run_tar(
                &mut sys,
                &[
                    b"tar",
                    b"cf",
                    b"arc.tar",
                    b"--exclude-backups",
                    b"--transform=s,^dir/,top/,",
                    b"dir"
                ]
            ),
            0
        );
        assert_eq!(run_tar(&mut sys, &[b"tar", b"tf", b"arc.tar"]), 0);
        assert_eq!(sys.stdout, b"top/\ntop/a\n");

        // Append & delete
        sys.files.insert(b"extra".to_vec(), b"E".to_vec());
        assert_eq!(run_tar(&mut sys, &[b"tar", b"rf", b"arc.tar", b"extra"]), 0);
        assert_eq!(
            run_tar(&mut sys, &[b"tar", b"--delete", b"-f", b"arc.tar", b"top/a"]),
            0
        );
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
        assert!(String::from_utf8_lossy(&sys.stderr).contains("Exiting with failure status due to previous errors"));
        assert_eq!(run_tar(&mut sys, &[b"tar", b"tf", b"a.tar"]), 0);
        assert_eq!(sys.stdout, b"f1\nf2\n");

        // Extract with --one-top-level
        sys.stdout.clear();
        assert_eq!(
            run_tar(
                &mut sys,
                &[
                    b"tar",
                    b"--one-top-level=out",
                    b"-xvf",
                    b"a.tar",
                    b"--show-transformed"
                ]
            ),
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
        assert_eq!(
            run_tar(
                &mut sys3,
                &[b"tar", b"cvf", b"-", b"--index-file=idx", b"x"]
            ),
            0
        );
        assert!(sys3.stderr.is_empty());
        assert_eq!(sys3.files.get(b"idx".as_slice()).unwrap(), b"x\n");
    }

    #[test]
    fn tar_pax_sparse_v1_owner_map_mode_and_exclude_vcs() {
        let mut sys = MockSys::default();
        let mut sp = vec![0u8; 4096];
        sp[0..4].copy_from_slice(b"1234");
        sp[3072..3076].copy_from_slice(b"5678");
        sys.files.insert(b"big".to_vec(), sp.clone());
        assert_eq!(
            run_tar(
                &mut sys,
                &[
                    b"tar",
                    b"--posix",
                    b"-S",
                    b"--owner=Joe:1234",
                    b"--group=Grp:5678",
                    b"--mode=u=rw,go=r",
                    b"--mtime=@0",
                    b"-cf",
                    b"pax.tar",
                    b"big"
                ]
            ),
            0
        );
        assert_eq!(run_tar(&mut sys, &[b"tar", b"-tvf", b"pax.tar"]), 0);
        let listing = String::from_utf8_lossy(&sys.stdout);
        assert!(listing.contains("-rw-r--r-- Joe/Grp"));
        assert!(listing.contains(" 4096 1970-01-01 00:00 big"));

        sys.stdout.clear();
        assert_eq!(run_tar(&mut sys, &[b"tar", b"xfO", b"pax.tar"]), 0);
        assert_eq!(sys.stdout, sp);

        // Exclude VCS directory members inside subdirs (`exclude18`)
        let mut sys_vcs = MockSys::default();
        sys_vcs.dirs.push(b"repo".to_vec());
        sys_vcs.dirs.push(b"repo/.git".to_vec());
        sys_vcs.files.insert(b"repo/.git/HEAD".to_vec(), b"ref".to_vec());
        sys_vcs.files.insert(b"repo/keep".to_vec(), b"ok".to_vec());
        assert_eq!(run_tar(&mut sys_vcs, &[b"tar", b"cf", b"r.tar", b"repo"]), 0);
        assert_eq!(
            run_tar(&mut sys_vcs, &[b"tar", b"tf", b"r.tar", b"--exclude-vcs"]),
            0
        );
        assert_eq!(sys_vcs.stdout, b"repo/\nrepo/keep\n");
    }

    #[test]
    fn tar_listed_incremental_create_rename_delete_extract() {
        let mut sys = MockSys::default();
        assert_eq!(sys.mkdir(b"dir", 0o755), Ok(()));
        assert_eq!(sys.mkdir(b"dir/sub", 0o755), Ok(()));
        sys.stats.insert(
            b"dir".to_vec(),
            rustbox_sys::FileStat {
                dev: 1,
                ino: 100,
                nlink: 3,
                mode: 0o040755,
                size: 0,
                blksize: 4096,
                ..Default::default()
            },
        );
        sys.stats.insert(
            b"dir/sub".to_vec(),
            rustbox_sys::FileStat {
                dev: 1,
                ino: 101,
                nlink: 2,
                mode: 0o040755,
                size: 0,
                blksize: 4096,
                ..Default::default()
            },
        );
        sys.files.insert(b"dir/sub/a.txt".to_vec(), b"hello".to_vec());
        sys.files.insert(b"dir/b.txt".to_vec(), b"world".to_vec());

        assert_eq!(
            run_tar(
                &mut sys,
                &[b"tar", b"-cf", b"lvl0.tar", b"-g", b"snap.snar", b"dir"]
            ),
            0
        );
        assert!(sys.files.contains_key(b"snap.snar".as_slice()));

        // Rename dir/sub -> dir/sub2 (keeping dir ino) and remove dir/b.txt.
        assert_eq!(sys.rename_noreplace(b"dir/sub", b"dir/sub2", false), Ok(()));
        assert_eq!(sys.unlink(b"dir/b.txt"), Ok(()));
        assert_eq!(
            run_tar(
                &mut sys,
                &[b"tar", b"-cf", b"lvl1.tar", b"-g", b"snap.snar", b"dir"]
            ),
            0
        );

        let mut ext = MockSys::default();
        ext.files.insert(
            b"lvl0.tar".to_vec(),
            sys.files.get(b"lvl0.tar".as_slice()).unwrap().clone(),
        );
        ext.files.insert(
            b"lvl1.tar".to_vec(),
            sys.files.get(b"lvl1.tar".as_slice()).unwrap().clone(),
        );
        assert_eq!(
            run_tar(
                &mut ext,
                &[b"tar", b"-xf", b"lvl0.tar", b"-g", b"/dev/null"]
            ),
            0
        );
        assert_eq!(
            run_tar(
                &mut ext,
                &[b"tar", b"-xf", b"lvl1.tar", b"-g", b"/dev/null"]
            ),
            0
        );
        assert_eq!(
            ext.files
                .get(b"./dir/sub2/a.txt".as_slice())
                .or_else(|| ext.files.get(b"dir/sub2/a.txt".as_slice()))
                .map(|f| f.as_slice()),
            Some(b"hello".as_slice())
        );
        assert!(!ext.files.contains_key(b"./dir/b.txt".as_slice()));
        assert!(!ext.files.contains_key(b"dir/b.txt".as_slice()));
        assert!(!ext.files.contains_key(b"./dir/sub/a.txt".as_slice()));
        assert!(!ext.files.contains_key(b"dir/sub/a.txt".as_slice()));
    }

    #[test]
    fn tar_multi_volume_and_sparse_v0() {
        let mut sys = MockSys::default();
        let mut sparse_payload = vec![0u8; 4096];
        sparse_payload[..4].copy_from_slice(b"HEAD");
        sparse_payload[4092..].copy_from_slice(b"TAIL");
        sys.files.insert(b"big.bin".to_vec(), sparse_payload);
        assert_eq!(
            run_tar(
                &mut sys,
                &[
                    b"tar",
                    b"-cf",
                    b"sp0.tar",
                    b"--sparse",
                    b"--sparse-version=0.0",
                    b"big.bin",
                ]
            ),
            0
        );

        // Volume length < default record size (10240) must be rejected.
        sys.files.insert(b"mv1.dat".to_vec(), vec![b'A'; 4096]);
        assert_eq!(
            run_tar(
                &mut sys,
                &[
                    b"tar",
                    b"-cf",
                    b"bad.tar",
                    b"-L",
                    b"3",
                    b"-M",
                    b"mv1.dat",
                ]
            ),
            2
        );
        sys.stderr.clear();

        // Multi-volume with multiple -f archives, -b 2 (1024B records) and -L 3 (3072B volumes), plus -R block numbers.
        assert_eq!(
            run_tar(
                &mut sys,
                &[
                    b"tar",
                    b"-cf",
                    b"v1.tar",
                    b"-f",
                    b"v2.tar",
                    b"-b",
                    b"2",
                    b"-L",
                    b"3",
                    b"-M",
                    b"mv1.dat",
                ]
            ),
            0
        );
        assert!(sys.files.contains_key(b"v1.tar".as_slice()));
        assert!(sys.files.contains_key(b"v2.tar".as_slice()));

        sys.stdout.clear();
        assert_eq!(
            run_tar(
                &mut sys,
                &[
                    b"tar",
                    b"-tRf",
                    b"v1.tar",
                    b"-f",
                    b"v2.tar",
                    b"-b",
                    b"2",
                    b"-M",
                ]
            ),
            0
        );
        let out = String::from_utf8_lossy(&sys.stdout);
        assert!(out.contains("block 0: mv1.dat\n"), "got: {out}");

        assert_eq!(sys.unlink(b"mv1.dat"), Ok(()));
        assert_eq!(
            run_tar(
                &mut sys,
                &[
                    b"tar",
                    b"-xf",
                    b"v1.tar",
                    b"-f",
                    b"v2.tar",
                    b"-b",
                    b"2",
                    b"-M",
                ]
            ),
            0
        );
        assert_eq!(
            sys.files
                .get(b"./mv1.dat".as_slice())
                .or_else(|| sys.files.get(b"mv1.dat".as_slice()))
                .map(|f| f.len()),
            Some(4096)
        );
    }
}
