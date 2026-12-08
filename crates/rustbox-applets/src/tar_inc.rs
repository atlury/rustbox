// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_sys::{FileStat, Sys};

use crate::common::emit_stderr;
use crate::tar::{
    ExcludeSet, ExcludeTagKind, ExcludeTagRule, TarOpts, check_dir_exclude_tags,
    format_prog_errno, join_path, tar_write_stdout,
};

pub(crate) const CHILDREN_NO: u8 = 0;
pub(crate) const CHILDREN_CHANGED: u8 = 1;
pub(crate) const CHILDREN_ALL: u8 = 2;

#[derive(Clone)]
pub(crate) struct SnarDir {
    pub(crate) nfs: bool,
    pub(crate) mtime_sec: i64,
    pub(crate) mtime_nsec: i64,
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    pub(crate) orig_dev: u64,
    pub(crate) orig_ino: u64,
    pub(crate) name: Vec<u8>,
    pub(crate) caname: Vec<u8>,
    /// Sequence of NUL-terminated entries (Y/N/D/I/X/R/T + name), terminated by an extra NUL (or empty).
    pub(crate) contents: Vec<u8>,
    pub(crate) idump: Option<Vec<u8>>,
    pub(crate) inited: bool,
    pub(crate) found: bool,
    pub(crate) renamed: bool,
    pub(crate) orig_idx: Option<usize>,
    pub(crate) children: u8,
    pub(crate) tagfile: Option<Vec<u8>>,
}

#[derive(Default)]
pub(crate) struct SnarDb {
    pub(crate) snap_sec: i64,
    pub(crate) snap_nsec: i64, // -1 means uninitialized (level 0)
    pub(crate) dirs: Vec<SnarDir>,
}

fn strip_trailing_slashes_keep_root(p: &[u8]) -> &[u8] {
    let mut end = p.len();
    while end > 1 && p[end - 1] == b'/' {
        end -= 1;
    }
    &p[..end]
}

fn lex_normalize_abs(raw: &[u8]) -> Vec<u8> {
    let mut comps: Vec<&[u8]> = Vec::new();
    for seg in raw.split(|&b| b == b'/') {
        if seg.is_empty() || seg == b"." {
            continue;
        }
        if seg == b".." {
            let _ = comps.pop();
            continue;
        }
        comps.push(seg);
    }
    if comps.is_empty() {
        return b"/".to_vec();
    }
    let mut out = Vec::new();
    for c in comps {
        out.push(b'/');
        out.extend_from_slice(c);
    }
    out
}

pub(crate) fn normalize_filename(cwd: &[u8], ch_dir: Option<&[u8]>, file_name: &[u8]) -> Vec<u8> {
    let mut base = if file_name.starts_with(b"/") {
        file_name.to_vec()
    } else if let Some(cd) = ch_dir {
        let dir_abs = if cd.starts_with(b"/") {
            cd.to_vec()
        } else {
            join_path(cwd, cd)
        };
        join_path(&dir_abs, file_name)
    } else {
        join_path(cwd, file_name)
    };
    base = lex_normalize_abs(&base);
    base
}

fn read_c_token<'a>(data: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    if *pos >= data.len() {
        return None;
    }
    let rel_nul = data[*pos..].iter().position(|&b| b == 0)?;
    let tok = &data[*pos..*pos + rel_nul];
    *pos += rel_nul + 1;
    Some(tok)
}

fn parse_i64_tok(tok: &[u8]) -> Option<i64> {
    core::str::from_utf8(tok).ok()?.parse::<i64>().ok()
}

fn parse_u64_tok(tok: &[u8]) -> Option<u64> {
    core::str::from_utf8(tok).ok()?.parse::<u64>().ok()
}

pub(crate) fn dumpdir_entries(contents: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < contents.len() {
        if contents[i] == 0 {
            break;
        }
        let code = contents[i];
        let rest = &contents[i + 1..];
        let len = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        out.push((code, rest[..len].to_vec()));
        i += 1 + len + 1;
    }
    out
}

pub(crate) fn dumpdir_build(entries: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (code, name) in entries {
        out.push(*code);
        out.extend_from_slice(name);
        out.push(0);
    }
    out.push(0);
    out
}

fn dumpdir_locate_ynd(ynd_sorted: &[(u8, Vec<u8>)], name: &[u8]) -> Option<u8> {
    ynd_sorted
        .binary_search_by(|( _, k)| k.as_slice().cmp(name))
        .ok()
        .map(|idx| ynd_sorted[idx].0)
}

pub(crate) fn older_stat_time(sec: i64, nsec: i64, ref_sec: i64, ref_nsec: i64) -> bool {
    if ref_nsec < 0 {
        return false;
    }
    (sec, nsec) < (ref_sec, ref_nsec)
}

fn is_dir_stat(st: &FileStat) -> bool {
    (st.mode & 0o170000) == 0o040000
}

fn replace_name_prefix(name: &mut Vec<u8>, pref: &[u8], repl: &[u8]) {
    if name.len() > pref.len() && name.starts_with(pref) && name[pref.len()] == b'/' {
        let mut updated = Vec::with_capacity(repl.len() + name.len() - pref.len());
        updated.extend_from_slice(repl);
        updated.extend_from_slice(&name[pref.len()..]);
        *name = updated;
    }
}

impl SnarDb {
    pub(crate) fn read_from(
        sys: &mut dyn Sys,
        cwd: &[u8],
        path: &[u8],
        dump_level: Option<usize>,
        initial_ch_dir: Option<&[u8]>,
    ) -> Self {
        let mut db = Self {
            snap_sec: 0,
            snap_nsec: -1,
            dirs: Vec::new(),
        };
        if dump_level == Some(0) {
            return db;
        }
        let Ok(data) = sys.read_file(path) else {
            return db;
        };
        if data.is_empty() {
            return db;
        }
        let Some(nl) = data.iter().position(|&b| b == b'\n') else {
            return db;
        };
        let header_line = &data[..nl];
        let mut pos = nl + 1;
        if header_line.starts_with(b"GNU tar-") {
            let ver = header_line
                .rsplit(|&b| b == b'-')
                .next()
                .and_then(|s| core::str::from_utf8(s).ok()?.parse::<u32>().ok())
                .unwrap_or(0);
            if ver >= 2 {
                let Some(s_tok) = read_c_token(&data, &mut pos) else {
                    return db;
                };
                let Some(ns_tok) = read_c_token(&data, &mut pos) else {
                    return db;
                };
                if let (Some(sec), Some(nsec)) = (parse_i64_tok(s_tok), parse_i64_tok(ns_tok)) {
                    db.snap_sec = sec;
                    db.snap_nsec = nsec;
                } else {
                    return db;
                }
                while pos < data.len() {
                    let Some(nfs_tok) = read_c_token(&data, &mut pos) else {
                        break;
                    };
                    let Some(msec_tok) = read_c_token(&data, &mut pos) else {
                        break;
                    };
                    let Some(mnsec_tok) = read_c_token(&data, &mut pos) else {
                        break;
                    };
                    let Some(dev_tok) = read_c_token(&data, &mut pos) else {
                        break;
                    };
                    let Some(ino_tok) = read_c_token(&data, &mut pos) else {
                        break;
                    };
                    let Some(name_tok) = read_c_token(&data, &mut pos) else {
                        break;
                    };
                    let mut contents = Vec::new();
                    while pos < data.len() {
                        if data[pos] == 0 {
                            pos += 1;
                            if pos < data.len() && data[pos] == 0 {
                                pos += 1;
                            }
                            break;
                        }
                        let Some(entry_tok) = read_c_token(&data, &mut pos) else {
                            break;
                        };
                        contents.extend_from_slice(entry_tok);
                        contents.push(0);
                    }
                    contents.push(0);
                    let clean_name = strip_trailing_slashes_keep_root(name_tok).to_vec();
                    let caname = normalize_filename(cwd, initial_ch_dir, &clean_name);
                    let dev_v = parse_u64_tok(dev_tok).unwrap_or(0);
                    let ino_v = parse_u64_tok(ino_tok).unwrap_or(0);
                    db.dirs.push(SnarDir {
                        nfs: nfs_tok == b"1",
                        mtime_sec: parse_i64_tok(msec_tok).unwrap_or(0),
                        mtime_nsec: parse_i64_tok(mnsec_tok).unwrap_or(0),
                        dev: dev_v,
                        ino: ino_v,
                        orig_dev: dev_v,
                        orig_ino: ino_v,
                        name: clean_name,
                        caname,
                        contents,
                        idump: None,
                        inited: false,
                        found: false,
                        renamed: false,
                        orig_idx: None,
                        children: CHILDREN_CHANGED,
                        tagfile: None,
                    });
                }
                return db;
            }
        }
        // Fallback v0/v1 format: line 0 timestamp `<sec>[ <nsec>]` then `<dev> <ino> <name>` lines
        if let Ok(sec) = core::str::from_utf8(header_line.split(|&b| b == b' ').next().unwrap_or(b""))
            .unwrap_or("")
            .parse::<i64>()
        {
            db.snap_sec = sec;
            db.snap_nsec = 0;
        }
        for line in data[nl + 1..].split(|&b| b == b'\n') {
            if line.is_empty() {
                continue;
            }
            let mut sp = line.splitn(3, |&b| b == b' ');
            let (Some(d_s), Some(i_s), Some(nm)) = (sp.next(), sp.next(), sp.next()) else {
                continue;
            };
            let clean_name = strip_trailing_slashes_keep_root(nm).to_vec();
            let caname = normalize_filename(cwd, initial_ch_dir, &clean_name);
            let dev_v = parse_u64_tok(d_s).unwrap_or(0);
            let ino_v = parse_u64_tok(i_s).unwrap_or(0);
            db.dirs.push(SnarDir {
                nfs: false,
                mtime_sec: 0,
                mtime_nsec: 0,
                dev: dev_v,
                ino: ino_v,
                orig_dev: dev_v,
                orig_ino: ino_v,
                name: clean_name,
                caname,
                contents: Vec::new(),
                idump: None,
                inited: false,
                found: false,
                renamed: false,
                orig_idx: None,
                children: CHILDREN_CHANGED,
                tagfile: None,
            });
        }
        db
    }

    pub(crate) fn write_to(&self, sys: &mut dyn Sys, path: &[u8], start_sec: i64, start_nsec: i64) -> Result<(), i32> {
        if let Ok(st) = sys.stat(path, false) {
            let kind = st.mode & 0o170000;
            if kind == 0o020000 {
                // Char device (e.g. /dev/null) - nothing useful to write/truncate.
                return Ok(());
            }
        }
        let mut buf = format!("GNU tar-1.35-2\n{start_sec}\0{start_nsec}\0").into_bytes();
        for d in &self.dirs {
            if !d.found {
                continue;
            }
            buf.extend_from_slice(if d.nfs { b"1\0" } else { b"0\0" });
            buf.extend_from_slice(format!("{}\0{}\0{}\0{}\0", d.mtime_sec, d.mtime_nsec, d.dev, d.ino).as_bytes());
            buf.extend_from_slice(&d.name);
            buf.push(0);
            for (code, nm) in dumpdir_entries(&d.contents) {
                if matches!(code, b'Y' | b'N' | b'D') {
                    buf.push(code);
                    buf.extend_from_slice(&nm);
                    buf.push(0);
                }
            }
            buf.extend_from_slice(b"\0\0");
        }
        let fd = sys.open_create_mode(path, 0o666, true, false).map_err(|_| 2)?;
        let mut off = 0usize;
        while off < buf.len() {
            let n = (buf.len() - off).min(65536);
            if sys.write_fd(fd, &buf[off..off + n]).is_err() {
                let _ = sys.close_fd(fd);
                return Err(2);
            }
            off += n;
        }
        let _ = sys.close_fd(fd);
        Ok(())
    }

    fn find_by_caname(&self, caname: &[u8]) -> Option<usize> {
        self.dirs.iter().position(|d| d.caname.as_slice() == caname)
    }

    fn find_by_meta(&self, dev: u64, ino: u64) -> Option<usize> {
        if dev == 0 && ino == 0 {
            return None;
        }
        self.dirs
            .iter()
            .position(|d| d.orig_dev == dev && d.orig_ino == ino)
    }

    fn dirlist_replace_prefix(&mut self, pref: &[u8], repl: &[u8]) {
        for d in &mut self.dirs {
            replace_name_prefix(&mut d.name, pref, repl);
        }
    }
}

#[derive(Clone)]
pub(crate) struct IncNode {
    pub(crate) name: Vec<u8>,
    pub(crate) caname: Vec<u8>,
    pub(crate) ch_dir: Option<Vec<u8>>,
    pub(crate) dir_idx: Option<usize>,
    pub(crate) parent_name: Option<Vec<u8>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NodeCmpMode {
    Name,
    NameFound,
}

fn compare_inc_nodes(a: &IncNode, b: &IncNode, mode: NodeCmpMode) -> core::cmp::Ordering {
    match mode {
        NodeCmpMode::Name | NodeCmpMode::NameFound => a.name.cmp(&b.name),
    }
}

/// Exact port of GNU tar's `merge_sort_sll` (`src/names.c:1520-1568`) so incremental tie-breaking
/// (e.g. `incr09.at` vs `remfiles08b.at`) matches GNU tar element-for-element.
pub(crate) fn gnu_merge_sort<T: Clone>(items: &mut [T], cmp: &impl Fn(&T, &T) -> core::cmp::Ordering) {
    let len = items.len();
    if len <= 1 {
        return;
    }
    if len == 2 {
        if cmp(&items[0], &items[1]) == core::cmp::Ordering::Greater {
            items.swap(0, 1);
        }
        return;
    }
    let first_len = (len + 1) / 2;
    gnu_merge_sort(&mut items[..first_len], cmp);
    gnu_merge_sort(&mut items[first_len..], cmp);
    let first = items[..first_len].to_vec();
    let second = items[first_len..].to_vec();
    let (mut i, mut j, mut k) = (0usize, 0usize, 0usize);
    while i < first.len() && j < second.len() {
        if cmp(&first[i], &second[j]) == core::cmp::Ordering::Less {
            items[k] = first[i].clone();
            i += 1;
        } else {
            items[k] = second[j].clone();
            j += 1;
        }
        k += 1;
    }
    while i < first.len() {
        items[k] = first[i].clone();
        i += 1;
        k += 1;
    }
    while j < second.len() {
        items[k] = second[j].clone();
        j += 1;
        k += 1;
    }
}

#[allow(clippy::too_many_arguments)]
fn procdir(
    sys: &mut dyn Sys,
    db: &mut SnarDb,
    opts: &TarOpts,
    prog: &[u8],
    cwd: &[u8],
    ch_dir: Option<&[u8]>,
    name_buffer: &[u8],
    fs_path: &[u8],
    st: &FileStat,
    parent_dev: Option<u64>,
    force_init: bool,
    force_children: Option<u8>,
) -> (usize, bool) {
    // Returns (dir_idx, keep_entry_in_parent)
    let caname = normalize_filename(cwd, ch_dir, name_buffer);
    let clean_name = strip_trailing_slashes_keep_root(name_buffer).to_vec();
    let mut keep_entry = true;
    let mut perhaps_renamed = false;

    let idx = if let Some(existing) = db.find_by_caname(&caname) {
        if db.dirs[existing].inited {
            if force_init {
                db.dirs[existing].name = clean_name.clone();
            } else {
                return (existing, false);
            }
        }
        let loaded_from_snar = db.dirs[existing].orig_dev != 0 || db.dirs[existing].orig_ino != 0;
        let dev_match = !opts.check_device || db.dirs[existing].orig_dev == st.dev;
        if loaded_from_snar && !(dev_match && db.dirs[existing].orig_ino == st.ino) {
            if let Some(d_idx) = db.find_by_meta(st.dev, st.ino) {
                if db.dirs[d_idx].name != clean_name {
                    if opts.verbose > 0 && opts.warn_rename_dir {
                        let old_nm = db.dirs[d_idx].name.clone();
                        let msg = format!(
                            "{}: {}: Directory has been renamed from '{}'\n",
                            String::from_utf8_lossy(prog),
                            String::from_utf8_lossy(&clean_name),
                            String::from_utf8_lossy(&old_nm)
                        );
                        emit_stderr(sys, msg.as_bytes());
                    }
                    db.dirs[existing].orig_idx = Some(d_idx);
                    db.dirs[existing].renamed = true;
                    db.dirs[d_idx].renamed = false;
                    let old_nm = db.dirs[d_idx].name.clone();
                    db.dirlist_replace_prefix(&old_nm, &clean_name);
                }
                db.dirs[existing].name = clean_name.clone();
                db.dirs[existing].dev = st.dev;
                db.dirs[existing].ino = st.ino;
                db.dirs[existing].mtime_sec = st.mtime_sec;
                db.dirs[existing].mtime_nsec = st.mtime_nsec;
                db.dirs[existing].children = CHILDREN_CHANGED;
                db.dirs[existing].found = true;
                existing
            } else {
                perhaps_renamed = true;
                db.dirs[existing].name = clean_name.clone();
                db.dirs[existing].children = CHILDREN_ALL;
                db.dirs[existing].dev = st.dev;
                db.dirs[existing].ino = st.ino;
                db.dirs[existing].mtime_sec = st.mtime_sec;
                db.dirs[existing].mtime_nsec = st.mtime_nsec;
                db.dirs[existing].found = true;
                existing
            }
        } else {
            db.dirs[existing].name = clean_name.clone();
            db.dirs[existing].dev = st.dev;
            db.dirs[existing].ino = st.ino;
            if loaded_from_snar {
                db.dirs[existing].children = CHILDREN_CHANGED;
            }
            db.dirs[existing].found = true;
            existing
        }
    } else {
        let old_meta = db.find_by_meta(st.dev, st.ino);
        let children_init = if old_meta.is_some() {
            CHILDREN_CHANGED
        } else if opts.listed_inc.is_some()
            || older_stat_time(st.mtime_sec, st.mtime_nsec, db.snap_sec, db.snap_nsec)
            || (opts.incremental
                && older_stat_time(st.ctime_sec, st.ctime_nsec, db.snap_sec, db.snap_nsec))
        {
            CHILDREN_ALL
        } else {
            CHILDREN_CHANGED
        };
        let new_idx = db.dirs.len();
        db.dirs.push(SnarDir {
            nfs: false,
            mtime_sec: st.mtime_sec,
            mtime_nsec: st.mtime_nsec,
            dev: st.dev,
            ino: st.ino,
            orig_dev: 0,
            orig_ino: 0,
            name: clean_name.clone(),
            caname,
            contents: Vec::new(),
            idump: None,
            inited: false,
            found: true,
            renamed: false,
            orig_idx: None,
            children: children_init,
            tagfile: None,
        });
        if let Some(d_idx) = old_meta {
            if db.dirs[d_idx].name != clean_name {
                if opts.verbose > 0 && opts.warn_rename_dir {
                    let old_nm = db.dirs[d_idx].name.clone();
                    let msg = format!(
                        "{}: {}: Directory has been renamed from '{}'\n",
                        String::from_utf8_lossy(prog),
                        String::from_utf8_lossy(&clean_name),
                        String::from_utf8_lossy(&old_nm)
                    );
                    emit_stderr(sys, msg.as_bytes());
                }
                db.dirs[new_idx].orig_idx = Some(d_idx);
                db.dirs[new_idx].renamed = true;
                db.dirs[d_idx].renamed = false;
                let old_nm = db.dirs[d_idx].name.clone();
                db.dirlist_replace_prefix(&old_nm, &clean_name);
            }
            db.dirs[new_idx].children = CHILDREN_CHANGED;
        } else if opts.verbose > 0 && opts.warn_new_dir {
            let msg = format!(
                "{}: {}: Directory is new\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(&clean_name)
            );
            emit_stderr(sys, msg.as_bytes());
        }
        new_idx
    };

    if opts.one_file_system && parent_dev.map(|pdev| st.dev != pdev).unwrap_or(false) {
        if opts.warn_xdev {
            let msg = format!(
                "{}: {}: directory is on a different filesystem; not dumped\n",
                String::from_utf8_lossy(prog),
                String::from_utf8_lossy(&clean_name)
            );
            emit_stderr(sys, msg.as_bytes());
        }
        db.dirs[idx].children = CHILDREN_NO;
        db.dirs[idx].contents.clear();
        perhaps_renamed = false;
    } else if let Some(fc) = force_children {
        db.dirs[idx].children = fc;
        if fc == CHILDREN_NO {
            keep_entry = false;
        }
    }

    if perhaps_renamed && opts.verbose > 0 && opts.warn_rename_dir {
        let msg = format!(
            "{}: {}: Directory has been renamed\n",
            String::from_utf8_lossy(prog),
            String::from_utf8_lossy(&clean_name)
        );
        emit_stderr(sys, msg.as_bytes());
    }

    db.dirs[idx].inited = true;

    if db.dirs[idx].children != CHILDREN_NO {
        if let Some((kind, warn_msg, tag_name)) =
            check_dir_exclude_tags_with_name(sys, fs_path, &clean_name, &opts.exclude_tags, prog)
        {
            emit_stderr(sys, &warn_msg);
            match kind {
                ExcludeTagKind::CachesAll | ExcludeTagKind::TagAll => {
                    keep_entry = false;
                    db.dirs[idx].children = CHILDREN_NO;
                }
                ExcludeTagKind::Caches | ExcludeTagKind::Tag => {
                    db.dirs[idx].children = CHILDREN_NO;
                    db.dirs[idx].tagfile = Some(tag_name);
                }
                ExcludeTagKind::CachesUnder | ExcludeTagKind::TagUnder => {
                    db.dirs[idx].tagfile = Some(tag_name);
                }
            }
        }
    }

    (idx, keep_entry)
}

fn check_dir_exclude_tags_with_name(
    sys: &dyn Sys,
    dir_path: &[u8],
    disp_dir: &[u8],
    rules: &[ExcludeTagRule],
    prog: &[u8],
) -> Option<(ExcludeTagKind, Vec<u8>, Vec<u8>)> {
    let (kind, warn) = check_dir_exclude_tags(sys, dir_path, disp_dir, rules, prog)?;
    let fname = rules
        .iter()
        .find(|r| r.kind == kind && sys.stat(&join_path(dir_path, &r.filename), false).is_ok())
        .map(|r| r.filename.clone())
        .unwrap_or_default();
    Some((kind, warn, fname))
}

#[allow(clippy::too_many_arguments)]
fn scan_directory_rec(
    sys: &mut dyn Sys,
    db: &mut SnarDb,
    opts: &TarOpts,
    excl_set: &ExcludeSet,
    prog: &[u8],
    cwd: &[u8],
    ch_dir: Option<&[u8]>,
    dir_name: &[u8],
    fs_path: &[u8],
    st: &FileStat,
    parent_dev: Option<u64>,
    recursion: bool,
    force_init: bool,
    force_children: Option<u8>,
    exit_status: &mut i32,
    all_nodes: &mut Vec<IncNode>,
) -> (usize, bool) {
    let was_inited = db
        .find_by_caname(&normalize_filename(cwd, ch_dir, dir_name))
        .map(|idx| db.dirs[idx].inited)
        .unwrap_or(false);
    let (dir_idx, keep_entry) = procdir(
        sys,
        db,
        opts,
        prog,
        cwd,
        ch_dir,
        dir_name,
        fs_path,
        st,
        parent_dev,
        force_init,
        force_children,
    );
    if !keep_entry && was_inited && !force_init {
        return (dir_idx, false);
    }

    let children_mode = db.dirs[dir_idx].children;
    let tagfile = db.dirs[dir_idx].tagfile.clone();
    let prev_entries = if children_mode == CHILDREN_ALL {
        Vec::new()
    } else {
        let prev_raw: &[u8] = if let Some(orig_i) = db.dirs[dir_idx].orig_idx {
            db.dirs[orig_i]
                .idump
                .as_deref()
                .unwrap_or(&db.dirs[orig_i].contents)
        } else {
            &db.dirs[dir_idx].contents
        };
        let mut p: Vec<(u8, Vec<u8>)> = dumpdir_entries(prev_raw)
            .into_iter()
            .filter(|(c, _)| matches!(c, b'Y' | b'N' | b'D'))
            .collect();
        p.sort_by(|a, b| a.1.cmp(&b.1));
        p
    };

    let dir_entries = match sys.read_dir(fs_path) {
        Ok(e) => e,
        Err(errno) => {
            let clean = strip_trailing_slashes_keep_root(dir_name);
            let act = if opts.ignore_failed_read {
                b"Warning: Cannot open".as_slice()
            } else {
                b"Cannot open".as_slice()
            };
            emit_stderr(sys, &format_prog_errno(prog, clean, act, errno));
            if !opts.ignore_failed_read {
                *exit_status = 2;
            }
            return (dir_idx, keep_entry);
        }
    };

    if children_mode != CHILDREN_NO {
        let mut names: Vec<Vec<u8>> = dir_entries
            .into_iter()
            .map(|(n, _)| n)
            .filter(|n| n != b"." && n != b"..")
            .collect();
        names.sort();

        let clean_dir = strip_trailing_slashes_keep_root(dir_name);
        let mut dump_vec: Vec<(u8, Vec<u8>)> = Vec::with_capacity(names.len());
        let has_tag = tagfile.is_some();

        for nm in names {
            let init_code = if has_tag {
                b'I'
            } else if dumpdir_locate_ynd(&prev_entries, &nm).is_some() {
                b' '
            } else {
                b'Y'
            };
            let full_name = join_path(clean_dir, &nm);
            let child_fs = join_path(fs_path, &nm);
            if init_code == b'I' || excl_set.matches(&full_name) {
                dump_vec.push((b'N', nm));
                continue;
            }
            match sys.stat(&child_fs, opts.dereference) {
                Ok(sub_st) => {
                    if is_dir_stat(&sub_st) {
                        let fc = if !recursion {
                            Some(CHILDREN_NO)
                        } else if children_mode == CHILDREN_ALL {
                            Some(CHILDREN_ALL)
                        } else {
                            None
                        };
                        let sub_node_idx = all_nodes.len();
                        all_nodes.push(IncNode {
                            name: full_name.clone(),
                            caname: normalize_filename(cwd, ch_dir, &full_name),
                            ch_dir: ch_dir.map(|v| v.to_vec()),
                            dir_idx: None,
                            parent_name: Some(clean_dir.to_vec()),
                        });
                        let (sub_dir_idx, sub_keep) = scan_directory_rec(
                            sys,
                            db,
                            opts,
                            excl_set,
                            prog,
                            cwd,
                            ch_dir,
                            &full_name,
                            &child_fs,
                            &sub_st,
                            Some(st.dev),
                            recursion,
                            false,
                            fc,
                            exit_status,
                            all_nodes,
                        );
                        all_nodes[sub_node_idx].dir_idx = Some(sub_dir_idx);
                        let code = if !sub_keep {
                            all_nodes[sub_node_idx].name.clear();
                            b'N'
                        } else {
                            b'D'
                        };
                        dump_vec.push((code, nm));
                    } else if opts.one_file_system && sub_st.dev != st.dev {
                        dump_vec.push((b'N', nm));
                    } else if init_code == b'Y' {
                        dump_vec.push((b'Y', nm));
                    } else if older_stat_time(
                        sub_st.mtime_sec,
                        sub_st.mtime_nsec,
                        db.snap_sec,
                        db.snap_nsec,
                    ) && (!opts.incremental
                        || older_stat_time(
                            sub_st.ctime_sec,
                            sub_st.ctime_nsec,
                            db.snap_sec,
                            db.snap_nsec,
                        ))
                    {
                        dump_vec.push((b'N', nm));
                    } else {
                        dump_vec.push((b'Y', nm));
                    }
                }
                Err(errno) => {
                    if !opts.ignore_failed_read {
                        if errno == 2 {
                            if opts.warn_file_removed {
                                let msg = format!(
                                    "{}: {}: File removed before we read it\n",
                                    String::from_utf8_lossy(prog),
                                    String::from_utf8_lossy(&full_name)
                                );
                                emit_stderr(sys, msg.as_bytes());
                            }
                            if *exit_status == 0 {
                                *exit_status = 1;
                            }
                        } else {
                            emit_stderr(sys, &format_prog_errno(prog, &full_name, b"Cannot stat", errno));
                            *exit_status = 2;
                        }
                    }
                    dump_vec.push((b'N', nm));
                }
            }
        }
        db.dirs[dir_idx].idump = Some(core::mem::take(&mut db.dirs[dir_idx].contents));
        db.dirs[dir_idx].contents = dumpdir_build(&dump_vec);
    } else if let Some(ref tf) = tagfile {
        let entries = [(b'Y', tf.clone())];
        db.dirs[dir_idx].idump = Some(core::mem::take(&mut db.dirs[dir_idx].contents));
        db.dirs[dir_idx].contents = dumpdir_build(&entries);
    }

    (dir_idx, keep_entry)
}

fn code_rename(buf: &mut Vec<u8>, from: &[u8], to: &[u8], absolute_names: bool) {
    let sf = if from.is_empty() || absolute_names {
        from
    } else {
        from.trim_ascii_start()
    };
    let sf = if !from.is_empty() && !absolute_names {
        let mut idx = 0usize;
        while idx < sf.len() && sf[idx] == b'/' {
            idx += 1;
        }
        if idx == sf.len() { b"." } else { &sf[idx..] }
    } else {
        sf
    };
    let st = if !to.is_empty() && !absolute_names {
        let mut idx = 0usize;
        while idx < to.len() && to[idx] == b'/' {
            idx += 1;
        }
        if idx == to.len() { b"." } else { &to[idx..] }
    } else {
        to
    };
    buf.push(b'R');
    buf.extend_from_slice(sf);
    buf.push(0);
    buf.push(b'T');
    buf.extend_from_slice(st);
    buf.push(0);
}

fn parent_dir_for_cycle(name: &[u8]) -> Vec<u8> {
    match name.iter().rposition(|&b| b == b'/') {
        Some(0) => b"/".to_vec(),
        Some(pos) => name[..pos].to_vec(),
        None => b".".to_vec(),
    }
}

pub(crate) fn append_incremental_renames(db: &mut SnarDb, target_dir_idx: usize, absolute_names: bool) {
    let existing = db.dirs[target_dir_idx].contents.clone();
    let mut out = if existing.ends_with(b"\0") && !existing.is_empty() {
        existing[..existing.len() - 1].to_vec()
    } else {
        Vec::new()
    };
    let init_len = out.len();

    for idx in 0..db.dirs.len() {
        if !db.dirs[idx].renamed {
            continue;
        }
        // Detect cycles
        let mut prev = Some(idx);
        while let Some(p) = prev {
            if db.dirs[p].orig_idx == Some(idx) {
                break;
            }
            prev = db.dirs[p].orig_idx;
        }
        if let Some(prev_idx) = prev {
            let temp_parent = parent_dir_for_cycle(&db.dirs[idx].name);
            out.push(b'X');
            out.extend_from_slice(&temp_parent);
            out.push(0);
            code_rename(&mut out, &db.dirs[idx].name, b"", absolute_names);
            let mut cur = idx;
            while cur != prev_idx {
                if let Some(orig) = db.dirs[cur].orig_idx {
                    code_rename(&mut out, &db.dirs[orig].name, &db.dirs[cur].name, absolute_names);
                    cur = orig;
                } else {
                    break;
                }
            }
            code_rename(&mut out, b"", &db.dirs[prev_idx].name, absolute_names);
        } else {
            let mut cur = idx;
            while let Some(orig) = db.dirs[cur].orig_idx {
                code_rename(&mut out, &db.dirs[orig].name, &db.dirs[cur].name, absolute_names);
                cur = orig;
            }
        }
    }

    if out.len() != init_len {
        out.push(0);
        db.dirs[target_dir_idx].contents = out;
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn collect_incremental_nodes(
    sys: &mut dyn Sys,
    db: &mut SnarDb,
    opts: &TarOpts,
    prog: &[u8],
    cwd: &[u8],
    exit_status: &mut i32,
) -> Vec<IncNode> {
    let mut nodes: Vec<IncNode> = Vec::new();

    for item in &opts.operands {
        if item.path.is_empty() {
            continue;
        }
        let excl_set = ExcludeSet::build(&opts.excludes[..item.exclude_len.min(opts.excludes.len())]);
        let fs_path = match &item.ch_dir {
            Some(c) if !item.path.starts_with(b"/") => join_path(c, &item.path),
            _ => item.path.clone(),
        };
        let caname = normalize_filename(cwd, item.ch_dir.as_deref(), &item.path);
        match sys.stat(&fs_path, opts.dereference) {
            Ok(st) => {
                if is_dir_stat(&st) {
                    let node_idx = nodes.len();
                    let clean = strip_trailing_slashes_keep_root(&item.path).to_vec();
                    nodes.push(IncNode {
                        name: clean.clone(),
                        caname,
                        ch_dir: item.ch_dir.clone(),
                        dir_idx: None,
                        parent_name: None,
                    });
                    let (dir_idx, keep) = scan_directory_rec(
                        sys,
                        db,
                        opts,
                        &excl_set,
                        prog,
                        cwd,
                        item.ch_dir.as_deref(),
                        &clean,
                        &fs_path,
                        &st,
                        None,
                        item.recursion,
                        true,
                        None,
                        exit_status,
                        &mut nodes,
                    );
                    if keep {
                        nodes[node_idx].dir_idx = Some(dir_idx);
                    } else {
                        nodes[node_idx].name.clear();
                    }
                } else {
                    nodes.push(IncNode {
                        name: item.path.clone(),
                        caname,
                        ch_dir: item.ch_dir.clone(),
                        dir_idx: None,
                        parent_name: None,
                    });
                }
            }
            Err(errno) => {
                let clean = strip_trailing_slashes_keep_root(&item.path);
                let act = if opts.ignore_failed_read {
                    b"Warning: Cannot stat".as_slice()
                } else {
                    b"Cannot stat".as_slice()
                };
                emit_stderr(sys, &format_prog_errno(prog, clean, act, errno));
                if !opts.ignore_failed_read {
                    *exit_status = 2;
                }
            }
        }
    }

    // Drop any excluded-all directory stubs whose name was cleared
    nodes.retain(|n| !n.name.is_empty());

    // First sort by name (`names.c:1826`)
    gnu_merge_sort(&mut nodes, &|a, b| compare_inc_nodes(a, b, NodeCmpMode::Name));

    // Deduplicate by `caname` keeping top-level (`parent_name.is_none()`) over discovered children (`names.c:1830-1865`)
    let mut seen: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
    let mut deduped: Vec<IncNode> = Vec::with_capacity(nodes.len());
    let mut prefix_rewrites: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for n in nodes {
        if let Some(&prev_idx) = seen.get(&n.caname) {
            if n.parent_name.is_none() && deduped[prev_idx].parent_name.is_some() {
                if let Some(d_idx) = deduped[prev_idx].dir_idx {
                    let old_p = deduped[prev_idx].name.clone();
                    let new_p = n.name.clone();
                    if old_p != new_p {
                        db.dirs[d_idx].name = new_p.clone();
                        db.dirlist_replace_prefix(&old_p, &new_p);
                        prefix_rewrites.push((old_p, new_p));
                    }
                }
                deduped[prev_idx] = n;
            }
            continue;
        }
        let next_i = deduped.len();
        seen.insert(n.caname.clone(), next_i);
        deduped.push(n);
    }
    for (old_p, new_p) in prefix_rewrites {
        for other in &mut deduped {
            replace_name_prefix(&mut other.name, &old_p, &new_p);
        }
    }

    // Second sort (`names.c:1870`)
    gnu_merge_sort(&mut deduped, &|a, b| compare_inc_nodes(a, b, NodeCmpMode::NameFound));

    if let Some(first_dir) = deduped.iter().find_map(|n| n.dir_idx) {
        append_incremental_renames(db, first_dir, opts.absolute_names);
    }

    deduped
}

pub(crate) fn remove_any_recursive(sys: &mut dyn Sys, path: &[u8]) {
    if let Ok(st) = sys.stat(path, false) {
        if is_dir_stat(&st) {
            if let Ok(entries) = sys.read_dir(path) {
                for (name, _) in entries {
                    if name == b"." || name == b".." {
                        continue;
                    }
                    let child = join_path(path, &name);
                    remove_any_recursive(sys, &child);
                }
            }
            let _ = sys.rmdir(path);
        } else {
            let _ = sys.unlink(path);
        }
    } else if sys.lstat_kind(path).is_ok() {
        let _ = sys.unlink(path);
    }
}

fn clean_rel_subpath(raw: &[u8], absolute_names: bool) -> Option<Vec<u8>> {
    if raw.contains(&0) {
        return None;
    }
    if absolute_names {
        return Some(raw.to_vec());
    }
    let mut parts: Vec<&[u8]> = Vec::new();
    for seg in raw.split(|&b| b == b'/') {
        if seg.is_empty() || seg == b"." {
            continue;
        }
        if seg == b".." {
            return None;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Some(b".".to_vec());
    }
    let mut out = Vec::new();
    for (idx, p) in parts.iter().enumerate() {
        if idx > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(p);
    }
    Some(out)
}

fn open_inc_parent_nofollow(
    sys: &mut dyn Sys,
    dest_root: &[u8],
    rel: &[u8],
    create_missing: bool,
) -> Result<(i32, bool, Vec<u8>), i32> {
    let comps: Vec<&[u8]> = rel
        .split(|&b| b == b'/')
        .filter(|c| !c.is_empty() && *c != b".")
        .collect();
    if comps.is_empty() {
        return Err(22);
    }
    if comps.contains(&b"..".as_slice()) {
        return Err(1);
    }
    let mut cur_dfd = match sys.open_dir_at(rustbox_sys::AT_FDCWD, dest_root, false) {
        Ok(d) => d,
        Err(e) => return Err(e),
    };
    for &part in &comps[..comps.len() - 1] {
        let next = match sys.open_dir_at(cur_dfd, part, true) {
            Ok(fd) => fd,
            Err(2) if create_missing => {
                match sys.mkdir_at(cur_dfd, part, 0o755) {
                    Ok(()) | Err(17) => {}
                    Err(e) => {
                        let _ = sys.close_fd(cur_dfd);
                        return Err(e);
                    }
                }
                match sys.open_dir_at(cur_dfd, part, true) {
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
    Ok((cur_dfd, true, comps[comps.len() - 1].to_vec()))
}

fn rename_deferred_prefix(
    deferred_dirs: &mut [(Vec<u8>, u32, i64, bool, bool)],
    src_fs: &[u8],
    dst_fs: &[u8],
) {
    for (p, _, _, _, _) in deferred_dirs.iter_mut() {
        if p.as_slice() == src_fs {
            *p = dst_fs.to_vec();
        } else if p.len() > src_fs.len() && p.starts_with(src_fs) && p[src_fs.len()] == b'/' {
            let mut updated = dst_fs.to_vec();
            updated.extend_from_slice(&p[src_fs.len()..]);
            *p = updated;
        }
    }
}

fn prune_deferred_prefix(
    deferred_dirs: &mut Vec<(Vec<u8>, u32, i64, bool, bool)>,
    target_fs: &[u8],
) {
    deferred_dirs.retain(|(p, _, _, _, _)| {
        p.as_slice() != target_fs
            && !(p.len() > target_fs.len() && p.starts_with(target_fs) && p[target_fs.len()] == b'/')
    });
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn try_purge_directory(
    sys: &mut dyn Sys,
    opts: &TarOpts,
    prog: &[u8],
    dest_root: &[u8],
    dir_fs: &[u8],
    dir_arch_name: &[u8],
    dumpdir_bytes: &[u8],
    deferred_dirs: &mut Vec<(Vec<u8>, u32, i64, bool, bool)>,
    rename_seq: &mut usize,
) -> Result<(), i32> {
    if sys.read_dir(dir_fs).is_err() {
        return Ok(());
    }
    let entries = dumpdir_entries(dumpdir_bytes);
    let mut temp_dir_rel: Option<Vec<u8>> = None;
    let mut temp_dir_fs: Option<Vec<u8>> = None;
    let pid = sys.getpid();

    // 1. Execute X / R / T renames in dumpdir (strictly confined to dest_root, no symlink follow)
    let mut i = 0usize;
    while i < entries.len() {
        match entries[i].0 {
            b'X' => {
                *rename_seq += 1;
                let Some(clean_x) = clean_rel_subpath(&entries[i].1, opts.absolute_names) else {
                    return Err(1);
                };
                let mut rnd = [0u8; 8];
                let _ = sys.getrandom(&mut rnd);
                let mut hex = [0u8; 16];
                const HEX: &[u8; 16] = b"0123456789abcdef";
                for (k, &b) in rnd.iter().enumerate() {
                    hex[k * 2] = HEX[(b >> 4) as usize];
                    hex[k * 2 + 1] = HEX[(b & 0x0f) as usize];
                }
                let tname = format!(
                    ".tarTMP.{pid}.{}.{}",
                    *rename_seq,
                    core::str::from_utf8(&hex).unwrap_or("0")
                )
                .into_bytes();
                let rel_tpath = if clean_x == b"." || clean_x.is_empty() {
                    tname
                } else {
                    join_path(&clean_x, &tname)
                };
                let full_tpath = if opts.absolute_names && rel_tpath.starts_with(b"/") {
                    rel_tpath.clone()
                } else {
                    join_path(dest_root, &rel_tpath)
                };
                let created = if !opts.absolute_names || !rel_tpath.starts_with(b"/") {
                    match open_inc_parent_nofollow(sys, dest_root, &rel_tpath, false) {
                        Ok((pfd, _, leaf)) => {
                            let ok = sys.mkdir_at(pfd, &leaf, 0o700).is_ok();
                            let _ = sys.close_fd(pfd);
                            ok
                        }
                        Err(38) => sys.mkdir(&full_tpath, 0o700).is_ok(),
                        Err(_) => false,
                    }
                } else {
                    sys.mkdir(&full_tpath, 0o700).is_ok()
                };
                if created {
                    temp_dir_rel = Some(rel_tpath);
                    temp_dir_fs = Some(full_tpath);
                }
                i += 1;
            }
            b'R' => {
                let raw_from = &entries[i].1;
                let raw_to = if i + 1 < entries.len() && entries[i + 1].0 == b'T' {
                    &entries[i + 1].1
                } else {
                    i += 1;
                    continue;
                };
                let (src_rel, src_fs) = if raw_from.is_empty() {
                    match (&temp_dir_rel, &temp_dir_fs) {
                        (Some(r), Some(f)) => (r.clone(), f.clone()),
                        _ => {
                            i += 2;
                            continue;
                        }
                    }
                } else {
                    let Some(cf) = clean_rel_subpath(raw_from, opts.absolute_names) else {
                        return Err(1);
                    };
                    if cf == b"." || cf.is_empty() {
                        return Err(1);
                    }
                    let fs = if opts.absolute_names && cf.starts_with(b"/") {
                        cf.clone()
                    } else if dest_root == b"." {
                        cf.clone()
                    } else {
                        join_path(dest_root, &cf)
                    };
                    (cf, fs)
                };
                let (dst_rel, dst_fs) = if raw_to.is_empty() {
                    match (&temp_dir_rel, &temp_dir_fs) {
                        (Some(r), Some(f)) => (r.clone(), f.clone()),
                        _ => {
                            i += 2;
                            continue;
                        }
                    }
                } else {
                    let Some(ct) = clean_rel_subpath(raw_to, opts.absolute_names) else {
                        return Err(1);
                    };
                    if ct == b"." || ct.is_empty() {
                        return Err(1);
                    }
                    let fs = if opts.absolute_names && ct.starts_with(b"/") {
                        ct.clone()
                    } else if dest_root == b"." {
                        ct.clone()
                    } else {
                        join_path(dest_root, &ct)
                    };
                    (ct, fs)
                };
                if !src_fs.is_empty() && !dst_fs.is_empty() {
                    let renamed = if !opts.absolute_names
                        || (!src_rel.starts_with(b"/") && !dst_rel.starts_with(b"/"))
                    {
                        match (
                            open_inc_parent_nofollow(sys, dest_root, &src_rel, false),
                            open_inc_parent_nofollow(sys, dest_root, &dst_rel, true),
                        ) {
                            (Ok((sfd, _, sleaf)), Ok((dfd, _, dleaf))) => {
                                let ok = sys.rename_at(sfd, &sleaf, dfd, &dleaf).is_ok();
                                let _ = sys.close_fd(sfd);
                                let _ = sys.close_fd(dfd);
                                ok
                            }
                            (Err(38), _) | (_, Err(38)) => {
                                if let Some(sl) = dst_fs.iter().rposition(|&b| b == b'/') {
                                    let parent = &dst_fs[..sl];
                                    if !parent.is_empty() {
                                        let _ = sys.mkdir(parent, 0o755);
                                    }
                                }
                                sys.rename_noreplace(&src_fs, &dst_fs, false).is_ok()
                            }
                            (Ok((sfd, _, _)), Err(_)) => {
                                let _ = sys.close_fd(sfd);
                                false
                            }
                            (Err(_), Ok((dfd, _, _))) => {
                                let _ = sys.close_fd(dfd);
                                false
                            }
                            (Err(_), Err(_)) => false,
                        }
                    } else {
                        if let Some(sl) = dst_fs.iter().rposition(|&b| b == b'/') {
                            let parent = &dst_fs[..sl];
                            if !parent.is_empty() {
                                let _ = sys.mkdir(parent, 0o755);
                            }
                        }
                        sys.rename_noreplace(&src_fs, &dst_fs, false).is_ok()
                    };
                    if renamed {
                        rename_deferred_prefix(deferred_dirs, &src_fs, &dst_fs);
                    }
                }
                i += 2;
            }
            _ => i += 1,
        }
    }
    if let Some(tp) = temp_dir_fs {
        let _ = sys.rmdir(&tp);
    }

    // 2. Scan target directory on disk and purge unlisted / mismatched entries
    let Ok(disk_entries) = sys.read_dir(dir_fs) else {
        return Ok(());
    };
    let mut ynd_map: BTreeMap<Vec<u8>, u8> = BTreeMap::new();
    for (code, name) in entries {
        if matches!(code, b'Y' | b'N' | b'D') {
            ynd_map.insert(name, code);
        }
    }

    let clean_dir_arch = dir_arch_name.strip_suffix(b"/").unwrap_or(dir_arch_name);
    let mut sorted_disk: Vec<Vec<u8>> = disk_entries
        .into_iter()
        .map(|(n, _)| n)
        .filter(|n| n != b"." && n != b"..")
        .collect();
    sorted_disk.sort();

    let mut seen_deleted: BTreeSet<Vec<u8>> = BTreeSet::new();
    for child in sorted_disk {
        if !seen_deleted.insert(child.clone()) {
            continue;
        }
        let cfs = join_path(dir_fs, &child);
        let Ok(st) = sys.stat(&cfs, false) else {
            continue;
        };
        let child_is_dir = is_dir_stat(&st);
        let should_delete = match ynd_map.get(&child) {
            None => true,
            Some(&b'D') => !child_is_dir,
            Some(&b'Y') => child_is_dir,
            Some(_) => false,
        };
        if should_delete {
            if opts.verbose > 0 {
                let disp = if clean_dir_arch.is_empty() || clean_dir_arch == b"." {
                    if dir_arch_name.starts_with(b"./") {
                        join_path(b".", &child)
                    } else {
                        child.clone()
                    }
                } else {
                    join_path(clean_dir_arch, &child)
                };
                let line = format!(
                    "{}: Deleting '{}'\n",
                    String::from_utf8_lossy(prog),
                    String::from_utf8_lossy(&disp)
                );
                tar_write_stdout(sys, prog, line.as_bytes())?;
            }
            remove_any_recursive(sys, &cfs);
            prune_deferred_prefix(deferred_dirs, &cfs);
        }
    }
    Ok(())
}
