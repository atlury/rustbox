// SPDX-License-Identifier: GPL-3.0-or-later
//! Local synchronisation and an explicit external rsync daemon transport.
// Every file is staged under an exclusive sibling name before publication.
use super::*;
use crate::ports::copy_common::{check_same_file, join_path, strip_trailing_slashes_slice};
use alloc::vec::Vec;
use rustbox_core::digest::Sha256;
use rustbox_sys::primitives::{FileStat, Files, Job};

const TYPE: u32 = 0o170000;
const REG: u32 = 0o100000;
const DIR: u32 = 0o040000;
const LINK: u32 = 0o120000;
fn errno(e: i32) -> String {
    format!("rsync: Linux errno {e}")
}
fn existing(fs: &Files, path: &[u8]) -> Result<Option<FileStat>, String> {
    match fs.stat(path, false) {
        Ok(st) => Ok(Some(st)),
        Err(2) => Ok(None),
        Err(e) => Err(errno(e)),
    }
}
fn mtime(st: &FileStat) -> (i64, i64) {
    (st.st_mtime, st.st_mtime_nsec)
}
// Extract confinement intentionally forbids truncation, so the regular cp
// replacement path is unsuitable. Open a new file and share this bounded
// reader for transfers and checksums.
fn scan(
    fs: &Files,
    path: &[u8],
    expected: &FileStat,
    mut accept: impl FnMut(&[u8]) -> Result<(), i32>,
) -> Result<(), String> {
    let fd = fs.open_file_read(path).map_err(errno)?;
    let result = (|| {
        if !check_same_file(&fs.fstat_fd(fd).map_err(errno)?, expected) {
            return Err("changed file identity".into());
        }
        let mut buf = [0; 16384];
        let mut left = expected.st_size;
        while left > 0 {
            match fs.read_fd(fd, &mut buf) {
                Ok(0) => return Err("short transfer".into()),
                Ok(n) if n as i64 <= left => {
                    accept(&buf[..n]).map_err(errno)?;
                    left -= n as i64
                }
                Ok(_) => return Err("source grew".into()),
                Err(4) => continue,
                Err(e) => return Err(errno(e)),
            }
        }
        Ok(())
    })();
    result.and(fs.close_fd(fd).map_err(errno))
}
fn digest(fs: &Files, path: &[u8], expected: &FileStat) -> Result<[u8; 32], String> {
    let mut hash = Sha256::new();
    scan(fs, path, expected, |data| {
        hash.update_mut(data);
        Ok(())
    })?;
    Ok(hash.finalize())
}

fn absolute(fs: &Files, raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.is_empty() || raw.contains(&b':') {
        return Err("expected a local path".into());
    }
    let mut out = if raw.starts_with(b"/") {
        b"/".to_vec()
    } else {
        fs.paths().cwd().map_err(errno)?
    };
    for leaf in raw
        .split(|&b| b == b'/')
        .filter(|part| !part.is_empty() && *part != b".")
    {
        if leaf == b".." {
            return Err("parent traversal unsupported".into());
        }
        out = join_path(&out, leaf);
        if existing(fs, &out)?.is_some_and(|s| s.st_mode & TYPE == LINK) {
            return Err("symlink in root operand".into());
        }
    }
    Ok(out)
}

// Daemon URLs carry no shell command. Only allow a named module and literal
// paths. Both operands follow "--" and no switches are forwarded verbatim.
fn daemon(flags: &[u8], operands: &[&[u8]]) -> Result<(), String> {
    let [src, dst] = operands else {
        return Err("daemon transfer requires one source and destination".into());
    };
    let (url, local) = match (src.strip_prefix(b"rsync://"), dst.strip_prefix(b"rsync://")) {
        (Some(url), None) => (url, *dst),
        (None, Some(url)) => (url, *src),
        _ => return Err("expected one rsync://HOST[:PORT]/MODULE/PATH".into()),
    };
    let url = core::str::from_utf8(url).map_err(|_| "invalid daemon URL")?;
    let (authority, path) = url.split_once('/').ok_or("missing module")?;
    let host = if let Some((host, port)) = authority.split_once(':') {
        if !port.bytes().all(|b| b.is_ascii_digit())
            || system::positive(port.as_bytes())? > u16::MAX as u32
        {
            return Err("invalid port".into());
        }
        host
    } else {
        authority
    };
    let valid = |b: u8| b.is_ascii_alphanumeric() || b"-_.".contains(&b);
    if !host
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        || !host.bytes().all(valid)
        || !path
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || !path.bytes().all(|c| valid(c) || c == b'/')
        || path.split('/').any(|s| s == "..")
        || local.is_empty()
        || local.contains(&b':')
        || local.split(|&b| b == b'/').any(|s| s == b"..")
    {
        return Err("expected literal daemon and local paths".into());
    }
    let mut switches = Vec::new();
    for &opt in b"rutpnivlcHO" {
        if flags.contains(&opt) {
            switches.push([b'-', opt])
        }
    }
    let mut args: Vec<&[u8]> = alloc::vec![b"rsync", b"--safe-links", b"--no-motd"];
    args.extend(switches.iter().map(|s| s.as_slice()));
    args.extend_from_slice(&[b"--", src, dst]);
    linux::rsync_daemon(&args)
}
fn inside(path: &[u8], root: &[u8]) -> bool {
    path == root || root == b"/" || path.strip_prefix(root).is_some_and(|v| v.starts_with(b"/"))
}
fn wants_directory(name: &[u8]) -> bool {
    name.ends_with(b"/") || strip_trailing_slashes_slice(name).ends_with(b"/.") || name == b"."
}

pub(super) fn run(mut sys: Sys, args: &[&[u8]]) -> Result<(), String> {
    let mut p = options(
        args,
        &[
            (b'a', b"archive"),
            (b'r', b"recursive"),
            (b'u', b"update"),
            (b't', b"times"),
            (b'p', b"perms"),
            (b'n', b"dry-run"),
            (b'i', b"itemize-changes"),
            (b'v', b"verbose"),
            (b'l', b"links"),
            (b'c', b"checksum"),
            (b'H', b"hard-links"),
            (b'O', b"omit-dir-times"),
            (128, b"provider"),
        ],
        false,
        b"",
    )?;
    if p.info(
        b"rsync [-arutpnivlcHO] SOURCE... DEST\n\
        Archive preserves ordinary modes, times and safe relative links.\n\
        Source directories ending in / merge their contents. Duplicate files are rejected.\n\
        --provider uses /usr/libexec/rsync with one rsync://HOST[:PORT]/MODULE/PATH and one local path.\n",
    )? {
        return Ok(());
    }
    if p.flags.contains(&b'a') {
        p.flags.extend(b"rtpl")
    }
    if p.flags.contains(&128) {
        if !args
            .iter()
            .take_while(|s| **s != b"--")
            .any(|s| *s == b"--provider")
        {
            return Err("spell --provider explicitly".into());
        }
        return daemon(&p.flags, &p.operands);
    }
    let Some((dst, srcs)) = p.operands.split_last() else {
        return Err("expected local paths".into());
    };
    if srcs.is_empty() {
        return Err("missing destination".into());
    }
    let mut random = [0; 8];
    sys.random_bytes(&mut random).map_err(errno)?;
    let suffix = format!(".rsync-{:016x}", u64::from_le_bytes(random));
    let mut fs = Files::new(&mut sys, Job::Extract)?;
    let root = absolute(&fs, dst)?;
    let dst_stat = existing(&fs, &root)?;
    let multi = srcs.len() > 1;
    let dest_dir = dst_stat.is_some_and(|s| s.st_mode & TYPE == DIR);
    if multi && dst_stat.is_some() && !dest_dir {
        return Err("expected destination directory".into());
    }
    let mut mapped = Vec::new();
    let mut named = Vec::new();
    let mut targets = Vec::with_capacity(srcs.len());
    for &src in srcs {
        let source = absolute(&fs, src)?;
        let dir = fs.stat(&source, false).map_err(errno)?.st_mode & TYPE == DIR;
        let contents = wants_directory(src);
        if dir && !p.flags.contains(&b'r') {
            return Err("directory requires -r".into());
        }
        if contents && !dir {
            return Err("source is not a directory".into());
        }
        if wants_directory(dst) && !dir && !dest_dir && !multi {
            return Err("expected destination directory".into());
        }
        if (multi || dest_dir) && !contents {
            targets.push(join_path(&root, leaf(&source)));
            named.push(source);
        } else {
            targets.push(root.clone());
            mapped.push(source);
        }
    }
    let inputs = mapped
        .iter()
        .chain(&named)
        .map(Vec::as_slice)
        .collect::<Vec<_>>();
    if targets
        .iter()
        .any(|d| inputs.iter().any(|s| inside(s, d) || inside(d, s)))
    {
        return Err("overlapping paths".into());
    }
    let create = multi && dst_stat.is_none();
    targets.sort_unstable();
    targets.dedup();
    fs.prepare(
        &inputs,
        if create || !mapped.is_empty() {
            core::slice::from_ref(&root)
        } else {
            &targets
        },
        suffix.as_bytes(),
        false,
        None,
    )?;
    let mut job = Sync {
        flags: &p.flags,
        suffix: suffix.as_bytes(),
        mask: fs.get_umask(),
        links: Default::default(),
        checking: multi,
    };
    // For a merge, validate all colliding names, types and links before
    // writing. Walk again rather than retaining every path in the tree.
    loop {
        if mapped.is_empty() {
            if create && !job.checking && !p.flags.contains(&b'n') {
                fs.mkdir(&root, 0o777 & !job.mask).map_err(errno)?
            }
            job.children(&mut fs, &[], &named, &root, 0)?;
        } else {
            job.visit(&mut fs, &mapped, &named, &root, 0)?;
        }
        if !job.checking {
            return Ok(());
        }
        job.checking = false;
    }
}
fn leaf(path: &[u8]) -> &[u8] {
    path.rsplit(|&b| b == b'/').next().unwrap_or_default()
}
struct Sync<'a> {
    flags: &'a [u8],
    suffix: &'a [u8],
    mask: u32,
    checking: bool,
    links: alloc::collections::BTreeMap<(u64, u64), (Vec<u8>, Option<FileStat>)>,
}
impl Sync<'_> {
    // Group by byte-preserving destination name. The source index breaks
    // ties, so merged directories inherit metadata from the first source.
    fn children(
        &mut self,
        fs: &mut Files,
        dirs: &[Vec<u8>],
        named: &[Vec<u8>],
        dest: &[u8],
        depth: usize,
    ) -> Result<(), String> {
        let mut names = Vec::new();
        for (i, dir) in dirs.iter().enumerate() {
            names.extend(
                fs.read_dir(dir)
                    .map_err(errno)?
                    .into_iter()
                    .map(|(name, _)| (name, i)),
            );
        }
        for (i, path) in named.iter().enumerate() {
            names.push((leaf(path).to_vec(), dirs.len() + i))
        }
        names.sort_unstable();
        let mut children = Vec::new();
        for group in names.chunk_by(|a, b| a.0 == b.0) {
            children.clear();
            for (name, i) in group {
                children.push(if let Some(parent) = dirs.get(*i) {
                    join_path(parent, name)
                } else {
                    named[*i - dirs.len()].clone()
                })
            }
            self.visit(fs, &children, &[], &join_path(dest, &group[0].0), depth + 1)?
        }
        Ok(())
    }
    fn visit(
        &mut self,
        fs: &mut Files,
        sources: &[Vec<u8>],
        named: &[Vec<u8>],
        dest: &[u8],
        depth: usize,
    ) -> Result<(), String> {
        if depth > 96 {
            return Err("directory nesting too deep".into());
        }
        let src = &sources[0];
        let has = |k| self.flags.contains(&k);
        let s = fs.stat(src, false).map_err(errno)?;
        let d = existing(fs, dest)?;
        let typ = s.st_mode & TYPE;
        for other in &sources[1..] {
            if typ != DIR || fs.stat(other, false).map_err(errno)?.st_mode & TYPE != DIR {
                return Err("multiple sources for a non-directory".into());
            }
        }
        let times = has(b't') && !(typ == DIR && has(b'O'));
        let group = has(b'H') && typ == REG && s.st_nlink > 1;
        let key = (s.st_dev, s.st_ino);
        let leader = self.links.get(&key);
        let remember = group && leader.is_none();
        if let Some(ref old) = d {
            if check_same_file(&s, old) {
                return Ok(());
            }
            if old.st_mode & TYPE != typ {
                return Err("refusing destination type change".into());
            }
            if has(b'u') && typ == REG && mtime(old) > mtime(&s) {
                return Ok(());
            }
        }
        if self.checking && typ == REG {
            return Ok(());
        }
        let mut link = Vec::new();
        let changed = match typ {
            DIR => d.is_none(),
            REG if let Some((_, inode)) = leader => inode
                .as_ref()
                .is_none_or(|first| d.is_none_or(|old| !check_same_file(&old, first))),
            REG => match d {
                Some(old) if s.st_size == old.st_size => {
                    if has(b'c') {
                        digest(fs, src, &s)? != digest(fs, dest, &old)?
                    } else {
                        mtime(&s) != mtime(&old)
                    }
                }
                _ => true,
            },
            LINK if has(b'l') => {
                link = fs.readlink(src).map_err(errno)?;
                if link.starts_with(b"/") || link.split(|&b| b == b'/').any(|s| s == b"..") {
                    return Err("link escapes source subtree".into());
                }
                d.is_none() || link != fs.readlink(dest).map_err(errno)?
            }
            _ => return Err("special file or disabled symlink".into()),
        };
        if self.checking {
            if typ == DIR {
                self.children(fs, sources, named, dest, depth)?
            }
            return Ok(());
        }
        let mode = if has(b'p') {
            s.st_mode
        } else if let Some(old) = d {
            old.st_mode
        } else {
            s.st_mode & !self.mask
        } & 0o777;
        let attrs = typ != LINK
            && d.is_some_and(|old| {
                old.st_mode & 0o777 != mode || times && mtime(&old) != mtime(&s)
            });
        let dry = has(b'n');
        if (changed || attrs) && (has(b'i') || has(b'v')) {
            if has(b'i') {
                let mut marks = *b"........... ";
                marks[0] = if !changed {
                    b'.'
                } else if leader.is_some() {
                    b'h'
                } else if typ == REG {
                    b'>'
                } else {
                    b'c'
                };
                marks[1] = match typ {
                    DIR => b'd',
                    LINK => b'L',
                    _ => b'f',
                };
                if let Some(old) = d {
                    if typ == LINK || (has(b'c') && changed && s.st_size == old.st_size) {
                        marks[2] = b'c'
                    }
                    if typ == REG && s.st_size != old.st_size {
                        marks[3] = b's'
                    }
                    if typ != LINK && mtime(&old) != mtime(&s) {
                        marks[4] = if times { b't' } else { b'T' }
                    }
                    if typ != LINK && old.st_mode & 0o777 != mode {
                        marks[5] = b'p'
                    }
                } else {
                    marks[2..11].fill(b'+')
                }
                write_fd(1, &marks)?;
            }
            write_fd(1, dest)?;
            write_fd(1, b"\n")?
        }
        let meta = |fs: &Files, path: &[u8]| -> Result<(), String> {
            if times {
                fs.utimensat_path(None, Some(path), Some([(0, 1073741822), mtime(&s)]), true)
                    .map_err(errno)?
            }
            if typ != DIR || d.is_none_or(|old| old.st_mode & 0o777 != mode) {
                fs.chmod_path(path, mode).map_err(errno)?;
            }
            Ok(())
        };
        if typ == DIR {
            if !dry && d.is_none() {
                fs.mkdir(dest, 0o700).map_err(errno)?
            }
            self.children(fs, sources, named, dest, depth)?;
            if !dry && (changed || attrs || times) {
                meta(fs, dest)?
            }
        } else if !dry && (changed || attrs) {
            let tmp = [dest, self.suffix].concat();
            if let Some((first, _)) = leader {
                fs.linkat_follow(first, &tmp, false).map_err(errno)?;
            } else if typ == REG {
                let fd = fs
                    .open_create_mode(&tmp, 0o600, false, true)
                    .map_err(errno)?;
                let result = scan(fs, src, &s, |data| fs.write_fd(fd, data));
                if let Err(e) = result.and(fs.close_fd(fd).map_err(errno)) {
                    let _ = fs.unlink(&tmp);
                    return Err(e);
                }
            } else {
                fs.symlink(&link, &tmp).map_err(errno)?;
            }
            let publish = || -> Result<(), String> {
                if typ == REG {
                    let fresh = fs.stat(src, false).map_err(errno)?;
                    if !check_same_file(&s, &fresh)
                        || s.st_size != fresh.st_size
                        || mtime(&s) != mtime(&fresh)
                    {
                        return Err("source changed during transfer".into());
                    }
                    if let Some((_, Some(inode))) = leader {
                        let linked = fs.stat(&tmp, false).map_err(errno)?;
                        if !check_same_file(&linked, inode)
                            || linked.st_size != inode.st_size
                            || mtime(&linked) != mtime(inode)
                        {
                            return Err("hard link target changed".into());
                        }
                    } else {
                        meta(fs, &tmp)?;
                    }
                }
                fs.rename_noreplace(&tmp, dest, d.is_none()).map_err(errno)
            };
            if let Err(e) = publish() {
                let _ = fs.unlink(&tmp);
                return Err(e);
            }
        }
        if remember {
            // In a dry run a staged file has no inode yet. Any other
            // member of this group would need linking to it.
            let first = if dry && (changed || attrs) {
                None
            } else {
                let first = fs.stat(dest, false).map_err(errno)?;
                if first.st_mode & TYPE != REG {
                    return Err("expected regular hard link target".into());
                }
                Some(first)
            };
            self.links.insert(key, (dest.to_vec(), first));
        }
        Ok(())
    }
}
