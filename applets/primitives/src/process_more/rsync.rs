// SPDX-License-Identifier: GPL-3.0-or-later
//! Local one-source synchronisation. No receiver protocol or deletion.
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
        ],
        false,
        b"",
    )?;
    if p.info(b"rsync [-arutpnivlc] SOURCE DEST\nLocal only. Archive preserves ordinary permissions, times and safe relative links.\n")?{return Ok(())}
    let [src, dst] = p.operands.as_slice() else {
        return Err("expected one local source and destination".into());
    };
    if p.flags.contains(&b'a') {
        p.flags.extend(b"rtpl")
    }
    let mut random = [0; 8];
    sys.random_bytes(&mut random).map_err(errno)?;
    let suffix = format!(".rsync-{:016x}", u64::from_le_bytes(random));
    let mut fs = Files::new(&mut sys, Job::Extract)?;
    let source = absolute(&fs, src)?;
    let mut target = absolute(&fs, dst)?;
    let s = fs.stat(&source, false).map_err(errno)?;
    let directory = s.st_mode & TYPE == DIR;
    if directory && !p.flags.contains(&b'r') {
        return Err("directory requires -r".into());
    }
    let wants_directory = |name: &[u8]| {
        name.ends_with(b"/") || strip_trailing_slashes_slice(name).ends_with(b"/.") || name == b"."
    };
    let contents = wants_directory(src);
    if contents && !directory {
        return Err("source is not a directory".into());
    }
    let dest_dir = existing(&fs, &target)?.is_some_and(|st| st.st_mode & TYPE == DIR);
    if wants_directory(dst) && !directory && !dest_dir {
        return Err("expected destination directory".into());
    }
    if dest_dir && !contents {
        target = join_path(
            &target,
            source
                .rsplit(|&b| b == b'/')
                .next()
                .ok_or("invalid source")?,
        )
    }
    let within = |a: &[u8], b: &[u8]| {
        a == b || a == b"/" || b.strip_prefix(a).is_some_and(|v| v.starts_with(b"/"))
    };
    if within(&source, &target) || within(&target, &source) {
        return Err("overlapping paths".into());
    }
    fs.prepare(
        &[&source],
        core::slice::from_ref(&target),
        suffix.as_bytes(),
        false,
        None,
    )?;
    let mut job = Sync {
        flags: &p.flags,
        suffix: suffix.as_bytes(),
        mask: fs.get_umask(),
    };
    job.visit(&mut fs, &source, &target, 0)
}

struct Sync<'a> {
    flags: &'a [u8],
    suffix: &'a [u8],
    mask: u32,
}
impl Sync<'_> {
    fn visit(
        &mut self,
        fs: &mut Files,
        src: &[u8],
        dest: &[u8],
        depth: usize,
    ) -> Result<(), String> {
        if depth > 96 {
            return Err("directory nesting too deep".into());
        }
        let has = |k| self.flags.contains(&k);
        let s = fs.stat(src, false).map_err(errno)?;
        let d = existing(fs, dest)?;
        let typ = s.st_mode & TYPE;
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
        let mut link = Vec::new();
        let changed = match typ {
            DIR => d.is_none(),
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
        let mode = if has(b'p') {
            s.st_mode
        } else if let Some(old) = d {
            old.st_mode
        } else {
            s.st_mode & !self.mask
        } & 0o777;
        let attrs = typ != LINK
            && d.is_some_and(|old| {
                old.st_mode & 0o777 != mode || has(b't') && mtime(&old) != mtime(&s)
            });
        let dry = has(b'n');
        if (changed || attrs) && (has(b'i') || has(b'v')) {
            if has(b'i') {
                let mut marks = *b"........... ";
                marks[0] = if !changed {
                    b'.'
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
                        marks[4] = if has(b't') { b't' } else { b'T' }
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
            if has(b't') {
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
            let mut names = fs.read_dir(src).map_err(errno)?;
            names.sort_unstable();
            for (name, _) in names {
                self.visit(
                    fs,
                    &join_path(src, &name),
                    &join_path(dest, &name),
                    depth + 1,
                )?
            }
            if !dry && (changed || attrs || has(b't')) {
                meta(fs, dest)?
            }
        } else if !dry && (changed || attrs) {
            let tmp = [dest, self.suffix].concat();
            if typ == REG {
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
                    meta(fs, &tmp)?;
                }
                fs.rename_noreplace(&tmp, dest, d.is_none()).map_err(errno)
            };
            if let Err(e) = publish() {
                let _ = fs.unlink(&tmp);
                return Err(e);
            }
        }
        Ok(())
    }
}
