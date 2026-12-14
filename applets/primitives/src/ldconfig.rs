// SPDX-License-Identifier: GPL-3.0-or-later
//! glibc new-format cache for native, little-endian ELF64 libraries.
use super::{options, ports::copy_common::join_path, write_fd};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    vec,
    vec::Vec,
};
use core::cmp::Ordering;
use elf::{abi::*, endian::EndianParse, file::Class};
use rustbox_core::{byte_io::read_u32_le as u32le, fnmatch_glob::fnmatch_noflags};
use rustbox_sys::primitives::{Access, Files, Job, Sys, read_limited};

type Result<T = ()> = core::result::Result<T, String>;
const MAGIC: &[u8] = b"glibc-ld.so.cache1.1";
const LIMIT: usize = 16 << 20;
const BAD: &str = "invalid or unsupported ld.so.cache";
#[cfg(target_arch = "aarch64")]
const ABI: (u16, u32, &str) = (EM_AARCH64, 0xa03, "AArch64");
#[cfg(target_arch = "x86_64")]
const ABI: (u16, u32, &str) = (EM_X86_64, 0x303, "x86-64");
fn err(n: i32) -> String {
    format!("ldconfig: Linux errno {n}")
}
fn valid(s: &[u8]) -> bool {
    s.len() <= 255
        && (s.starts_with(b"lib") || s.starts_with(b"ld-"))
        && s.windows(3).any(|s| s == b".so")
        && s.iter().all(|c| c.is_ascii_graphic() && *c != b'/')
}
fn soname(data: &[u8]) -> Option<&[u8]> {
    let file = elf_core::read_elf(data).ok()?;
    let h = &file.ehdr;
    if h.class != Class::ELF64
        || h.e_type != ET_DYN
        || h.e_machine != ABI.0
        || !h.endianness.is_little()
    {
        return None;
    }
    let (mut base, mut len, mut off) = (None, None, None);
    for d in file.dynamic().ok()?? {
        match d.d_tag {
            DT_NULL => break,
            DT_STRTAB => base = Some(d.d_val()),
            DT_STRSZ => len = Some(d.d_val() as usize),
            DT_SONAME => off = Some(d.d_val() as usize),
            _ => (),
        }
    }
    let addr = base?;
    for ph in file.segments()? {
        if ph.p_type == PT_LOAD && ph.p_vaddr <= addr && addr - ph.p_vaddr < ph.p_filesz {
            let table = file
                .segment_data(&ph)
                .ok()?
                .get((addr - ph.p_vaddr) as usize..)?
                .get(..len?)?;
            let tail = table.get(off?..)?;
            let name = &tail[..tail.iter().position(|c| *c == 0)?];
            return valid(name).then_some(name);
        }
    }
    None
}
// glibc loader order treats runs of digits numerically and above non-digits.
fn compare(mut a: &[u8], mut b: &[u8]) -> Ordering {
    fn component<'a>(s: &mut &'a [u8]) -> &'a [u8] {
        let (n, rest) = s.split_at(s.iter().take_while(|c| c.is_ascii_digit()).count());
        *s = rest;
        &n[n.iter().take_while(|&&c| c == b'0').count()..]
    }
    while let (Some(x), Some(y)) = (a.first(), b.first()) {
        let digits = x.is_ascii_digit();
        let ord = if digits != y.is_ascii_digit() {
            digits.cmp(&y.is_ascii_digit())
        } else if digits {
            let (u, v) = (component(&mut a), component(&mut b));
            u.len().cmp(&v.len()).then_with(|| u.cmp(v))
        } else {
            a = &a[1..];
            b = &b[1..];
            x.cmp(y)
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}
fn string(bytes: &[u8], start: usize, end: usize, offset: usize) -> Result<&[u8]> {
    let tail = bytes
        .get(start..end)
        .and_then(|s| s.get(offset.checked_sub(start)?..))
        .ok_or(BAD)?;
    let name = &tail[..tail.iter().take(4096).position(|&c| c == 0).ok_or(BAD)?];
    if name.is_empty() || name.iter().any(u8::is_ascii_control) {
        return Err(BAD.into());
    }
    Ok(name)
}
// The cache reader and writer share this exact release-MIR checked layout.
fn cache_position(index: u32) -> usize {
    48 + 24 * index as usize
}
fn inspect(bytes: &[u8], print: bool) -> Result {
    if bytes.len() < 48
        || bytes.len() > LIMIT
        || !bytes.starts_with(MAGIC)
        || !matches!(bytes[28], 0 | 2)
    {
        return Err(BAD.into());
    }
    let count = u32le(bytes, 20);
    let start = cache_position(count);
    let end = start + u32le(bytes, 24) as usize;
    if end > bytes.len() {
        return Err(BAD.into());
    }
    for index in 0..count {
        let i = cache_position(index);
        if u32le(bytes, i) != ABI.1 || bytes[i + 16..i + 24] != [0; 8] {
            return Err(BAD.into());
        }
        let get = |p| string(bytes, start, end, u32le(bytes, p) as usize);
        let (key, path) = (get(i + 4)?, get(i + 8)?);
        if !valid(key) || !path.starts_with(b"/") {
            return Err(BAD.into());
        }
        if print {
            write_fd(1, b"\t")?;
            write_fd(1, key)?;
            write_fd(1, format!(" (libc6,{}) => ", ABI.2).as_bytes())?;
            write_fd(1, path)?;
            write_fd(1, b"\n")?;
        }
    }
    Ok(())
}
fn config(
    sys: &Sys,
    path: &[u8],
    dirs: &mut Vec<Vec<u8>>,
    budget: &mut usize,
    depth: u8,
) -> Result {
    if depth > 8 || *budget == 0 {
        return Err("too many ld.so.conf includes".into());
    }
    *budget -= 1;
    let data = match sys.include_reader(path) {
        Err(2) if depth == 0 && path == b"/etc/ld.so.conf" => return Ok(()),
        reader => read_limited(reader.map_err(err)?, 65536).map_err(err)?,
    };
    for line in data.split(|&c| c == 10) {
        let line = line.split(|&c| c == b'#').next().unwrap().trim_ascii();
        if line.is_empty() {
            continue;
        }
        if let Some(p) = line
            .strip_prefix(b"include ")
            .or_else(|| line.strip_prefix(b"include\t"))
        {
            let p = p.trim_ascii();
            let i = p
                .iter()
                .rposition(|&c| c == b'/')
                .ok_or("expected absolute include")?;
            if !p.starts_with(b"/") || i == 0 {
                return Err("expected absolute include directory".into());
            }
            let dir = &p[..i];
            let mut files = match sys.include_files(dir) {
                Err(2) => continue,
                r => r.map_err(err)?,
            };
            files.sort_unstable();
            for (file, _) in files {
                if !file.starts_with(b".") && fnmatch_noflags(&p[i + 1..], &file) {
                    config(sys, &join_path(dir, &file), dirs, budget, depth + 1)?
                }
            }
        } else if line.starts_with(b"/") && dirs.len() < 256 {
            dirs.push(line.to_vec())
        } else {
            return Err("invalid or excessive ld.so.conf entries".into());
        }
    }
    Ok(())
}

fn exists(fs: &Files, p: &[u8]) -> Result<Option<u32>> {
    match fs.stat(p, false) {
        Ok(st) => Ok(Some(st.st_mode & 0o170000)),
        Err(2) => Ok(None),
        Err(n) => Err(err(n)),
    }
}

pub fn run(args: &[&[u8]]) -> Result {
    let opt = options(
        args,
        &[
            (b'p', b"print-cache"),
            (b'n', b""),
            (b'N', b""),
            (b'X', b""),
            (b'v', b"verbose"),
            (b'C', b""),
            (b'f', b""),
        ],
        false,
        b"Cf",
    )?;
    if opt.info(b"ldconfig [-nNXv] [-C CACHE] [-f CONF] [DIR...]\nldconfig -p [-C CACHE]\n")? {
        return Ok(());
    }
    let has = |c| opt.flags.contains(&c);
    let value = |c| opt.values.iter().rev().find(|v| v.0 == c).map(|v| v.1);
    let cache = value(b'C').unwrap_or(b"/etc/ld.so.cache");
    if has(b'p') {
        if !opt.operands.is_empty() {
            return Err("unexpected directory".into());
        }
        let data = rustbox_sys::stream::confine(&[cache])?.remove(0).open()?;
        return inspect(&read_limited(data, LIMIT).map_err(err)?, true);
    }
    let mut sys = Sys::confine(Access::Env)?;
    let write_cache = !has(b'n') && !has(b'N');
    let links = !has(b'X');
    let mut dirs = opt.operands.iter().map(|s| s.to_vec()).collect::<Vec<_>>();
    if !has(b'n') {
        config(
            &sys,
            value(b'f').unwrap_or(b"/etc/ld.so.conf"),
            &mut dirs,
            &mut 128,
            0,
        )?;
        dirs.extend([
            b"/lib64".to_vec(),
            b"/usr/lib64".to_vec(),
            b"/lib".to_vec(),
            b"/usr/lib".to_vec(),
        ])
    }
    let mut random = [0; 8];
    sys.random_bytes(&mut random).map_err(err)?;
    let suffix = format!(".ldconfig-{:016x}", u64::from_le_bytes(random));
    let mut fs = Files::new(&mut sys, Job::Extract)?;
    let mut seen = BTreeSet::new();
    let mut roots = Vec::new();
    for (i, dir) in dirs.iter().enumerate() {
        let dir = super::ports::copy_common::strip_trailing_slashes_slice(dir);
        if !dir.starts_with(b"/")
            || dir == b"/"
            || dir.split(|&c| c == 47).any(|p| matches!(p, b"." | b".."))
            || dir.iter().any(u8::is_ascii_control)
        {
            return Err("expected absolute library directory".into());
        }
        let st = match fs.stat(dir, true) {
            Err(2) if i >= opt.operands.len() => continue,
            r => r.map_err(err)?,
        };
        if st.st_mode & 0o170000 != 0o040000 {
            return Err("expected library directory".into());
        }
        if !seen.insert((st.st_dev, st.st_ino)) {
            continue;
        }
        if links {
            fs.output_tree(dir)?
        }
        roots.push(dir)
    }
    let outputs = if write_cache {
        vec![cache.to_vec()]
    } else {
        Vec::new()
    };
    fs.prepare(&roots, &outputs, suffix.as_bytes(), false, None)?;
    let old = write_cache && exists(&fs, cache)?.is_some();
    if old {
        let stat = fs.stat(cache, false).map_err(err)?;
        if stat.st_mode & 0o170000 != 0o100000 || stat.st_nlink != 1 || stat.st_size > LIMIT as i64
        {
            return Err(BAD.into());
        }
        if stat.st_size != 0 {
            inspect(&fs.regular_bytes(cache).map_err(err)?, false)?
        }
    }
    let mut entries = Vec::new();
    let mut updates = Vec::new();
    let mut size = 48;
    for dir in roots {
        let mut libs = BTreeMap::<Vec<u8>, Vec<u8>>::new();
        for (name, _) in fs.read_dir(dir).map_err(err)? {
            if !valid(&name) {
                continue;
            }
            let file = join_path(dir, &name);
            if exists(&fs, &file)? != Some(0o100000) {
                continue;
            }
            let data = fs.regular_bytes(&file).map_err(err)?;
            if let Some(key) = soname(&data) {
                let target = libs.entry(key.to_vec()).or_default();
                if name == key || target != key && compare(&name, target).is_gt() {
                    *target = name
                }
            }
        }
        for (key, name) in libs {
            let path = join_path(dir, &key);
            let mut actual = path.clone();
            if key != name {
                let kind = exists(&fs, &path)?;
                let current = kind == Some(0o120000) && fs.readlink(&path).map_err(err)? == name;
                if !current {
                    if !links {
                        actual = join_path(dir, &name)
                    } else if kind.is_none() || kind == Some(0o120000) {
                        updates.push((path, name, kind.is_none()))
                    } else {
                        return Err("conflicting SONAME file".into());
                    }
                }
            }
            size += 26 + key.len() + actual.len();
            if size > LIMIT {
                return Err("cache too large".into());
            }
            if has(b'v') {
                write_fd(1, &actual)?;
                write_fd(1, b"\n")?
            }
            entries.push((key, actual))
        }
    }
    entries.sort_by(|a, b| compare(&b.0, &a.0));
    let count = u32::try_from(entries.len()).map_err(|_| BAD)?;
    let mut data = vec![0; cache_position(count)];
    let len = data.len();
    data[..20].copy_from_slice(MAGIC);
    data[20..24].copy_from_slice(&count.to_le_bytes());
    data[24..28].copy_from_slice(&((size - len) as u32).to_le_bytes());
    data[28] = 2;
    for (i, (key, path)) in entries.iter().enumerate() {
        let p = cache_position(i as u32);
        data[p..p + 4].copy_from_slice(&ABI.1.to_le_bytes());
        for (pos, text) in [(p + 4, key), (p + 8, path)] {
            let offset = data.len() as u32;
            data[pos..pos + 4].copy_from_slice(&offset.to_le_bytes());
            data.extend(text);
            data.push(0);
        }
    }
    inspect(&data, false)?;
    let publish = |tmp: &[u8], dest: &[u8], new: bool, result: core::result::Result<(), i32>| {
        if let Err(e) = result.and_then(|_| fs.rename_noreplace(tmp, dest, new)) {
            let _ = fs.unlink(tmp);
            return Err(err(e));
        }
        Ok(())
    };
    for (path, name, new) in updates {
        let tmp = [path.as_slice(), suffix.as_bytes()].concat();
        fs.symlink(&name, &tmp).map_err(err)?;
        publish(&tmp, &path, new, Ok(()))?
    }
    if write_cache {
        let tmp = [cache, suffix.as_bytes()].concat();
        let fd = fs.open_create_mode(&tmp, 0o600, false, true).map_err(err)?;
        let result = fs
            .write_fd(fd, &data)
            .and(fs.close_fd(fd))
            .and_then(|_| fs.chmod_path(&tmp, 0o644));
        publish(&tmp, cache, !old, result)?
    }
    Ok(())
}
