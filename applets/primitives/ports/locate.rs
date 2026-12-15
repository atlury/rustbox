// SPDX-License-Identifier: GPL-3.0-or-later
//! GNU LOCATE02 only. Each record stores the change in shared prefix length
//! relative to the preceding record, then a NUL-terminated byte suffix.
use super::findutils::Input;
use alloc::{borrow::Cow, format, string::String, vec::Vec};
use rustbox_core::{fnmatch_glob::fnmatch_noflags, fxhash::FxSet};
use rustbox_sedes::compat::{RegexSyntax, compile_regex_icase};
use rustbox_sys::{
    primitives::{Access, Sys},
    rewrite, stream, write_fd,
};

const MAGIC: &[u8] = b"\0LOCATE02\0";
const DEFAULT: &[u8] = b"/var/lib/locatedb";
const INVALID: &str = "locate: malformed LOCATE02 database";

fn next(input: &mut Input) -> Result<u8, String> {
    input.byte()?.ok_or_else(|| INVALID.into())
}
fn record(input: &mut Input, path: &mut Vec<u8>, prefix: &mut usize) -> Result<bool, String> {
    let Some(tag) = input.byte()? else {
        return Ok(false);
    };
    let delta = if tag == 128 {
        i16::from_be_bytes([next(input)?, next(input)?])
    } else {
        tag as i8 as i16
    };
    *prefix = prefix
        .checked_add_signed(delta as isize)
        .filter(|&p| p <= path.len())
        .ok_or(INVALID)?;
    path.truncate(*prefix);
    loop {
        let c = next(input)?;
        if c == 0 {
            break;
        }
        if path.len() >= 4095 {
            return Err("locate: pathname exceeds Linux limit".into());
        }
        path.push(c);
    }
    if path.is_empty() {
        return Err(INVALID.into());
    }
    Ok(true)
}

pub(super) fn locate(args: &[&[u8]]) -> Result<(), String> {
    let opts = crate::options(
        args,
        &[
            (b'd', b"database"),
            (b'l', b"limit"),
            (b'0', b"null"),
            (b'i', b"ignore-case"),
            (b'b', b"basename"),
            (b'A', b"all"),
            (b'e', b"existing"),
            (b'c', b"count"),
            (b'r', b"regex"),
        ],
        false,
        b"dl",
    )?;
    if opts.info(b"locate [-0Abeicr] [-l COUNT] [-d LOCATE02_DB] PATTERN...\n")? {
        return Ok(());
    }
    if opts.operands.is_empty() {
        return Err("locate: missing pattern".into());
    }
    let env = Sys::confine(Access::NamedInputs)?.env_var(b"LOCATE_PATH");
    let mut db = env.as_deref().unwrap_or(DEFAULT);
    let mut limit = usize::MAX;
    for (k, v) in opts.values {
        if k == b'd' {
            db = v;
        } else {
            limit = core::str::from_utf8(v)
                .ok()
                .and_then(|n| n.parse().ok())
                .ok_or("locate: invalid limit")?;
        }
    }
    let flag = |c| opts.flags.contains(&c);
    let all = flag(b'A');
    let basename = flag(b'b');
    let existing = flag(b'e');
    let count_only = flag(b'c');
    let null = flag(b'0');
    let fold = flag(b'i') && !flag(b'r');
    let mut folded = Vec::new();
    let mut patterns = Vec::new();
    for p in opts.operands {
        let regex = if flag(b'r') {
            Some(
                compile_regex_icase(p, RegexSyntax::GnuDefault, flag(b'i'))
                    .map_err(|_| "locate: invalid regular expression")?,
            )
        } else {
            None
        };
        let glob = p.iter().any(|b| b"*?[".contains(b));
        let key = if fold { Cow::Owned(p.to_ascii_lowercase()) } else { Cow::Borrowed(p) };
        patterns.push((key, glob, regex));
    }
    // Open only the named databases before parsing. -e also needs metadata.
    let databases = db.split(|&b| b == b':').map(|name| {
        stream::Operand::explicit(if name.is_empty() { DEFAULT } else { name }).open()
    }).collect::<Vec<_>>();
    let sys = Sys::confine(if existing { Access::Metadata } else { Access::Output })?;
    let mut count = 0;
    for reader in databases {
        if count == limit {
            break;
        }
        let mut input = Input::from_reader(reader?);
        for &c in MAGIC {
            if next(&mut input)? != c {
                return Err("locate: expected GNU LOCATE02".into());
            }
        }
        let (mut path, mut prefix) = (Vec::new(), 0);
        while count < limit && record(&mut input, &mut path, &mut prefix)? {
            let subject = if basename {
                path.rsplit(|&c| c == b'/').next().unwrap_or_default()
            } else {
                &path
            };
            let text = if fold {
                folded.clear();
                folded.extend_from_slice(subject);
                folded.make_ascii_lowercase();
                &folded[..]
            } else {
                subject
            };
            let mut matched = all;
            for (p, glob, regex) in &patterns {
                matched = if let Some(re) = regex {
                    re.has_match(subject)
                } else if *glob {
                    fnmatch_noflags(p, text)
                } else {
                    text.starts_with(p) || rustbox_sedes::bytes::find(text, p).is_some()
                };
                if matched != all {
                    break;
                }
            }
            if !matched || existing && sys.stat(&path, true).is_err() {
                continue;
            }
            count += 1;
            if !count_only {
                path.push(if null { 0 } else { b'\n' });
                write_fd(1, &path)?;
                path.pop();
            }
        }
    }
    if count_only {
        write_fd(1, format!("{count}\n").as_bytes())?;
    }
    if count == 0 {
        stream::exit(1)
    }
    Ok(())
}

pub(super) fn updatedb(args: &[&[u8]]) -> Result<(), String> {
    let opts = crate::options(
        args,
        &[(b'U', b"localpaths"), (b'o', b"output"), (b'e', b"prunepaths")],
        false,
        b"Uoe",
    )?;
    if opts.info(b"updatedb -U ROOT [-o DB] [--prunepaths='DIR ...']\n")? {
        return Ok(());
    }
    let mut output = DEFAULT;
    let mut roots = opts.operands;
    let mut prune = Vec::new();
    for (k, v) in opts.values {
        match k {
            b'o' => output = v,
            b'e' => prune.extend(v.split(u8::is_ascii_whitespace).filter(|p| !p.is_empty())),
            _ => roots.extend(v.split(u8::is_ascii_whitespace).filter(|p| !p.is_empty())),
        }
    }
    if roots.is_empty() || roots.iter().any(|r| !r.starts_with(b"/")) {
        return Err("updatedb: specify absolute local roots with -U".into());
    }
    let mut sys = Sys::confine(Access::Search)?;
    let roots: Vec<_> = roots
        .iter()
        .map(|p| p[..p.iter().rposition(|&c| c != b'/').map_or(1, |i| i + 1)].to_vec())
        .collect();
    sys.start_search(&roots, false, true)?;
    let root_set: FxSet<Vec<u8>> = roots.iter().cloned().collect();
    let mut seen = root_set.clone();
    let mut pending: Vec<Vec<u8>> = root_set.iter().cloned().collect();
    let mut paths: Vec<Vec<u8>> = Vec::new();
    let mut total_path_bytes = 0usize;
    while let Some(path) = pending.pop() {
        if prune.contains(&path.as_slice()) || path == output {
            continue;
        }
        if path.len() >= 4096 {
            return Err("updatedb: pathname exceeds Linux limit".into());
        }
        let is_root = root_set.contains(&path);
        let meta = match sys.stat(&path, false) {
            Ok(m) => m,
            Err(e) if !is_root && matches!(e, 1 | 2 | 13 | 20 | 40) => continue,
            Err(e) => return Err(format!("updatedb: stat failed ({e})")),
        };
        if meta.st_mode & 0o170000 == 0o040000 {
            match sys.search_entries(&path) {
                Ok(entries) => {
                    for (name, _) in entries {
                        let mut child = path.clone();
                        if path != b"/" {
                            child.push(b'/');
                        }
                        child.extend_from_slice(&name);
                        if seen.insert(child.clone()) {
                            pending.push(child);
                        }
                    }
                }
                Err(e) if !is_root && matches!(e, 1 | 2 | 13 | 20 | 40) => {}
                Err(e) => return Err(format!("updatedb: directory read failed ({e})")),
            }
        }
        total_path_bytes = total_path_bytes.saturating_add(path.len() + 2);
        if total_path_bytes > 256 << 20 {
            return Err("updatedb: index exceeds 128 MiB".into());
        }
        paths.push(path);
    }
    drop(seen);
    paths.sort_unstable();
    let (mut previous, mut prefix) = (Vec::new(), 0i16);
    let mut index = MAGIC.to_vec();
    for path in paths {
        let common = previous.iter().zip(&path).take_while(|(a, b)| a == b).count();
        let delta = common as i16 - prefix;
        if (-127..=127).contains(&delta) {
            index.push(delta as u8);
        } else {
            index.push(128);
            index.extend_from_slice(&delta.to_be_bytes());
        }
        index.extend_from_slice(&path[common..]);
        index.push(0);
        if index.len() > 128 << 20 {
            return Err("updatedb: index exceeds 128 MiB".into());
        }
        prefix = common as i16;
        previous = path;
    }
    rewrite::private_index(output, MAGIC, &index)
}
