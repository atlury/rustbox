// SPDX-License-Identifier: GPL-3.0-or-later
use super::{options, stream, write_fd};
use alloc::{format, string::String, vec::Vec};
use rustbox_sys::paths::Paths;
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CanMode {
    Existing,
    AllButLast,
    Missing,
}

fn pop_path_component(path: &mut Vec<u8>) {
    if path.len() <= 1 {
        return;
    }
    while path.len() > 1 && path[path.len() - 1] != b'/' {
        path.pop();
    }
    if path.len() > 1 && path[path.len() - 1] == b'/' {
        path.pop();
    }
}

fn push_path_component(path: &mut Vec<u8>, comp: &[u8]) {
    if path.len() > 1 || path.last() != Some(&b'/') {
        path.push(b'/');
    }
    path.extend_from_slice(comp);
}

fn suffix_requires_dir_check(end: &[u8]) -> bool {
    if end.is_empty() {
        return false;
    }
    let next = end.split(|&b| b == b'/').find(|c| !c.is_empty());
    matches!(next, None | Some(b".") | Some(b".."))
}

/// Shared gnulib-compatible `canonicalize_filename_mode` used by `readlink` and `realpath`.
pub(crate) fn canonicalize_path(
    fname: &[u8],
    mode: CanMode,
    nolinks: bool,
    sys: &Paths,
) -> Result<Vec<u8>, i32> {
    if fname.is_empty() {
        return Err(2);
    }
    let mut rname: Vec<u8> = if fname[0] == b'/' {
        b"/".to_vec()
    } else {
        let cwd = sys.cwd()?;
        if cwd.is_empty() { b"/".to_vec() } else { cwd }
    };

    let mut queue: Vec<u8> = fname.to_vec();
    let mut pos = 0usize;
    let mut num_links = 0usize;

    while pos < queue.len() {
        while pos < queue.len() && queue[pos] == b'/' {
            pos += 1;
        }
        if pos >= queue.len() {
            break;
        }
        let end = queue[pos..]
            .iter()
            .position(|&b| b == b'/')
            .map(|rel| pos + rel)
            .unwrap_or(queue.len());
        let comp = &queue[pos..end];
        let mut next_pos = end;
        while next_pos < queue.len() && queue[next_pos] == b'/' {
            next_pos += 1;
        }
        let has_more = next_pos < queue.len();
        let req_dir = suffix_requires_dir_check(&queue[end..]);
        pos = end;

        if comp == b"." {
            continue;
        }
        if comp == b".." {
            pop_path_component(&mut rname);
            continue;
        }

        push_path_component(&mut rname, comp);

        if nolinks {
            if mode == CanMode::Missing {
                continue;
            }
            if req_dir {
                match sys.pin(&rname, true).and_then(|f| f.metadata()) {
                    Ok(st) if (st.st_mode & 0o170000) == 0o040000 => {}
                    Ok(_) => return Err(20),
                    Err(e) => return Err(e),
                }
            } else if !has_more
                && let Err(e) = sys.pin(&rname, false)
                && !(e == 2 && mode == CanMode::AllButLast)
            {
                return Err(e);
            }
            continue;
        }

        match sys
            .pin(&rname, false)
            .and_then(|p| Ok((p.metadata()?.st_mode & 0o170000, p)))
        {
            Ok((0o120000, link)) => {
                num_links += 1;
                if num_links > 40 {
                    if mode == CanMode::Missing {
                        continue;
                    }
                    return Err(40);
                }
                let target = match link.target() {
                    Ok(t) => t,
                    Err(_) if mode == CanMode::Missing => continue,
                    Err(e) => return Err(e),
                };
                if target.is_empty() {
                    if mode == CanMode::Missing {
                        continue;
                    }
                    return Err(2);
                }
                if target[0] == b'/' {
                    rname = b"/".to_vec();
                } else {
                    pop_path_component(&mut rname);
                }
                let mut rebuilt = target;
                rebuilt.extend_from_slice(&queue[pos..]);
                queue = rebuilt;
                pos = 0;
            }
            Ok((0o040000, _)) => {}
            Ok(_) => {
                if mode != CanMode::Missing && req_dir {
                    return Err(20);
                }
            }
            Err(e) => {
                if mode == CanMode::Missing {
                    // CAN_MISSING ignores ENOENT/ENOTDIR/etc. and continues normalizing
                } else if mode == CanMode::AllButLast && e == 2 && !has_more {
                    // CAN_ALL_BUT_LAST tolerates a missing final component
                } else {
                    return Err(e);
                }
            }
        }
    }

    Ok(rname)
}
/// Test whether canonical `prefix` is a parent or match of canonical `path`.
/// Exact port of `src/realpath.c::path_prefix`.
fn path_prefix(prefix: &[u8], path: &[u8]) -> bool {
    if prefix.first() != Some(&b'/') || path.first() != Some(&b'/') {
        return false;
    }
    let p_rest = &prefix[1..];
    let path_rest = &path[1..];

    if p_rest.is_empty() {
        return path_rest.first() != Some(&b'/');
    }
    if p_rest == b"/" {
        return path_rest.first() == Some(&b'/');
    }

    let mut i = 0usize;
    while i < p_rest.len() && i < path_rest.len() {
        if p_rest[i] != path_rest[i] {
            return false;
        }
        i += 1;
    }
    i == p_rest.len() && (i == path_rest.len() || path_rest[i] == b'/')
}

/// Return longest common component-aligned prefix length of canonical `path1` and `path2`.
/// Exact port of `src/relpath.c::path_common_prefix`.
pub fn path_common_prefix(path1: &[u8], path2: &[u8]) -> usize {
    if path1.first() != Some(&b'/') || path2.first() != Some(&b'/') {
        return 0;
    }
    if (path1.get(1) == Some(&b'/')) != (path2.get(1) == Some(&b'/')) {
        return 0;
    }
    let mut i = 0usize;
    let mut ret = 0usize;
    while i < path1.len() && i < path2.len() {
        if path1[i] != path2[i] {
            break;
        }
        if path1[i] == b'/' {
            ret = i + 1;
        }
        i += 1;
    }
    if (i == path1.len() && i == path2.len())
        || (i == path1.len() && path2.get(i) == Some(&b'/'))
        || (i == path2.len() && path1.get(i) == Some(&b'/'))
    {
        ret = i;
    }
    ret
}

/// Compute `can_fname` relative to canonical `can_reldir`.
/// Returns `None` if no common prefix exists (e.g., distinct `/` vs `//` roots).
pub(crate) fn compute_relpath(can_fname: &[u8], can_reldir: &[u8]) -> Option<Vec<u8>> {
    let common_index = path_common_prefix(can_reldir, can_fname);
    if common_index == 0 {
        return None;
    }
    let mut relto_suffix = &can_reldir[common_index..];
    let mut fname_suffix = &can_fname[common_index..];

    if relto_suffix.first() == Some(&b'/') {
        relto_suffix = &relto_suffix[1..];
    }
    if fname_suffix.first() == Some(&b'/') {
        fname_suffix = &fname_suffix[1..];
    }

    let mut out = Vec::new();
    if !relto_suffix.is_empty() {
        out.extend_from_slice(b"..");
        for &b in relto_suffix {
            if b == b'/' {
                out.extend_from_slice(b"/..");
            }
        }
        if !fname_suffix.is_empty() {
            out.push(b'/');
            out.extend_from_slice(fname_suffix);
        }
    } else if !fname_suffix.is_empty() {
        out.extend_from_slice(fname_suffix);
    } else {
        out.push(b'.');
    }
    Some(out)
}

pub(super) fn run(name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    const TO: u8 = 128;
    const BASE: u8 = 129;
    let real = name == b"realpath";
    let shared = [
        (b'e', b"canonicalize-existing".as_slice()),
        (b'm', b"canonicalize-missing"),
        (b'z', b"zero"),
        (b'q', b"quiet"),
    ];
    let mut specs = shared.to_vec();
    if real {
        specs.extend_from_slice(&[
            (b'E', b"canonicalize"),
            (b'L', b"logical"),
            (b'P', b"physical"),
            (b's', b"strip"),
            (b's', b"no-symlinks"),
            (TO, b"relative-to"),
            (BASE, b"relative-base"),
        ]);
    } else {
        specs.extend_from_slice(&[
            (b'f', b"canonicalize"),
            (b'n', b"no-newline"),
            (b'q', b"silent"),
            (b'v', b"verbose"),
            (b's', b""),
        ]);
    }
    let opt = options(args, &specs, false, &[TO, BASE])?;
    if opt.info(if real {
        b"realpath [-eEmLPsqz] [--relative-to=DIR] [--relative-base=DIR] NAME...\n"
    } else {
        b"readlink [-efmnqsvz] NAME...\n"
    })? {
        return Ok(());
    }
    if opt.operands.is_empty() {
        return Err("missing path operand".into());
    }
    let paths = Paths::confine()?;
    let mut mode = CanMode::AllButLast;
    let mut canonical = real;
    let mut links = b'P';
    let mut verbose = real;
    for &flag in &opt.flags {
        match flag {
            b'e' => {
                mode = CanMode::Existing;
                canonical = true;
            }
            b'm' => {
                mode = CanMode::Missing;
                canonical = true;
            }
            b'f' | b'E' => {
                mode = CanMode::AllButLast;
                canonical = true;
            }
            b'L' | b'P' => links = flag,
            b's' if real => links = b's',
            b'q' | b's' => verbose = false,
            b'v' => verbose = true,
            _ => {}
        }
    }
    let canon = |name: &[u8]| {
        let first = canonicalize_path(name, mode, links != b'P', &paths)?;
        if links == b'L' {
            canonicalize_path(&first, mode, false, &paths)
        } else {
            Ok(first)
        }
    };
    let directory = |key| -> Result<Option<Vec<u8>>, String> {
        let Some((_, raw)) = opt.values.iter().rev().find(|(k, _)| *k == key) else {
            return Ok(None);
        };
        let dir = canon(raw)
            .map_err(|e| format!("cannot resolve relative directory: Linux errno {e}"))?;
        if mode == CanMode::Existing
            && !paths
                .pin(&dir, true)
                .and_then(|f| f.metadata())
                .is_ok_and(|s| s.st_mode & 0o170000 == 0o040000)
        {
            return Err("expected relative directory".into());
        }
        Ok(Some(dir))
    };
    let base = directory(BASE)?;
    let to = directory(TO)?;
    let to = to
        .as_deref()
        .or(base.as_deref())
        .filter(|dir| base.as_ref().is_none_or(|b| path_prefix(b, dir)));
    let mut failed = false;
    let multi = opt.operands.len() > 1;
    let no_newline = opt.flags.contains(&b'n');
    if multi && no_newline {
        write_fd(2, b"readlink: ignoring -n with multiple arguments\n")?;
    }
    for path in opt.operands {
        let value = if canonical {
            canon(path)
        } else {
            paths.pin(path, false).and_then(|f| f.target())
        };
        match value {
            Ok(v) => {
                let rel = to
                    .filter(|_| base.as_ref().is_none_or(|b| path_prefix(b, &v)))
                    .and_then(|d| compute_relpath(&v, d));
                write_fd(1, rel.as_deref().unwrap_or(&v))?;
                if opt.flags.contains(&b'z') {
                    write_fd(1, b"\0")?;
                } else if !no_newline || multi {
                    write_fd(1, b"\n")?;
                }
            }
            Err(e) => {
                failed = true;
                if verbose {
                    for msg in [name, b": ", path, format!(": Linux errno {e}\n").as_bytes()] {
                        write_fd(2, msg)?;
                    }
                }
            }
        }
    }
    if failed {
        stream::exit(1);
    }
    Ok(())
}
