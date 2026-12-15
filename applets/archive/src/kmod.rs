// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux module files and text indexes. Share the archive decoder and publisher.
use super::*;
use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::ToString,
};
use elf::{ElfBytes, abi::*, endian::AnyEndian};
use rustbox_primitive_core::fnmatch_glob::fnmatch_noflags;
use rustbox_sys::stream;

type Object<'a> = ElfBytes<'a, AnyEndian>;

fn collect(src: &mut Source, limit: usize) -> Result<Vec<u8>> {
    collect_hint(src, limit, 0)
}
fn collect_hint(src: &mut Source, limit: usize, hint: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(hint.min(limit));
    copy(
        src,
        &mut |b| {
            if b.len() > limit - bytes.len() {
                return Err("input exceeds limit".into());
            }
            bytes.extend_from_slice(b);
            Ok(())
        },
        None,
    )?;
    Ok(bytes)
}
fn read(fs: &Files, path: &[u8], module: bool) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    input(fs, path, |src, st| {
        let hint = if st.st_mode & libc::S_IFMT == libc::S_IFREG && st.st_size > 0 {
            st.st_size as usize
        } else {
            0
        };
        if module {
            let plain = codec::by_name(path) == F::Plain;
            codec::decode(None, &codec::Options::default(), src, &mut |data| {
                bytes = collect_hint(data, 128 << 20, if plain { hint } else { hint.saturating_mul(2) })?;
                Ok(())
            })
        } else {
            bytes = collect_hint(src, 64 << 20, hint)?;
            Ok(())
        }
    })
    .map_err(|e| label(path, e))?;
    Ok(bytes)
}

fn parse(data: &[u8]) -> Result<(Object<'_>, &[u8])> {
    let elf = Object::minimal_parse(data).map_err(|e| e.to_string())?;
    if elf.ehdr.e_type != ET_REL || !matches!(elf.ehdr.e_machine, EM_AARCH64 | EM_X86_64) {
        return Err("expected a Linux module object".into());
    }
    let header = elf
        .section_header_by_name(".modinfo")
        .map_err(|e| e.to_string())?
        .ok_or("missing .modinfo")?;
    let (info, compression) = elf.section_data(&header).map_err(|e| e.to_string())?;
    if compression.is_some()
        || !info.ends_with(&[0])
        || !fields(info).any(|(k, v)| k == b"name" && !v.is_empty())
    {
        return Err("invalid .modinfo".into());
    }
    Ok((elf, info))
}
fn fields(info: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    info.split(|&c| c == 0).filter_map(|item| {
        let i = item.iter().position(|&c| c == b'=')?;
        Some((&item[..i], &item[i + 1..]))
    })
}
fn text(b: &[u8]) -> Result<&str> {
    core::str::from_utf8(b).map_err(|_| "non-UTF-8 module index field".into())
}
fn name(s: &str) -> String {
    s.replace('-', "_")
}
#[inline]
fn eq_mod_name(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.as_bytes()
            .iter()
            .zip(b.as_bytes())
            .all(|(&x, &y)| (if x == b'-' { b'_' } else { x }) == (if y == b'-' { b'_' } else { y }))
}
fn stem(s: &str) -> Option<&str> {
    let f = s.rsplit('/').next()?;
    [".ko", ".ko.gz", ".ko.xz", ".ko.zst"]
        .iter()
        .find_map(|ext| f.strip_suffix(ext))
}
fn root(base: &[u8], release: Option<&[u8]>, sys: &Sys) -> Result<Vec<u8>> {
    let host;
    let ver = if let Some(v) = release {
        v
    } else {
        host = sys.uname().map_err(err)?;
        &host.release
    };
    if ver.is_empty() || matches!(ver, b"." | b"..") || ver.contains(&b'/') {
        return Err("bad kernel release".into());
    }
    let dir = if base == b"/" {
        b"/lib/modules".to_vec()
    } else {
        join(base, b"lib/modules")
    };
    Ok(join(&dir, ver))
}
fn lsmod(args: &[&[u8]]) -> Result {
    use core::fmt::Write;
    if !args.is_empty() {
        return Err("unexpected operand".into());
    }
    let input = stream::confine(&[b"/proc/modules"])?;
    let reader = input[0].open()?;
    let data = collect(&mut |buf| reader.read(buf), 16 << 20)?;
    let mut out = String::with_capacity(data.len() + 64);
    out.push_str("Module                  Size  Used by\n");
    for line in text(&data)?.lines() {
        let mut parts = line.split_ascii_whitespace();
        let mut next = || parts.next().ok_or("invalid /proc/modules");
        let (module, size, count, users) = (next()?, next()?, next()?, next()?);
        let _ = write!(out, "{module:<19} {size:>8}  {count}");
        if users != "-" {
            out.push(' ');
            out.push_str(users.trim_end_matches(','));
        }
        out.push('\n');
    }
    write_fd(1, out.as_bytes())
}

fn lookup<'a>(index: &'a str, key: &str) -> Result<Option<(&'a str, &'a str)>> {
    let Some((path, deps)) = index
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(p, _)| stem(p).is_some_and(|s| eq_mod_name(s, key)))
    else {
        return Ok(None);
    };
    if !valid_path(path) || !deps.split_ascii_whitespace().all(valid_path) {
        return Err("bad module dependency path".into());
    }
    Ok(Some((path, deps)))
}

// Match the original modalias bytes. Only module names fold '-' into '_'.
// Resolve every match before the first insertion, preserving index order.
fn aliases<'a>(index: &'a str, table: &str, key: &[u8]) -> Result<Vec<(&'a str, &'a str)>> {
    let mut matches = Vec::new();
    for line in table.lines() {
        let mut fields = line.split_ascii_whitespace();
        if fields.next() != Some("alias") {
            continue;
        }
        let pattern = fields.next().ok_or("missing alias pattern")?;
        if !fnmatch_noflags(pattern.as_bytes(), key) {
            continue;
        }
        let module = fields.next().ok_or("missing alias target")?;
        if fields.next().is_some() {
            return Err("invalid module alias".into());
        }
        let entry = lookup(index, module)?.ok_or("missing alias target")?;
        if !matches.contains(&entry) {
            matches.push(entry);
        }
    }
    if matches.is_empty() {
        return Err("module not found".into());
    }
    Ok(matches)
}
fn info(fs: &Files, path: &[u8], field: Option<&[u8]>, end: u8) -> Result {
    let data = read(fs, path, true)?;
    let (_, meta) = parse(&data).map_err(|e| label(path, e))?;
    let mut out = Vec::new();
    for (k, v) in core::iter::once((b"filename".as_slice(), path)).chain(fields(meta)) {
        if let Some(f) = field {
            if f != k {
                continue;
            }
        } else {
            out.extend_from_slice(k);
            out.push(b':');
            out.resize(out.len() + 15usize.saturating_sub(k.len()).max(1), b' ');
        }
        out.extend_from_slice(v);
        out.push(end);
    }
    write_fd(1, &out)
}
fn modinfo(args: &[&[u8]]) -> Result {
    let (mut base, mut ver, mut field, mut end) = (b"/".as_slice(), None, None, b'\n');
    let mut args = args.iter().copied();
    let mut files = Vec::new();
    while let Some(a) = args.next() {
        match a {
            b"-0" | b"--null" => end = 0,
            b"-F" | b"--field" => field = Some(args.next().ok_or("missing field")?),
            b"-k" | b"--set-version" => ver = Some(args.next().ok_or("missing release")?),
            b"-b" | b"--basedir" => base = args.next().ok_or("missing directory")?,
            b"-a" => field = Some(b"author"),
            b"-d" => field = Some(b"description"),
            b"-l" => field = Some(b"license"),
            b"-p" => field = Some(b"parm"),
            b"-n" => field = Some(b"filename"),
            b"--" => {
                files.extend(args);
                break;
            }
            _ if a.starts_with(b"--field=") => field = Some(&a[8..]),
            _ if a.starts_with(b"-") => return Err(label(a, "unsupported option")),
            _ => files.push(a),
        }
    }
    if files.is_empty() {
        return Err("missing module".into());
    }
    let mut sys = Sys::confine(Access::NamedInputs)?;
    let by_name = |p: &&[u8]| !p.contains(&b'/') && !p.windows(3).any(|s| s == b".ko");
    let mut paths = files
        .iter()
        .filter(|p| !by_name(p))
        .copied()
        .collect::<Vec<_>>();
    let dir = if files.iter().any(by_name) {
        root(base, ver, &sys)?
    } else {
        Vec::new()
    };
    if !dir.is_empty() {
        paths.push(&dir);
    }
    let mut fs = Files::new(&mut sys, Job::Inspect)?;
    fs.prepare(&paths, &[], b"", false, None)?;
    let index = if dir.is_empty() {
        Vec::new()
    } else {
        read(&fs, &join(&dir, b"modules.dep"), false)?
    };
    for p in files {
        if by_name(&p) {
            let (path, _) = lookup(text(&index)?, text(p)?)?.ok_or("module not found")?;
            info(&fs, &join(&dir, path.as_bytes()), field, end)?;
        } else {
            info(&fs, p, field, end)?;
        }
    }
    Ok(())
}

fn scan(fs: &Files, root: &[u8]) -> Result<Vec<String>> {
    let mut dirs = vec![String::new()];
    let mut paths = Vec::new();
    let mut count = 0;
    while let Some(parent) = dirs.pop() {
        let dir = if parent.is_empty() {
            root.to_vec()
        } else {
            join(root, parent.as_bytes())
        };
        for (leaf, ty) in fs.read_dir(&dir).map_err(|e| label(&dir, err(e)))? {
            count += 1;
            if count > 1_000_000 {
                return Err("too many directory entries".into());
            }
            if ty == libc::DT_LNK {
                continue;
            }
            let path = if parent.is_empty() {
                text(&leaf)?.to_string()
            } else {
                format!("{parent}/{}", text(&leaf)?)
            };
            let kind = if ty == libc::DT_UNKNOWN {
                fs.stat(&join(root, path.as_bytes()), false)
                    .map_err(err)?
                    .st_mode
                    & libc::S_IFMT
            } else if ty == libc::DT_DIR {
                libc::S_IFDIR
            } else if ty == libc::DT_REG {
                libc::S_IFREG
            } else {
                continue;
            };
            if kind == libc::S_IFDIR {
                dirs.push(path);
            } else if kind == libc::S_IFREG && stem(&path).is_some() {
                if path.contains([':', '\\']) || path.contains(char::is_whitespace) {
                    return Err("unsupported module path".into());
                }
                paths.push(path);
            }
        }
    }
    paths.sort_unstable();
    Ok(paths)
}

// Reverse postorder places every consumer before its providers in modules.dep.
// Verify DAG acyclicity once in O(V + E), then reuse a generation-stamped seen array
// across all roots with zero per-module allocations and identical DFS postorder.
fn check_acyclic(edges: &[Vec<usize>]) -> Result {
    let mut state = vec![0u8; edges.len()];
    let mut stack = Vec::new();
    for start in 0..edges.len() {
        if state[start] != 0 {
            continue;
        }
        stack.push((start, false));
        while let Some((i, exit)) = stack.pop() {
            if exit {
                state[i] = 2;
            } else if state[i] == 1 {
                return Err("cyclic module dependency".into());
            } else if state[i] == 0 {
                state[i] = 1;
                stack.push((i, true));
                stack.extend(edges[i].iter().rev().map(|&j| (j, false)));
            }
        }
    }
    Ok(())
}

fn closure_reuse(
    edges: &[Vec<usize>],
    root: usize,
    stamp: u32,
    seen: &mut [u32],
    stack: &mut Vec<(usize, bool)>,
    order: &mut Vec<usize>,
) {
    order.clear();
    if edges[root].is_empty() {
        return;
    }
    stack.clear();
    stack.push((root, false));
    while let Some((i, exit)) = stack.pop() {
        if exit {
            if i != root {
                order.push(i);
            }
        } else if seen[i] != stamp {
            seen[i] = stamp;
            stack.push((i, true));
            stack.extend(edges[i].iter().rev().map(|&j| (j, false)));
        }
    }
    order.reverse();
}

fn depmod(args: &[&[u8]]) -> Result {
    use core::fmt::Write;
    let (mut base, mut ver, mut map, mut check) = (b"/".as_slice(), None, None, false);
    let mut args = args.iter().copied();
    while let Some(a) = args.next() {
        match a {
            b"-a" | b"--all" => (),
            b"-ae" | b"-ea" | b"-e" | b"--errsyms" => check = true,
            b"-b" | b"--basedir" => base = args.next().ok_or("missing directory")?,
            b"-F" | b"--filesyms" => map = Some(args.next().ok_or("missing System.map")?),
            _ if a.starts_with(b"-") || ver.is_some() => {
                return Err(label(a, "unsupported operand"));
            }
            _ => ver = Some(a),
        }
    }
    if check && map.is_none() {
        return Err("-e requires -F System.map".into());
    }
    let mut sys = Sys::confine(Access::NamedInputs)?;
    let dir = root(base, ver, &sys)?;
    let mut fs = Files::new(&mut sys, Job::Install)?;
    let mut inputs = vec![dir.as_slice()];
    inputs.extend(map);
    let dst = [
        "modules.dep",
        "modules.alias",
        "modules.softdep",
        "modules.symbols",
    ]
    .map(|s| join(&dir, s.as_bytes()));
    fs.prepare(&inputs, &dst, b"", false, None)?;
    for index in [
        "modules.dep.bin",
        "modules.alias.bin",
        "modules.symbols.bin",
    ] {
        match fs.stat(&join(&dir, index.as_bytes()), false) {
            Err(libc::ENOENT) => (),
            Err(e) => return Err(err(e)),
            Ok(_) => return Err("refusing to leave stale binary indexes".into()),
        }
    }
    let bytes = if let Some(path) = map {
        read(&fs, path, false)?
    } else {
        Vec::new()
    };
    let mut kernel_list: Vec<(u64, &[u8])> = Vec::new();
    let mut kernel_slots: Vec<u32> = Vec::new();
    let mut kernel_mask = 0usize;
    if check {
        for line in bytes.split(|&c| c == b'\n') {
            if let Some(sym) = line
                .rsplit(|&c| c == b' ')
                .next()
                .and_then(|s| s.strip_prefix(b"__ksymtab_"))
            {
                kernel_list.push((rustbox_primitive_core::digest::xxh64(sym, 0), sym));
            }
        }
        if kernel_list.is_empty() {
            return Err("no kernel exports in System.map".into());
        }
        let kcap = (kernel_list.len().saturating_mul(2)).next_power_of_two().max(16);
        kernel_mask = kcap - 1;
        kernel_slots.resize(kcap, u32::MAX);
        for (idx, &(h, sym)) in kernel_list.iter().enumerate() {
            let mut slot = (h as usize) & kernel_mask;
            loop {
                let cur = kernel_slots[slot];
                if cur == u32::MAX {
                    kernel_slots[slot] = idx as u32;
                    break;
                }
                let (ch, csym) = kernel_list[cur as usize];
                if ch == h && csym == sym {
                    break;
                }
                slot = (slot + 1) & kernel_mask;
            }
        }
    }
    let kernel_contains = |s: &[u8]| -> bool {
        if kernel_slots.is_empty() {
            return false;
        }
        let h = rustbox_primitive_core::digest::xxh64(s, 0);
        let mut slot = (h as usize) & kernel_mask;
        loop {
            let cur = kernel_slots[slot];
            if cur == u32::MAX {
                return false;
            }
            let (ch, csym) = kernel_list[cur as usize];
            if ch == h && csym == s {
                return true;
            }
            slot = (slot + 1) & kernel_mask;
        }
    };
    let paths = scan(&fs, &dir)?;
    let mut names = BTreeMap::new();
    let mut sym_arena: Vec<u8> = Vec::new();
    let mut provider_entries: Vec<(u64, u32, u16, u32)> = Vec::new();
    let mut pending: Vec<(u32, u32, u16, bool)> = Vec::new();
    let mut total = 0usize;
    let mut deps = Vec::new();
    let mut alias = String::from("# Aliases extracted from modules themselves.\n");
    let mut soft = String::from("# Soft dependencies extracted from modules themselves.\n");
    let mut symbols = String::from("# Aliases for symbols, used by symbol_request().\n");
    for (i, path) in paths.iter().enumerate() {
        let buf = read(&fs, &join(&dir, path.as_bytes()), true)?;
        total += buf.len();
        if total > 8usize << 30 {
            return Err("module tree exceeds 8 GiB".into());
        }
        let (elf, meta) = parse(&buf).map_err(|e| label(path.as_bytes(), e))?;
        let key = name(stem(path).ok_or("bad module name")?);
        if names.insert(key.clone(), i).is_some() {
            return Err(format!("duplicate module {key}"));
        }
        let mut needs = Vec::new();
        for (k, v) in fields(meta) {
            if !matches!(k, b"alias" | b"softdep" | b"depends") {
                continue;
            }
            let value = text(v)?;
            if value.contains(['\n', '\r']) {
                return Err("invalid index value".into());
            }
            match k {
                b"depends" => needs.extend(value.split(',').filter(|s| !s.is_empty()).map(name)),
                b"alias" => writeln!(alias, "alias {value} {key}").map_err(|_| "alias format")?,
                _ => writeln!(soft, "softdep {key} {value}").map_err(|_| "softdep format")?,
            }
        }
        deps.push(needs);
        if alias.len() + soft.len() + symbols.len() > 64 << 20 {
            return Err("module index exceeds limit".into());
        }
        let (table, strings) = elf
            .symbol_table()
            .map_err(|e| e.to_string())?
            .ok_or("missing symbol table")?;
        for j in 0..table.len() {
            let sym = table.get(j).map_err(|e| e.to_string())?;
            let s = strings
                .get_raw(sym.st_name as usize)
                .map_err(|e| e.to_string())?;
            if sym.st_shndx == SHN_UNDEF {
                if matches!(sym.st_bind(), STB_GLOBAL | STB_WEAK) && !kernel_contains(s) {
                    if pending.len() >= 2_000_000
                        || s.len() > 1024
                        || sym_arena.len().checked_add(s.len()).is_none_or(|n| n > u32::MAX as usize)
                    {
                        return Err("module symbol budget exceeded".into());
                    }
                    let off = sym_arena.len() as u32;
                    sym_arena.extend_from_slice(s);
                    pending.push((i as u32, off, s.len() as u16, sym.st_bind() == STB_WEAK));
                }
            } else if let Some(export) = s.strip_prefix(b"__ksymtab_") {
                if export.len() > 1024
                    || export.contains(&b'\n')
                    || symbols.len() > 64 << 20
                    || sym_arena.len().checked_add(export.len()).is_none_or(|n| n > u32::MAX as usize)
                {
                    return Err("invalid or oversized symbol index".into());
                }
                let off = sym_arena.len() as u32;
                sym_arena.extend_from_slice(export);
                let h = rustbox_primitive_core::digest::xxh64(export, 0);
                provider_entries.push((h, off, export.len() as u16, i as u32));
                writeln!(symbols, "alias symbol:{} {key}", text(export)?)
                    .map_err(|_| "symbol format")?;
            }
        }
    }
    // Build open-addressed power-of-two Xxh64 table; later provider wins (matching BTreeMap::insert).
    let cap = (provider_entries.len().saturating_mul(2)).next_power_of_two().max(16);
    let mask = cap - 1;
    let mut table_slots = vec![u32::MAX; cap];
    for (idx, &(h, off, len, _)) in provider_entries.iter().enumerate() {
        let key_slice = &sym_arena[off as usize..off as usize + usize::from(len)];
        let mut slot = (h as usize) & mask;
        loop {
            let cur = table_slots[slot];
            if cur == u32::MAX {
                table_slots[slot] = idx as u32;
                break;
            }
            let (ch, coff, clen, _) = provider_entries[cur as usize];
            if ch == h
                && usize::from(clen) == key_slice.len()
                && &sym_arena[coff as usize..coff as usize + usize::from(clen)] == key_slice
            {
                table_slots[slot] = idx as u32;
                break;
            }
            slot = (slot + 1) & mask;
        }
    }
    let mut edges = vec![Vec::new(); paths.len()];
    for (i, requires) in deps.into_iter().enumerate() {
        for dep in requires {
            let &j = names
                .get(&dep)
                .ok_or_else(|| format!("{} needs {dep}", paths[i]))?;
            if !edges[i].contains(&j) {
                edges[i].push(j);
            }
        }
    }
    for (mod_i, off, len, weak) in pending {
        let i = mod_i as usize;
        let s = &sym_arena[off as usize..off as usize + usize::from(len)];
        let h = rustbox_primitive_core::digest::xxh64(s, 0);
        let mut slot = (h as usize) & mask;
        let mut found = None;
        loop {
            let cur = table_slots[slot];
            if cur == u32::MAX {
                break;
            }
            let (ch, coff, clen, pmod) = provider_entries[cur as usize];
            if ch == h
                && usize::from(clen) == s.len()
                && &sym_arena[coff as usize..coff as usize + usize::from(clen)] == s
            {
                found = Some(pmod as usize);
                break;
            }
            slot = (slot + 1) & mask;
        }
        if let Some(j) = found {
            if i != j && !edges[i].contains(&j) {
                edges[i].push(j);
            }
        } else if check && !weak {
            write_fd(
                2,
                format!("depmod: {} needs unknown symbol {}\n", paths[i], text(s)?).as_bytes(),
            )?;
        }
    }
    check_acyclic(&edges)?;
    let mut seen = vec![0u32; edges.len()];
    let mut dfs_stack = Vec::new();
    let mut order = Vec::new();
    let mut dep = String::new();
    for (i, path) in paths.iter().enumerate() {
        dep.push_str(path);
        dep.push(':');
        closure_reuse(&edges, i, (i + 1) as u32, &mut seen, &mut dfs_stack, &mut order);
        for &j in &order {
            dep.push(' ');
            dep.push_str(&paths[j]);
        }
        dep.push('\n');
        if dep.len() > 64 << 20 {
            return Err("dependency index exceeds limit".into());
        }
    }
    for (p, data) in dst.iter().zip([dep, alias, soft, symbols]).rev() {
        publish(&fs, p, true, 0o644, None, |fd, _| {
            write_fd(fd, data.as_bytes())
        })?;
    }
    Ok(())
}

pub(super) fn run(cmd: &[u8], args: &[&[u8]]) -> Result {
    if matches!(args, [b"--help"]) {
        return write_fd(1, b"kmod COMMAND [ARGS...]\nlsmod\nmodinfo [-F FIELD] MODULE\ndepmod [-b DIR] [RELEASE]\ninsmod FILE [PARAM...]\nrmmod MODULE\nmodprobe [-n] MODULE [PARAM...]\n");
    }
    if matches!(args, [b"--version" | b"-V"]) {
        return version(cmd);
    }
    match cmd {
        b"insmod" | b"rmmod" | b"modprobe" => manage(cmd, args),
        b"lsmod" => lsmod(args),
        b"modinfo" => modinfo(args),
        b"depmod" => depmod(args),
        _ => Err("expected lsmod, modinfo or depmod".into()),
    }
}

pub(super) fn known(cmd: &[u8]) -> bool {
    matches!(
        cmd,
        b"depmod" | b"modinfo" | b"lsmod" | b"insmod" | b"rmmod" | b"modprobe"
    )
}
pub(super) fn active(args: &[&[u8]]) -> bool {
    !args.is_empty()
        && !args.iter().any(|a| {
            matches!(
                *a,
                b"-n" | b"--dry-run" | b"-D" | b"--show-depends" | b"-R" | b"--resolve-alias"
                    | b"--version" | b"-V" | b"--help"
            )
        })
}
fn valid_path(p: &str) -> bool {
    stem(p).is_some() && !p.split('/').any(|part| matches!(part, "" | "." | ".."))
}
fn parameters(args: &[&[u8]]) -> Result<Vec<u8>> {
    let mut result = vec![];
    for arg in args {
        if arg.is_empty() || arg.starts_with(b"-") || arg.contains(&b'"') {
            return Err("invalid parameter".into());
        }
        if !result.is_empty() {
            result.push(b' ');
        }
        if arg.iter().any(u8::is_ascii_whitespace) {
            let eq = arg
                .iter()
                .position(|&b| b == b'=')
                .ok_or("expected key=value")?;
            result.extend_from_slice(&arg[..=eq]);
            result.push(b'"');
            result.extend_from_slice(&arg[eq + 1..]);
            result.push(b'"');
        } else {
            result.extend_from_slice(arg);
        }
    }
    Ok(result)
}
fn manage(cmd: &[u8], args: &[&[u8]]) -> Result {
    let mut sys = Sys::confine(Access::NamedInputs)?;
    let mut base = b"/".as_slice();
    let (mut release, mut dry, mut verbose, mut remove) = (None, false, false, cmd == b"rmmod");
    let mut resolve = false;
    let mut it = args.iter().copied();
    let module = loop {
        let a = it.next().ok_or("missing module")?;
        match a {
            b"-n" | b"--dry-run" => dry = true,
            b"-D" | b"--show-depends" if cmd == b"modprobe" => {
                dry = true;
                verbose = true;
            }
            b"-v" | b"--verbose" => verbose = true,
            b"-R" | b"--resolve-alias" if cmd == b"modprobe" => {
                dry = true;
                resolve = true;
            }
            b"-r" | b"--remove" if cmd == b"modprobe" => remove = true,
            b"-d" | b"--dirname" if cmd == b"modprobe" => base = it.next().ok_or("missing root")?,
            b"-S" | b"--set-version" if cmd == b"modprobe" => {
                release = Some(it.next().ok_or("missing release")?)
            }
            b"--" => break it.next().ok_or("missing module")?,
            _ if a.starts_with(b"-") => return Err(label(a, "unsupported option")),
            _ => break a,
        }
    };
    if resolve && (remove || it.len() != 0) {
        return Err("expected one alias".into());
    }
    if !dry && (!active(args) || base != b"/" || release.is_some()) {
        return Err("alternate trees require --dry-run".into());
    }
    let job = if dry {
        Job::Inspect
    } else if remove {
        Job::Unload
    } else {
        Job::Insert
    };
    if remove {
        let mut fs = Files::new(&mut sys, job)?;
        fs.prepare(&[], &[], b"", false, None)?;
        for operand in core::iter::once(module).chain(it) {
            let key = name(text(operand)?);
            if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                return Err("invalid module name".into());
            }
            if verbose {
                write_fd(1, format!("rmmod {key}\n").as_bytes())?;
            }
            if !dry {
                fs.remove_module(key.as_bytes())
                    .map_err(|e| label(operand, err(e)))?;
            }
        }
        return Ok(());
    }
    let params = parameters(&args[args.len() - it.len()..])?;
    let single = cmd == b"insmod";
    let dir = if single {
        module.to_vec()
    } else {
        root(base, release, &sys)?
    };
    let mut fs = Files::new(&mut sys, job)?;
    fs.prepare(&[&dir], &[], b"", false, None)?;
    let insert = |p: &[u8], opts: &[u8]| -> Result {
        if verbose {
            write_fd(1, b"insmod ")?;
            write_fd(1, p)?;
            if !opts.is_empty() {
                write_fd(1, b" ")?;
                write_fd(1, opts)?;
            }
            write_fd(1, b"\n")?;
        }
        if !dry {
            match fs.insert_module(p, opts, codec::by_name(p) != F::Plain) {
                Ok(()) => (),
                Err(libc::EEXIST) if !single => (),
                Err(e) => return Err(label(p, err(e))),
            }
        }
        Ok(())
    };
    if single {
        return insert(module, &params);
    }
    let mod_str = text(module)?;
    let builtin = join(&dir, b"modules.builtin");
    if fs.stat(&builtin, false).is_ok()
        && text(&read(&fs, &builtin, false)?)?
            .lines()
            .any(|l| stem(l).is_some_and(|s| eq_mod_name(s, mod_str)))
    {
        if resolve {
            write_fd(1, format!("{}\n", name(mod_str)).as_bytes())?;
        } else if verbose {
            write_fd(1, format!("builtin {}\n", name(mod_str)).as_bytes())?;
        }
        return Ok(());
    }
    let bytes = read(&fs, &join(&dir, b"modules.dep"), false)?;
    let index = text(&bytes)?;
    let direct = lookup(index, mod_str)?;
    let indirect;
    let targets = if direct.is_some() {
        direct.as_slice()
    } else {
        let table = read(&fs, &join(&dir, b"modules.alias"), false)?;
        indirect = aliases(index, text(&table)?, module)?;
        &indirect
    };
    let mut loaded = BTreeSet::new();
    for &(target, deps) in targets {
        if resolve {
            let key = stem(target).ok_or("bad module name")?;
            write_fd(1, format!("{}\n", name(key)).as_bytes())?;
            continue;
        }
        let providers = deps.split_ascii_whitespace().rev();
        for path in providers.chain(core::iter::once(target)) {
            if targets.len() == 1 || loaded.insert(path) {
                let requested = path == target || targets.iter().any(|&(p, _)| p == path);
                let opts = if requested { params.as_slice() } else { b"" };
                insert(&join(&dir, path.as_bytes()), opts)?;
            }
        }
    }
    Ok(())
}
