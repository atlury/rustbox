// SPDX-License-Identifier: GPL-3.0-or-later
//! Byte-preserving table selection and iterative mount-forest traversal.
use super::*;
use crate::ports::df::MountEntry;
use alloc::{collections::BTreeMap, vec};
use rustbox_sys::primitives::read_limited;

const ALL:&[u8]=b"TARGET,AVAIL,FREQ,FSROOT,FSTYPE,FS-OPTIONS,ID,INO.AVAIL,INO.TOTAL,INO.USED,INO.USE%,LABEL,MAJ:MIN,OPTIONS,OPT-FIELDS,PARENT,PARTLABEL,PARTUUID,PASSNO,PROPAGATION,SIZE,SOURCE,SOURCES,TID,UNIQ-ID,USED,USE%,UUID,VFS-OPTIONS";
const PSEUDO:&[u8]=b"anon_inodefs apparmorfs autofs bdev binder binfmt_misc bpf cgroup cgroup2 configfs cpuset debugfs devfs devpts devtmpfs dlmfs dmabuf drm efivarfs fuse fusectl hugetlbfs ipathfs mqueue nfsd none nsfs overlay pidfs pipefs proc pstore ramfs resctrl rootfs rpc_pipefs securityfs selinuxfs smackfs sockfs spufs sysfs tmpfs tracefs vboxsf virtiofs";

fn num(s: &[u8]) -> Option<u64> {
    core::str::from_utf8(s).ok()?.parse().ok()
}
fn error(parts: &[&[u8]]) -> ! {
    let _ = write_fd(
        2,
        &[b"findmnt: ".as_slice(), &parts.concat(), b"\n"].concat(),
    );
    stream::exit(1)
}
fn failed(name: &[u8], code: i32) -> ! {
    let mut msg = Vec::new();
    rustbox_core::diag::append_strerror(&mut msg, code);
    error(&[b"can't read ", name, b": ", &msg])
}
fn valid(name: &[u8], rest: &[u8]) {
    if !ALL.split(|&b| b == b',').any(|s| s == name) {
        error(&[b"unknown column: ", rest])
    }
}

struct Row {
    m: MountEntry,
    parent: u64,
    tid: u64,
    root: Vec<u8>,
    vfs: Vec<u8>,
    fs: Vec<u8>,
    extra: Vec<u8>,
    freq: Option<u64>,
    pass: Option<u32>,
}

fn parse(line: &[u8], tab: bool, tid: u64) -> Option<Row> {
    let mut fields = line
        .split(u8::is_ascii_whitespace)
        .filter(|s| !s.is_empty());
    if tab {
        let e = fstab::entries(line).next()?.ok()?;
        let options = fstab::decode(fields.nth(3)?);
        let m = MountEntry {
            id: 0,
            options,
            root_len: 0,
            dev_maj_min: None,
            target: e.target,
            fstype: e.kind,
            source: e.source,
        };
        return Some(Row {
            m,
            parent: 0,
            tid: 0,
            root: vec![],
            vfs: vec![],
            fs: vec![],
            extra: vec![],
            freq: Some(fields.next().and_then(num).unwrap_or(0)),
            pass: Some(e.pass),
        });
    }
    let m = read_mounts(line).pop()?;
    let parent = num(fields.nth(1)?)?;
    let root = fstab::decode(fields.nth(1)?);
    let vfs = fields.nth(1)?.to_vec();
    let mut extra = Vec::new();
    for value in fields.by_ref().take_while(|v| *v != b"-") {
        if !extra.is_empty() {
            extra.push(b' ');
        }
        extra.extend(value)
    }
    let fs = fields.nth(2)?.to_vec();
    Some(Row {
        m,
        parent,
        tid,
        root,
        vfs,
        fs,
        extra,
        freq: None,
        pass: None,
    })
}

fn table(files: &[Vec<u8>], tab: bool) -> Result<(Vec<Row>, Paths), String> {
    let limit = |key, max| {
        Sys::inherited_env(key)
            .as_deref()
            .and_then(num)
            .unwrap_or(max)
            .min(max) as usize
    };
    let mut bytes = limit(b"RUSTBOX_MAX_ITEM_BYTES", 128 << 20);
    let max = limit(b"RUSTBOX_MAX_ENTRIES", 1 << 20);
    let sys = Sys::confine(Access::Env)?;
    let mut inputs = Vec::new();
    for name in files {
        let data = sys
            .include_reader(name)
            .and_then(|r| read_limited(r, bytes))
            .unwrap_or_else(|e| failed(name, e));
        bytes -= data.len();
        inputs.push(data);
    }
    let paths = Paths::confine()?;
    let mut rows = Vec::new();
    for (name, data) in files.iter().zip(inputs) {
        let target = paths.pin(name, false).and_then(|p| p.target()).ok();
        let path = target.as_deref().unwrap_or(name);
        let tid = path
            .strip_prefix(b"/proc/")
            .and_then(|s| s.strip_suffix(b"/mountinfo"))
            .and_then(num)
            .unwrap_or(0);
        for row in data
            .split(|&c| c == b'\n')
            .filter_map(|s| parse(s, tab, tid))
        {
            if rows.len() >= max {
                failed(name, 27)
            }
            rows.push(row);
        }
    }
    Ok((rows, paths))
}

impl Row {
    fn cell(&self, col: &[u8], bare: bool, paths: &Paths) -> Vec<u8> {
        let m = &self.m;
        let digits = |n| {
            if n == 0 {
                vec![]
            } else {
                format!("{n}").into_bytes()
            }
        };
        let v: &[u8] = match col {
            b"TARGET" => &m.target,
            b"SOURCE" | b"SOURCES" => {
                if !bare && !self.root.is_empty() && self.root != b"/" {
                    return [m.source.as_slice(), b"[", &self.root, b"]"].concat();
                }
                &m.source
            }
            b"ID" => return digits(m.id),
            b"PARENT" => return digits(self.parent),
            b"TID" => return digits(self.tid),
            b"FREQ" => {
                return self
                    .freq
                    .map(|v| format!("{v}").into_bytes())
                    .unwrap_or_default();
            }
            b"PASSNO" => {
                return self
                    .pass
                    .map(|v| format!("{v}").into_bytes())
                    .unwrap_or_default();
            }
            b"FSTYPE" => &m.fstype,
            b"FSROOT" => &self.root,
            b"OPTIONS" => &m.options,
            b"FS-OPTIONS" => &self.fs,
            b"VFS-OPTIONS" => &self.vfs,
            b"OPT-FIELDS" => &self.extra,
            b"MAJ:MIN" => {
                return m
                    .dev_maj_min
                    .filter(|&v| v != (0, 0))
                    .map(|(a, b)| format!("{a}:{b}").into_bytes())
                    .unwrap_or_default();
            }
            b"UUID" | b"LABEL" | b"PARTLABEL" | b"PARTUUID" => {
                let val = m
                    .source
                    .strip_prefix(col)
                    .and_then(|p| p.strip_prefix(b"="))
                    .unwrap_or_default();
                match val.split_first() {
                    Some((&q @ (b'\'' | b'"'), rest)) => rest
                        .iter()
                        .rposition(|&b| b == q)
                        .map_or(&[][..], |i| &rest[..i]),
                    _ => val,
                }
            }
            b"UNIQ-ID" => self
                .extra
                .split(|&b| b == b' ')
                .find_map(|e| e.strip_prefix(b"uniqid:"))
                .filter(|s| num(s).is_some())
                .unwrap_or_default(),
            b"PROPAGATION" => {
                let mut flags = Vec::new();
                for field in self.extra.split(|&b| b == b' ') {
                    if field.starts_with(b"shared:") {
                        flags.push("shared")
                    }
                    if field.starts_with(b"master:") {
                        flags.push("slave")
                    }
                    if field == b"unbindable" {
                        flags.push("unbindable")
                    }
                }
                if flags.is_empty() && self.m.id != 0 {
                    flags.push("private")
                }
                return flags.join(",").into_bytes();
            }
            _ => {
                let Ok(stat) = paths.pin(&m.target, true).and_then(|p| p.filesystem()) else {
                    return vec![];
                };
                let (total, free, avail, unit) = if col.starts_with(b"INO.") {
                    (stat.f_files, stat.f_ffree, stat.f_ffree, 1)
                } else {
                    (
                        stat.f_blocks,
                        stat.f_bfree,
                        stat.f_bavail,
                        stat.f_bsize as u64,
                    )
                };
                let used = total.saturating_sub(free);
                let n = match col {
                    b"SIZE" | b"INO.TOTAL" => total,
                    b"AVAIL" | b"INO.AVAIL" => avail,
                    b"USED" | b"INO.USED" => used,
                    _ => {
                        let sum = u128::from(used) + u128::from(avail);
                        if sum == 0 {
                            return vec![];
                        }
                        return format!("{}%", (100 * u128::from(used)).div_ceil(sum)).into_bytes();
                    }
                };
                return format!("{}", u128::from(n) * u128::from(unit)).into_bytes();
            }
        };
        v.to_vec()
    }
}

struct Node {
    index: usize,
    depth: usize,
    more: bool,
}

fn order(
    rows: &[Row],
    matched: &[bool],
    expand: bool,
    tree: bool,
    visible: impl Fn(&Row) -> bool,
) -> Vec<Node> {
    let mut children = BTreeMap::<u64, Vec<usize>>::new();
    for (i, row) in rows.iter().enumerate() {
        children.entry(row.parent).or_default().push(i)
    }
    for siblings in children.values_mut() {
        siblings.sort_by_key(|&i| rows[i].m.id)
    }
    let mut seen = vec![false; rows.len()];
    let mut stack = Vec::new();
    let mut last = Vec::<usize>::new();
    let mut out = Vec::<Node>::new();
    let roots = rows.iter().position(|r| r.m.target == b"/" && !expand);
    for start in roots.into_iter().chain(0..rows.len()) {
        if seen[start] || (expand && !matched[start]) {
            continue;
        }
        stack.push((start, 0));
        while let Some((i, mut d)) = stack.pop() {
            if core::mem::replace(&mut seen[i], true) {
                continue;
            }
            let r = &rows[i];
            if (expand || matched[i]) && visible(r) {
                if let Some(&prev) = last.get(d) {
                    out[prev].more = true
                }
                last.truncate(d);
                last.push(out.len());
                out.push(Node {
                    index: i,
                    depth: d,
                    more: false,
                });
                d += usize::from(tree);
            }
            if let Some(nodes) = children.remove(&r.m.id) {
                stack.extend(nodes.into_iter().rev().map(|j| (j, d)));
            }
        }
    }
    out
}

fn quoted(out: &mut Vec<u8>, s: &[u8], json: bool, pairs: bool, raw: bool) {
    if pairs || json {
        out.push(b'"')
    }
    for chunk in s.utf8_chunks() {
        for c in chunk.valid().bytes() {
            if json && matches!(c, b'"' | b'\\') {
                out.extend([b'\\', c]);
            } else if json && c < 32 {
                out.extend(format!("\\u00{c:02x}").bytes());
            } else if (raw && c <= 32)
                || ((raw || pairs) && (c == 127 || c == b'\\' || c < 32))
                || (pairs && c == b'"')
            {
                out.extend(format!("\\x{c:02x}").bytes());
            } else {
                out.push(c)
            }
        }
        for c in chunk.invalid() {
            if json {
                out.extend(format!("\\u00{c:02x}").bytes())
            } else {
                out.extend(format!("\\x{c:02x}").bytes())
            }
        }
    }
    if pairs || json {
        out.push(b'"')
    }
}

pub fn find(args: &[&[u8]]) -> Result<(), String> {
    let p = options(
        args,
        &[
            (b'n', b"noheadings"),
            (b'r', b"raw"),
            (b'l', b"list"),
            (b'f', b"first-only"),
            (b'o', b"output"),
            (b'T', b"target"),
            (b'M', b"mountpoint"),
            (b'S', b"source"),
            (b't', b"types"),
            (b'F', b"tab-file"),
            (b'N', b"task"),
            (b'R', b"submounts"),
            (b'Q', b"filter"),
            (b's', b"fstab"),
            (b'J', b"json"),
            (b'P', b"pairs"),
            (b'v', b"nofsroot"),
            (b'a', b"ascii"),
            (b'D', b"df"),
            (b'A', b"all"),
            (b'i', b"invert"),
            (128, b"id"),
            (129, b"tree"),
            (130, b"pseudo"),
            (131, b"real"),
            (132, b"output-all"),
        ],
        false,
        b"oTMStFNQ\x80",
    )?;
    if p.info(b"findmnt [-nrflRaJPvsDAi] [-F TABLE] [-N TID] [-o COLUMNS] [-T PATH|-M TARGET|-S SOURCE] [-t TYPES] [-Q 'COLUMN == VALUE']\n")?{return Ok(())}
    let has = |k| p.flags.contains(&k);
    let val = |k| p.values.iter().rev().find(|v| v.0 == k).map(|v| v.1);
    let (tab, json, pairs, raw, first, df) = (
        has(b's'),
        has(b'J'),
        has(b'P'),
        has(b'r'),
        has(b'f'),
        has(b'D'),
    );
    if tab && has(b'N') {
        error(&[b"options --task and --fstab cannot be combined"])
    }
    if has(130) && has(131) {
        error(&[b"options --pseudo and --real cannot be combined"])
    }
    if (json && pairs) || (raw && (json || pairs)) {
        return Err("findmnt: conflicting formats".into());
    }
    let columns = val(b'o').unwrap_or(if has(132) {
        ALL
    } else if df {
        b"SOURCE,FSTYPE,SIZE,USED,AVAIL,USE%,TARGET"
    } else {
        b"TARGET,SOURCE,FSTYPE,OPTIONS"
    });
    if columns.is_empty() {
        stream::exit(1)
    }
    let cols: Vec<_> = columns.split(|&b| b == b',').collect();
    let mut offset = 0;
    for col in &cols {
        valid(col, &columns[offset..]);
        offset += col.len() + 1
    }
    let query = if let Some(q) = val(b'Q') {
        let i = q
            .windows(2)
            .position(|v| matches!(v, b"==" | b"!="))
            .ok_or("findmnt: expected == or !=")?;
        let column = q[..i].trim_ascii();
        valid(column, column);
        let s = q[i + 2..].trim_ascii();
        let value = s
            .strip_prefix(b"\"")
            .and_then(|v| v.strip_suffix(b"\""))
            .unwrap_or(s);
        Some((column, value, q[i] == b'!'))
    } else {
        None
    };
    let (exact, containing, source, types) = (val(b'M'), val(b'T'), val(b'S'), val(b't'));
    let selectors = p.operands.len() + [exact, containing, source].iter().flatten().count();
    if selectors > 1 {
        return Err("findmnt: conflicting selectors".into());
    }
    let fid = val(128)
        .map(|v| num(v).ok_or("invalid mount ID"))
        .transpose()?;
    let mut files = Vec::new();
    for &(key, name) in &p.values {
        match key {
            b'F' => files.push(name.to_vec()),
            b'N' => files.push(
                format!("/proc/{}/mountinfo", num(name).ok_or("invalid task ID")?).into_bytes(),
            ),
            _ => (),
        }
    }
    let live = files.is_empty() && !tab;
    if files.is_empty() {
        files.push(if tab {
            b"/etc/fstab".to_vec()
        } else {
            b"/proc/self/mountinfo".to_vec()
        })
    }
    let (rows, paths) = table(&files, tab)?;
    let id = if live && let Some(name) = exact.or(containing) {
        let st = status(&paths, name, true)?;
        if exact.is_some() && !is_mount(&st)? {
            stream::exit(1)
        }
        Some(st.stx_mnt_id)
    } else {
        None
    };
    let prefix = containing.filter(|_| !live).and_then(|s| {
        rows.iter()
            .map(|r| r.m.target.as_slice())
            .filter(|&t| {
                s == t || t == b"/" || s.strip_prefix(t).is_some_and(|rest| rest.starts_with(b"/"))
            })
            .max_by_key(|s| s.len())
    });
    let expand = has(b'R')
        && (selectors > 0 || types.is_some() || fid.is_some() || has(130) || has(131) || df);
    let tree = files.len() == 1
        && !tab
        && (has(129)
            || (!has(b'l')
                && !raw
                && !pairs
                && !df
                && (expand || (!first && selectors == 0 && (!live || json || has(b'a'))))));
    let whole = tree && !expand;
    let walk = whole || expand;
    let visible =
        |r: &Row| query.is_none_or(|(c, v, invert)| (r.cell(c, has(b'v'), &paths) == v) != invert);
    let mut matched = vec![false; rows.len()];
    for (i, r) in rows.iter().enumerate() {
        let m = &r.m;
        let pseudo = PSEUDO.split(|&b| b == 32).any(|s| s == m.fstype);
        let class = (has(130) && pseudo)
            || (has(131) && !pseudo)
            || (!has(130)
                && !has(131)
                && (!df || has(b'A') || !pseudo || m.fstype.ends_with(b"tmpfs")));
        let selected = (class || (first && source.is_some() && types.is_none() && fid.is_none()))
            && id.is_none_or(|n| n == m.id)
            && fid.is_none_or(|n| n == m.id)
            && (live
                || (exact.is_none_or(|n| n == m.target)
                    && (containing.is_none() || prefix == Some(&m.target))))
            && source.is_none_or(|n| n == m.source)
            && p.operands
                .first()
                .is_none_or(|&n| n == m.target || n == m.source)
            && types.is_none_or(|list| list.split(|&b| b == b',').any(|t| t == m.fstype));
        if selected != has(b'i') && (walk || visible(r)) {
            matched[i] = true;
            if first && !whole {
                break;
            }
        }
    }
    if rows.is_empty() || (!whole && !matched.contains(&true)) {
        stream::exit(1)
    }
    let nodes = if walk {
        order(
            &rows,
            &matched,
            expand,
            tree && cols.contains(&b"TARGET".as_slice()),
            visible,
        )
    } else {
        matched
            .iter()
            .enumerate()
            .filter(|v| *v.1)
            .map(|(index, _)| Node {
                index,
                depth: 0,
                more: false,
            })
            .collect()
    };
    if json {
        write_fd(1, b"{\"filesystems\":[")?
    } else if !nodes.is_empty() && !has(b'n') && !pairs {
        line(&[&cols.join(&b' ')])?
    }
    let mut bars = Vec::new();
    let mut out = Vec::new();
    for node in nodes {
        out.clear();
        let d = node.depth;
        if json {
            if !bars.is_empty() {
                if d == bars.len() {
                    out.extend(b",\"children\":[")
                } else {
                    out.push(b'}');
                    for _ in d + 1..bars.len() {
                        out.extend(b"]}")
                    }
                    out.push(b',');
                }
            }
            out.push(b'{');
        }
        bars.truncate(d);
        for (j, &c) in cols.iter().enumerate() {
            if j > 0 {
                out.push(if json { b',' } else { b' ' })
            }
            if json {
                out.push(b'"');
                out.extend(c.to_ascii_lowercase());
                out.extend(b"\":")
            }
            if pairs {
                out.extend(c);
                out.push(b'=')
            }
            if !json && c == b"TARGET" && d > 0 {
                for &more in bars.iter().skip(1) {
                    out.extend(if more { b"| " } else { b"  " })
                }
                out.extend(if node.more { b"|-" } else { &[96, 45] });
            }
            let v = rows[node.index].cell(c, has(b'v'), &paths);
            if json && v.is_empty() {
                out.extend(b"null")
            } else if json
                && matches!(
                    c,
                    b"ID" | b"PARENT" | b"TID" | b"FREQ" | b"PASSNO" | b"UNIQ-ID"
                )
            {
                out.extend(v)
            } else {
                let array = json && c == b"SOURCES";
                if array {
                    out.push(b'[')
                }
                quoted(&mut out, &v, json, pairs, raw);
                if array {
                    out.push(b']')
                }
            }
        }
        bars.push(node.more);
        if !json {
            out.push(b'\n')
        }
        write_fd(1, &out)?;
    }
    if json {
        out.clear();
        if !bars.is_empty() {
            out.push(b'}');
            for _ in 1..bars.len() {
                out.extend(b"]}")
            }
        }
        out.extend(b"]}\n");
        write_fd(1, &out)?;
    }
    Ok(())
}
