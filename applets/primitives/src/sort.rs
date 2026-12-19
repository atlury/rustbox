// SPDX-License-Identifier: GPL-3.0-or-later
use super::{
    parse_options,
    records::{Input, Records},
    stream, write_fd,
};
use alloc::{string::String, vec::Vec};
use core::{cmp::Ordering, ops::Range};
use stream::{ScratchSide, SortScratch};
use rustbox_core::sort_key as key;
use key::Order;
pub(crate) use key::filevercmp;

struct Cursor<'a> {
    scratch: &'a SortScratch,
    side: ScratchSide,
    range: Range<i64>,
}
impl Input for Cursor<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, String> {
        let n = buf.len().min((self.range.end - self.range.start) as usize);
        if n == 0 {
            return Ok(0);
        }
        let n = self
            .scratch
            .read_at(self.side, self.range.start, &mut buf[..n])?;
        if n == 0 {
            return Err("sort: incomplete scratch run".into());
        }
        self.range.start += n as i64;
        Ok(n)
    }
}
enum Target<'a> {
    File(i32),
    Scratch(&'a SortScratch, ScratchSide, &'a mut i64),
}
struct Output<'a> {
    target: Target<'a>,
    buf: Vec<u8>,
    delim: u8,
}
impl Output<'_> {
    fn flush(&mut self) -> Result<(), String> {
        match &mut self.target {
            Target::File(fd) => write_fd(*fd, &self.buf)?,
            Target::Scratch(s, side, offset) => s.write_at(*side, offset, &self.buf)?,
        }
        self.buf.clear();
        Ok(())
    }
    fn row(&mut self, line: &[u8]) -> Result<(), String> {
        self.buf.extend_from_slice(line);
        self.buf.push(self.delim);
        if self.buf.len() >= 32768 {
            self.flush()?;
        }
        Ok(())
    }
}
const MERGE_FANIN: usize = 32;

#[derive(Default)]
struct LineArena {
    data: Vec<u8>,
    items: Vec<(usize, usize, u64)>,
}

impl LineArena {
    #[inline]
    fn used_bytes(&self) -> usize {
        self.data.len() + self.items.len() * core::mem::size_of::<(usize, usize, u64)>()
    }

    #[inline]
    fn push(&mut self, line: &[u8], prefix: u64) {
        let start = self.data.len();
        self.data.extend_from_slice(line);
        self.items.push((start, line.len(), prefix));
    }

    fn clear(&mut self) {
        self.data.clear();
        self.items.clear();
    }
}

fn batch(arena: &mut LineArena, order: &Order, out: &mut Output<'_>) -> Result<(), String> {
    let fast = order.has_fast_prefix();
    let data = arena.data.as_slice();
    arena.items.sort_by(|&(sa, la, pa), &(sb, lb, pb)| {
        order.compare_prefixed(&data[sa..sa + la], pa, &data[sb..sb + lb], pb, fast)
    });
    let mut prev: Option<(usize, usize, u64)> = None;
    for &(start, len, prefix) in &arena.items {
        let line = &data[start..start + len];
        let keep = prev.is_none_or(|(ps, pl, pp)| {
            order.compare_prefixed(&data[ps..ps + pl], pp, line, prefix, fast) != Ordering::Equal
        });
        if keep {
            out.row(line)?;
            if order.unique {
                prev = Some((start, len, prefix));
            }
        }
    }
    arena.clear();
    out.flush()
}

fn merge_k<R: Input>(
    inputs: Vec<R>,
    order: &Order,
    out: &mut Output<'_>,
) -> Result<(), String> {
    let k = inputs.len();
    if k == 0 {
        return out.flush();
    }
    let fast = order.has_fast_prefix();
    let mut readers: Vec<Records<R>> = inputs.into_iter().map(Records::new).collect();
    let mut rows: Vec<Vec<u8>> = (0..k).map(|_| Vec::new()).collect();
    let mut prefixes = [0u64; MERGE_FANIN];
    let mut live = [false; MERGE_FANIN];
    for i in 0..k {
        live[i] = readers[i].next(out.delim, &mut rows[i])?;
        if live[i] && fast {
            prefixes[i] = order.prefix_key(&rows[i]);
        }
    }
    let leaves = k.next_power_of_two().max(2);
    // Complete binary tournament tree: leaves at [leaves..2*leaves], overall winner at tree[1].
    // Inactive slot `usize::MAX` loses to any live stream; ties favor the lower stream index (stable!).
    let mut tree = [usize::MAX; MERGE_FANIN * 2];
    for i in 0..k {
        if live[i] {
            tree[leaves + i] = i;
        }
    }
    let better = |a: usize, b: usize, rows: &[Vec<u8>], prefixes: &[u64; MERGE_FANIN]| -> usize {
        if a == usize::MAX {
            return b;
        }
        if b == usize::MAX {
            return a;
        }
        let (lo, hi) = if a < b { (a, b) } else { (b, a) };
        if order.compare_prefixed(&rows[lo], prefixes[lo], &rows[hi], prefixes[hi], fast)
            == Ordering::Greater
        {
            hi
        } else {
            lo
        }
    };
    for idx in (1..leaves).rev() {
        tree[idx] = better(tree[idx * 2], tree[idx * 2 + 1], &rows, &prefixes);
    }

    let mut prev: Option<(Vec<u8>, u64)> = None;
    while tree[1] != usize::MAX {
        let w = tree[1];
        let keep = prev.as_ref().is_none_or(|(p, pp)| {
            order.compare_prefixed(p, *pp, &rows[w], prefixes[w], fast) != Ordering::Equal
        });
        if keep {
            out.row(&rows[w])?;
            if order.unique {
                let entry = prev.get_or_insert_with(|| (Vec::new(), 0));
                entry.0.clone_from(&rows[w]);
                entry.1 = prefixes[w];
            }
        }
        live[w] = readers[w].next(out.delim, &mut rows[w])?;
        if live[w] {
            if fast {
                prefixes[w] = order.prefix_key(&rows[w]);
            }
            tree[leaves + w] = w;
        } else {
            tree[leaves + w] = usize::MAX;
        }
        let mut node = (leaves + w) / 2;
        while node >= 1 {
            tree[node] = better(tree[node * 2], tree[node * 2 + 1], &rows, &prefixes);
            node /= 2;
        }
    }
    out.flush()
}
fn budget(raw: &[u8]) -> Result<usize, String> {
    let end = raw
        .iter()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(raw.len());
    let n = core::str::from_utf8(&raw[..end])
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .ok_or("sort: invalid buffer size")?;
    let factor: usize = match &raw[end..] {
        b"b" | b"B" => 1,
        b"" | b"K" | b"k" => 1024,
        b"M" | b"m" => 1 << 20,
        b"G" | b"g" => 1 << 30,
        _ => return Err("sort: unsupported buffer size suffix".into()),
    };
    n.checked_mul(factor)
        .ok_or_else(|| "sort: buffer size overflow".into())
}
pub(super) fn run(args: &[&[u8]]) -> Result<(), String> {
    match sort(args) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = write_fd(2, e.as_bytes());
            let _ = write_fd(2, b"\n");
            stream::exit(2);
        }
    }
}
fn sort(args: &[&[u8]]) -> Result<(), String> {
    let mut opt = parse_options(
        args,
        &[
            (b'm', b"merge"),
            (b'o', b"output"),
            (b'b', b"ignore-leading-blanks"),
            (b'd', b"dictionary-order"),
            (b'f', b"ignore-case"),
            (b'i', b"ignore-nonprinting"),
            (b'n', b"numeric-sort"),
            (b'V', b"version-sort"),
            (b'r', b"reverse"),
            (b's', b"stable"),
            (b'u', b"unique"),
            (b'z', b"zero-terminated"),
            (b'k', b"key"),
            (b't', b"field-separator"),
            (b'S', b"buffer-size"),
            (b'T', b"temporary-directory"),
            (b'c', b"check"),
            (b'C', b""),
        ],
        false,
        b"ktSTo",
        &[(b'c', b"diagnose-first"), (b'C', b"quiet")],
        &[],
    )?;
    if opt.info(
        b"sort [-bdfimnrsuVz] [-o FILE] [-k KEY] [-t SEP] [-c|-C] [-S SIZE] [-T DIR] [FILE...]\n",
    )? {
        return Ok(());
    }
    let order = Order::new(&opt.flags, &opt.values)?;
    let delim = if opt.flags.contains(&b'z') { 0 } else { b'\n' };
    let mut limit = 4usize << 20;
    let mut dir = b"/tmp".as_slice();
    let mut check = false;
    let merge_only = opt.flags.contains(&b'm');
    let mut name = None;
    let mut quiet = false;
    for &(k, v) in &opt.values {
        match k {
            b'o' => {
                if name.replace(v).is_some_and(|old| old != v) {
                    return Err("sort: conflicting outputs".into());
                }
            }
            b'S' => limit = budget(v)?.max(512),
            b'T' => dir = v,
            b'c' | b'C' => {
                check = true;
                quiet = match v {
                    b"quiet" | b"silent" => true,
                    b"diagnose-first" => false,
                    _ => return Err("sort: invalid check mode".into()),
                };
            }
            _ => {}
        }
    }
    if opt.operands.is_empty() {
        opt.operands.push(b"-");
    }
    if check {
        if name.is_some() || merge_only {
            return Err("sort: check conflicts with merge or output".into());
        }
        if opt.operands.len() != 1 {
            return Err("sort: check requires one input".into());
        }
        let files = stream::confine(&opt.operands)?;
        let mut input = Records::new(files[0].open()?);
        let mut previous = Vec::new();
        let mut line = Vec::new();
        if !input.next(delim, &mut previous)? {
            return Ok(());
        }
        while input.next(delim, &mut line)? {
            let cmp = order.compare(&previous, &line);
            if cmp == Ordering::Greater || order.unique && cmp == Ordering::Equal {
                if !quiet {
                    write_fd(2, b"sort: input is not in order\n")?;
                }
                stream::exit(1);
            }
            core::mem::swap(&mut previous, &mut line);
        }
        return Ok(());
    }
    if merge_only {
        // Multiple buffered readers on fd 0 can split a record between them.
        let mut stdin_available = true;
        opt.operands.retain(|&file| file != b"-" || core::mem::take(&mut stdin_available));
    }
    stream::sort_output(&opt.operands, dir, name, |(files, scratch), fd| {
        let disk = || scratch.as_ref().map_err(Clone::clone);
        let fast = order.has_fast_prefix();
        let mut arena = LineArena::default();
        let mut runs = Vec::new();
        let mut offset = 0;
        let mut output = Output {
            target: Target::File(fd),
            buf: Vec::with_capacity(32768),
            delim,
        };
        // A direct merge can refill from its own output. Keep the same
        // identity rule when the number of inputs forces a scratch merge.
        let open = |file: &stream::Operand| {
            if merge_only && name.is_none() {
                super::filter_input(file)
            } else {
                file.open()
            }
        };
        if merge_only && files.len() <= MERGE_FANIN {
            let opened = files.iter().map(open).collect::<Result<Vec<_>, _>>()?;
            return merge_k(opened, &order, &mut output);
        }
        for f in files {
            let mut input = Records::new(open(&f)?);
            let mut line = Vec::new();
            if merge_only {
                let start = offset;
                let mut out = Output {
                    target: Target::Scratch(disk()?, ScratchSide::First, &mut offset),
                    buf: Vec::with_capacity(32768),
                    delim,
                };
                while input.next(delim, &mut line)? {
                    out.row(&line)?;
                }
                out.flush()?;
                runs.push(start..offset);
                continue;
            }
            while input.next(delim, &mut line)? {
                // Delay spilling the last batch so small inputs work on read-only root filesystems.
                if arena.used_bytes() >= limit && !arena.items.is_empty() {
                    let start = offset;
                    let mut out = Output {
                        target: Target::Scratch(disk()?, ScratchSide::First, &mut offset),
                        buf: Vec::with_capacity(32768),
                        delim,
                    };
                    batch(&mut arena, &order, &mut out)?;
                    runs.push(start..offset);
                }
                let prefix = if fast { order.prefix_key(&line) } else { 0 };
                arena.push(&line, prefix);
            }
        }
        if runs.is_empty() {
            return batch(&mut arena, &order, &mut output);
        }
        let disk = disk()?;
        if !merge_only {
            let last = offset;
            batch(
                &mut arena,
                &order,
                &mut Output {
                    target: Target::Scratch(disk, ScratchSide::First, &mut offset),
                    buf: Vec::with_capacity(32768),
                    delim,
                },
            )?;
            runs.push(last..offset);
        }
        let mut source = ScratchSide::First;
        let mut dest = ScratchSide::Second;
        loop {
            let cursor = |range: Range<i64>| Cursor {
                scratch: disk,
                side: source,
                range,
            };
            if runs.len() <= MERGE_FANIN {
                let cursors: Vec<_> = runs.into_iter().map(cursor).collect();
                return merge_k(cursors, &order, &mut output);
            }
            let mut next = Vec::with_capacity(runs.len().div_ceil(MERGE_FANIN));
            offset = 0;
            for group in runs.chunks(MERGE_FANIN) {
                let start = offset;
                let cursors: Vec<_> = group.iter().cloned().map(cursor).collect();
                merge_k(
                    cursors,
                    &order,
                    &mut Output {
                        target: Target::Scratch(disk, dest, &mut offset),
                        buf: Vec::with_capacity(32768),
                        delim,
                    },
                )?;
                next.push(start..offset);
            }
            runs = next;
            core::mem::swap(&mut source, &mut dest);
        }
    })
}
