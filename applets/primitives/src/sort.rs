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
fn batch(lines: &mut Vec<Vec<u8>>, order: &Order, out: &mut Output<'_>) -> Result<(), String> {
    lines.sort_by(|a, b| order.compare(a, b));
    let mut previous: Option<Vec<u8>> = None;
    for line in lines.drain(..) {
        if previous
            .as_ref()
            .is_none_or(|p| order.compare(p, &line) != Ordering::Equal)
        {
            out.row(&line)?;
            if order.unique {
                previous = Some(line);
            }
        }
    }
    out.flush()
}
fn merge<R: Input>(
    left: R,
    right: Option<R>,
    order: &Order,
    out: &mut Output<'_>,
) -> Result<(), String> {
    let mut rows = [Vec::new(), Vec::new()];
    let mut readers = [Some(Records::new(left)), right.map(Records::new)];
    let mut live = [false; 2];
    for i in 0..2 {
        if let Some(r) = &mut readers[i] {
            live[i] = r.next(out.delim, &mut rows[i])?;
        }
    }
    let mut prev = None::<Vec<u8>>;
    while live[0] || live[1] {
        let i = usize::from(
            !live[0] || live[1] && order.compare(&rows[0], &rows[1]) == Ordering::Greater,
        );
        if prev
            .as_ref()
            .is_none_or(|p| order.compare(p, &rows[i]) != Ordering::Equal)
        {
            out.row(&rows[i])?;
            if order.unique {
                prev.get_or_insert_with(Vec::new).clone_from(&rows[i]);
            }
        }
        live[i] = readers[i].as_mut().unwrap().next(out.delim, &mut rows[i])?;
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
            write_fd(2, e.as_bytes())?;
            write_fd(2, b"\n")?;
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
        b"c",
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
    let mut check = opt.flags.contains(&b'c') || opt.flags.contains(&b'C');
    let merge_only = opt.flags.contains(&b'm');
    let mut name = None;
    let mut quiet = opt.flags.contains(&b'C');
    for &(k, v) in &opt.values {
        match k {
            b'o' => {
                if name.replace(v).is_some_and(|old| old != v) {
                    return Err("sort: conflicting outputs".into());
                }
            }
            b'S' => limit = budget(v)?.max(512),
            b'T' => dir = v,
            b'c' => {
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
    stream::sort_output(&opt.operands, dir, name, |(files, scratch), fd| {
        let disk = || scratch.as_ref().map_err(Clone::clone);
        let mut lines = Vec::new();
        let mut used = 0usize;
        let mut runs = Vec::new();
        let mut offset = 0;
        let mut output = Output {
            target: Target::File(fd),
            buf: Vec::new(),
            delim,
        };
        if merge_only && files.len() <= 2 {
            return merge(
                files[0].open()?,
                files.get(1).map(stream::Operand::open).transpose()?,
                &order,
                &mut output,
            );
        }
        for f in files {
            let mut input = Records::new(f.open()?);
            let mut line = Vec::new();
            if merge_only {
                let start = offset;
                let mut out = Output {
                    target: Target::Scratch(disk()?, ScratchSide::First, &mut offset),
                    buf: Vec::new(),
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
                if used >= limit {
                    let start = offset;
                    let mut out = Output {
                        target: Target::Scratch(disk()?, ScratchSide::First, &mut offset),
                        buf: Vec::new(),
                        delim,
                    };
                    batch(&mut lines, &order, &mut out)?;
                    runs.push(start..offset);
                    used = 0;
                }
                used += line.capacity() + core::mem::size_of::<Vec<u8>>();
                lines.push(core::mem::take(&mut line));
            }
        }
        if runs.is_empty() {
            return batch(&mut lines, &order, &mut output);
        }
        let disk = disk()?;
        if !merge_only {
            let last = offset;
            batch(
                &mut lines,
                &order,
                &mut Output {
                    target: Target::Scratch(disk, ScratchSide::First, &mut offset),
                    buf: Vec::new(),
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
            if runs.len() <= 2 {
                return merge(
                    cursor(runs[0].clone()),
                    runs.get(1).cloned().map(cursor),
                    &order,
                    &mut output,
                );
            }
            let mut next = Vec::with_capacity(runs.len().div_ceil(2));
            offset = 0;
            for pair in runs.chunks(2) {
                let start = offset;
                merge(
                    cursor(pair[0].clone()),
                    pair.get(1).cloned().map(cursor),
                    &order,
                    &mut Output {
                        target: Target::Scratch(disk, dest, &mut offset),
                        buf: Vec::new(),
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
